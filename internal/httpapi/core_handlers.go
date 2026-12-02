package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/auth"
	"uplancemail/internal/crypt"
	"uplancemail/internal/keyring"
	"uplancemail/internal/store"
)

// registerCore adds the routes owned by the core: the session lifecycle, the
// push stream and the health check. Everything else is registered by feature
// packages.
func (s *Server) registerCore() {
	s.Public("POST /api/auth/prelogin", s.handlePrelogin)
	s.Public("POST /api/auth/login", s.handleLogin)
	s.Public("POST /api/auth/logout", s.handleLogout)
	s.Public("POST /api/auth/logout-all", s.handleLogoutAll)
	s.Public("GET /api/auth/accounts", s.handleAccounts)
	s.User("GET /api/me", s.handleMe)
	s.Public("GET /api/session", s.handleSession)
	s.User("GET /api/events", s.handleEvents)
	s.Handle("GET /api/health", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		JSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}))
	s.Handle("POST /api/csp-report", http.HandlerFunc(s.handleCSPReport))
}

// UserDTO is the JSON shape of the signed-in user (web/src/api/types.ts).
// Extend, don't rename. Conventions for all DTOs: camelCase keys, integer
// ids, RFC 3339 UTC timestamps, empty arrays instead of null.
type UserDTO struct {
	ID          int64  `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"displayName"` // optional, "" = none
	// AccountNumber is what the user signs in to the web app with (canonical
	// form, internal/accountnum); AccountNumberConfirmed is false until they
	// said they saved it.
	AccountNumber          string `json:"accountNumber"`
	AccountNumberConfirmed bool   `json:"accountNumberConfirmed"`
	IsAdmin                bool   `json:"isAdmin"`
	// StaffRole is the team role ("" for customers; store/staff.go), and
	// Permissions what it grants right now: empty while two-factor
	// authentication required for staff is missing (the app then asks
	// for it), else e.g. ["users", "support"].
	StaffRole   string   `json:"staffRole"`
	Permissions []string `json:"permissions"`
	QuotaBytes  int64    `json:"quotaBytes"` // 0 = unlimited
	UsedBytes   int64    `json:"usedBytes"`
	// AuthVersion is 1 while the password still goes to the server (the
	// next sign-in switches), 2 for sign-in v2 (docs/E2EE.md).
	AuthVersion int `json:"authVersion"`
	// PasswordChangeRequired is true after a reset by someone else until the
	// user set their own password (docs/E2EE.md): the app shows nothing but
	// the password change, and every other route answers 403
	// "password_change_required". PasswordResetAt is when that reset was;
	// PasswordInitial says the password was the account's first, set at
	// its creation (keyring.Service.SetInitialByOther), not a reset.
	PasswordChangeRequired bool    `json:"passwordChangeRequired"`
	PasswordResetAt        *string `json:"passwordResetAt,omitempty"`
	PasswordInitial        bool    `json:"passwordInitial,omitempty"`
}

func NewUserDTO(u *store.User) UserDTO {
	dto := UserDTO{ID: u.ID, Email: u.Email, DisplayName: u.DisplayName, AccountNumber: u.AccountNumber,
		AccountNumberConfirmed: !u.AccountNumberConfirmedAt.IsZero(), IsAdmin: u.IsAdmin,
		QuotaBytes: u.QuotaBytes, UsedBytes: u.UsedBytes, AuthVersion: max(u.AuthVersion, 1),
		PasswordChangeRequired: u.PasswordChangeRequired(), StaffRole: u.StaffRole, Permissions: []string{}}
	for _, p := range store.Perms {
		if u.Can(p) {
			dto.Permissions = append(dto.Permissions, p.String())
		}
	}
	if dto.PasswordChangeRequired {
		at := u.PasswordChangeRequiredAt.UTC().Format(time.RFC3339)
		dto.PasswordResetAt = &at
	}
	return dto
}

// SessionDTO is the body of POST /api/auth/login and GET /api/me.
type SessionDTO struct {
	User      UserDTO `json:"user"`
	CSRFToken string  `json:"csrfToken"` // send as X-CSRF-Token on non-GET requests
	// RecoveryKey is set once, by the sign-in that created the account's key
	// (docs/E2EE.md): the web app shows it and asks the user to confirm
	// they saved it (POST /api/keys/recovery/confirm). The server keeps no copy.
	RecoveryKey string `json:"recoveryKey,omitempty"`
	// Keys is the key material of a sign-in v2 account (docs/E2EE.md): the
	// browser unlocks with it; the session itself has no server-side unlock.
	Keys *keyring.Material `json:"keys,omitempty"`
}

// StartSession sets the session cookie for a freshly created session and
// writes the SessionDTO. It is for sign-ins without a password (passkeys);
// sign-ins with a password go through PasswordSignIn, which also unlocks
// the mailbox.
func (s *Server) StartSession(w http.ResponseWriter, r *http.Request, token string, sess *store.Session, u *store.User) {
	s.startSession(w, r, token, sess, u, "")
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, token string, sess *store.Session, u *store.User, recoveryKey string) {
	// The same view of the role as GET /api/me: while two-factor
	// authentication required for staff is missing, the role grants nothing
	// yet (the stored role and isAdmin are still told, so the app asks for it).
	eff := u
	if u.IsStaff() {
		if err := s.auth.AdminAccess(r.Context(), u); errors.Is(err, auth.ErrAdminMFARequired) {
			plain := *u
			plain.IsAdmin, plain.StaffRole = false, store.RoleNone
			eff = &plain
		}
	}
	slot := slotOf(r)
	// An account is signed in in one slot of a browser at most: signing in
	// again to one that another slot holds ends the new session, and the
	// app switches to that slot instead.
	if other := s.otherSlotOf(r, slot, u.ID); other >= 0 {
		if err := s.endSession(r.Context(), token); err != nil {
			s.log.Warn("ending a duplicate session failed", "user", u.ID, "err", err)
		}
		w.Header().Set(AccountSignedInHeader, strconv.Itoa(other))
		s.WriteError(w, r, &Error{Status: http.StatusConflict, Code: "account_signed_in",
			Message: "This account is already signed in in this browser."})
		return
	}
	// A session this slot held before (another sign-in in the same slot)
	// ends: its cookie is about to be replaced, nothing could use it again.
	if old := s.slotToken(r, slot); old != "" && old != token {
		if err := s.endSession(r.Context(), old); err != nil {
			s.log.Warn("ending the slot's previous session failed", "err", err)
		}
	}
	user := NewUserDTO(eff)
	user.IsAdmin, user.StaffRole = u.IsAdmin, u.StaffRole
	s.passwordInitial(r, &user)
	dto := SessionDTO{User: user, CSRFToken: sess.CSRFToken, RecoveryKey: recoveryKey}
	if s.keys != nil && u.AuthVersion >= 2 {
		m, err := s.keys.MaterialOf(r.Context(), u)
		if err != nil {
			s.log.Error("key material at sign-in", "user", u.ID, "err", err)
		}
		dto.Keys = m
	}
	s.setSlotCookie(w, slot, token)
	JSON(w, http.StatusOK, dto)
}

// ClearSessionCookie signs the browser out of the request's account (the
// account was deleted, …); the other accounts of the browser stay.
func (s *Server) ClearSessionCookie(w http.ResponseWriter, r *http.Request) {
	s.setSlotCookie(w, slotOf(r), "")
}

// SessionCookieName is the session cookie's name (of account slot 0,
// accounts.go): SessionCookieSecure with Secure cookies, else SessionCookie.
func (s *Server) SessionCookieName() string {
	if s.cfg != nil && s.cfg.CookieSecure {
		return SessionCookieSecure
	}
	return SessionCookie
}

// SessionToken is the session token of the account slot the request acts
// as (accounts.go). With Secure cookies only the __Host- cookie counts: a
// cookie of the plain name may have been planted by a sibling host
// (Domain=<parent>) and is ignored, however many arrive.
func (s *Server) SessionToken(r *http.Request) string {
	return s.slotToken(r, slotOf(r))
}

// dropLegacyCookie deletes session cookies of the plain names that a
// browser still sends after the switch to __Host- (host-only, the way the
// app set them; a planted Domain cookie cannot be deleted from here, and is
// ignored anyway).
func (s *Server) dropLegacyCookie(w http.ResponseWriter, r *http.Request) {
	if s.cfg == nil || !s.cfg.CookieSecure {
		return
	}
	for i := range MaxAccountSlots {
		name := SessionCookie
		if i > 0 {
			name += "_" + strconv.Itoa(i)
		}
		if c, err := r.Cookie(name); err == nil && c.Value != "" {
			http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true,
				SameSite: http.SameSiteLaxMode})
		}
	}
}

// handlePrelogin answers {"login"} with how the browser derives its keys
// (docs/E2EE.md, sign-in v2): {"version", "salt", "kdf"}. Unknown logins get
// an answer of the same shape with a stable fake salt.
func (s *Server) handlePrelogin(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Login string `json:"login"`
	}
	if err := Decode(w, r, &in); err != nil {
		return err
	}
	if strings.TrimSpace(in.Login) == "" {
		return BadRequest("missing_credentials", "Account number and password are required")
	}
	kdf := crypt.PasswordKDF
	if s.keys != nil {
		kdf = s.keys.KDF()
	}
	info, err := s.auth.Prelogin(r.Context(), in.Login, s.ClientIP(r), kdf.String())
	if err != nil {
		return err
	}
	JSON(w, http.StatusOK, map[string]any{"version": info.Version, "salt": info.Salt, "kdf": json.RawMessage(info.KDF)})
	return nil
}

// handleLogin signs in to the web app with {"login", "authKey"} (sign-in v2,
// docs/E2EE.md), {"login", "password", "authKey"} for an account still on
// v1 (it switches to v2 here), or {"login", "password"} (v1 as before). An
// auth key alone for an account on v1 is a 409 "password_required": the
// browser repeats the sign-in with the password and the auth key.
// login is the account number (or, while auth.SettingWebEmailLogin is on,
// the email address; see auth.Service.ResolveLogin). "email" is the older
// name of the field and still accepted.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Login    string `json:"login"`
		Email    string `json:"email"`
		Password string `json:"password"`
		AuthKey  []byte `json:"authKey"`
	}
	if err := Decode(w, r, &in); err != nil {
		return err
	}
	if strings.TrimSpace(in.Login) == "" {
		in.Login = in.Email
	}
	if strings.TrimSpace(in.Login) == "" || (in.Password == "" && len(in.AuthKey) == 0) {
		return BadRequest("missing_credentials", "Account number and password are required")
	}
	cr := auth.Credentials{Password: in.Password, AuthKey: in.AuthKey}
	token, sess, u, err := s.auth.LoginWith(r.Context(), in.Login, cr, auth.Client{IP: s.ClientIP(r), UserAgent: r.UserAgent(), Host: r.Host})
	if errors.Is(err, auth.ErrInvalidCredentials) {
		return &Error{Status: http.StatusUnauthorized, Code: "invalid_credentials", Message: "Wrong account number or password"}
	}
	// With two-factor authentication the password was right, but there is no
	// session yet: the answer is the challenge, and the client continues with
	// /api/auth/mfa/* (internal/accounts).
	return s.SignIn(w, r, cr, "", token, sess, u, err)
}

// handleLogout ends the session of the request's account slot (the other
// accounts of the browser stay signed in; POST /api/auth/logout-all ends
// them all). It deliberately needs no CSRF token (the worst a forged
// request can do is sign the user out, and cross-site posts are already
// refused), so a plain <form method="post"> works too.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) error {
	if tok := s.SessionToken(r); tok != "" {
		if err := s.endSession(r.Context(), tok); err != nil {
			return err
		}
	}
	s.ClearSessionCookie(w, r)
	if strings.Contains(r.Header.Get("Accept"), "text/html") {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return nil
	}
	NoContent(w)
	return nil
}

// handleSession is the web app's session probe: GET /api/me's answer while
// signed in, and 200 {"user": null} without a session, so a signed-out page
// load is not an error. Clients that rely on 401 keep using /api/me.
func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) error {
	if UserFrom(r.Context()) == nil {
		JSON(w, http.StatusOK, map[string]any{"user": nil})
		return nil
	}
	return s.handleMe(w, r)
}

// passwordInitial sets dto.PasswordInitial while the password change is
// required. Only the wording depends on it: an error is logged, not sent.
func (s *Server) passwordInitial(r *http.Request, dto *UserDTO) {
	if !dto.PasswordChangeRequired || s.keys == nil {
		return
	}
	initial, err := s.keys.SetInitially(r.Context(), dto.ID)
	if err != nil {
		s.log.Error("password set initially", "user", dto.ID, "err", err)
		return
	}
	dto.PasswordInitial = initial
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) error {
	u := NewUserDTO(UserFrom(r.Context()))
	u.IsAdmin = IsAdministrator(r.Context()) // also while 2FA is still missing: the app then asks for it
	u.StaffRole = StaffRoleOf(r.Context())   // likewise; Permissions are the effective ones
	s.passwordInitial(r, &u)
	JSON(w, http.StatusOK, SessionDTO{User: u, CSRFToken: SessionFrom(r.Context()).CSRFToken})
	return nil
}
