package accounts

// Two-factor authentication over HTTP. The logic lives in internal/auth
// (mfa.go, totp.go, passkey.go); this file is the JSON surface.
//
// Signing in (public; the password step is the core's POST /api/auth/login,
// which answers {"mfaRequired":true,"mfaToken":...,"methods":[...]} instead
// of a session when the account has 2FA):
//
//	GET  /api/auth/methods                {passkeys, emailLogin}: can this host do passkeys; does the
//	                                      web sign-in still take email addresses (auth.SettingWebEmailLogin)
//	POST /api/auth/mfa/verify             {mfaToken, code}: authenticator or recovery code -> session
//	POST /api/auth/mfa/passkey/begin      {mfaToken} -> {publicKey}
//	POST /api/auth/mfa/passkey/finish     {mfaToken, credential} -> session
//	POST /api/auth/passkey/begin          {} -> {token, publicKey} (usernameless)
//	POST /api/auth/passkey/finish         {token, credential} -> session
//
// Managing (signed in). Every change needs a reauthToken from
// POST /api/account/2fa/reauth: the password and, while 2FA is on, a second
// factor. One token pays for one change.
//
//	GET   /api/account/2fa
//	POST  /api/account/2fa/reauth/passkey     -> {token, publicKey}
//	POST  /api/account/2fa/reauth             {password, code | passkeyToken+credential} -> {reauthToken}
//	POST  /api/account/2fa/totp/begin         {reauthToken} -> {secret, url, qr}
//	POST  /api/account/2fa/totp/confirm       {code} -> {status, recoveryCodes?}
//	POST  /api/account/2fa/totp/remove        {reauthToken}
//	POST  /api/account/2fa/passkeys/begin     {reauthToken, name} -> {token, publicKey}
//	POST  /api/account/2fa/passkeys/finish    {token, credential} -> {status, recoveryCodes?}
//	PATCH /api/account/2fa/passkeys/{id}      {name}
//	POST  /api/account/2fa/passkeys/{id}/remove {reauthToken}
//	POST  /api/account/2fa/recovery-codes     {reauthToken} -> {status, recoveryCodes}
//	POST  /api/account/2fa/disable            {reauthToken}
//
// Administrators:
//
//	GET  /api/admin/users/{id}/2fa
//	POST /api/admin/users/{id}/2fa/reset
//	GET  /api/admin/2fa/settings              {requireAdmins}
//	PUT  /api/admin/2fa/settings              {requireAdmins}: instance setting auth.require_2fa_admins
//
// Passkey hosts (relying parties): UPLANCEMAIL_AUTH_WEB_HOSTS, a comma
// separated list of the host names the web app is opened with. Default: the
// host of the public URL, the server's hostname and the extra certificate
// names (UPLANCEMAIL_ACME_DOMAINS), plus "localhost" in development.

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"uplancemail/internal/auth"
	"uplancemail/internal/config"

	"uplancemail/internal/domains"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

func (h *handler) twoFARoutes() {
	h.a.Auth.ConfigureWebAuthn(auth.WebAuthnConfig{Hosts: h.webHosts(), DisplayName: h.cfg.brand, Insecure: h.a.Cfg.IsDev(),
		Related: h.relatedRPIDs()})

	api := h.api
	api.Public("GET /.well-known/webauthn", h.webauthnRelatedOrigins)
	api.Public("GET /api/auth/methods", h.authMethods)
	api.Public("POST /api/auth/mfa/verify", h.mfaVerify)
	api.Public("POST /api/auth/mfa/passkey/begin", h.mfaPasskeyBegin)
	api.Public("POST /api/auth/mfa/passkey/finish", h.mfaPasskeyFinish)
	api.Public("POST /api/auth/passkey/begin", h.passkeyLoginBegin)
	api.Public("POST /api/auth/passkey/finish", h.passkeyLoginFinish)

	api.User("GET /api/account/2fa", h.twoFAStatus)
	api.User("POST /api/account/2fa/reauth/passkey", h.reauthPasskey)
	api.User("POST /api/account/2fa/reauth", h.reauth)
	api.User("POST /api/account/2fa/totp/begin", h.totpBegin)
	api.User("POST /api/account/2fa/totp/confirm", h.totpConfirm)
	api.User("POST /api/account/2fa/totp/remove", h.totpRemove)
	api.User("POST /api/account/2fa/passkeys/begin", h.passkeyBegin)
	api.User("POST /api/account/2fa/passkeys/finish", h.passkeyFinish)
	api.User("PATCH /api/account/2fa/passkeys/{id}", h.passkeyRename)
	api.User("POST /api/account/2fa/passkeys/{id}/remove", h.passkeyRemove)
	api.User("POST /api/account/2fa/recovery-codes", h.recoveryCodes)
	api.User("POST /api/account/2fa/disable", h.twoFADisable)

	// The team looks it up; support helps a locked-out customer (rank rules
	// in adminTwoFAReset).
	api.Staff(store.PermUsers, "GET /api/admin/users/{id}/2fa", h.adminTwoFA)
	api.Staff(store.PermSupport, "POST /api/admin/users/{id}/2fa/reset", h.adminTwoFAReset)
	api.Admin("GET /api/admin/2fa/settings", h.adminTwoFASettings)
	api.Admin("PUT /api/admin/2fa/settings", h.adminPutTwoFASettings)
}

// webHosts lists the hosts the web app is served under; each is a passkey
// relying party (see internal/auth/passkey.go). The former web hosts
// (UPLANCEMAIL_WEB_REDIRECT_FROM) are always among them, so their passkeys
// stay usable on the public host (relatedRPIDs).
func (h *handler) webHosts() []string {
	cfg := h.a.Cfg
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' })
	}
	if hosts := split(cfg.Getenv("UPLANCEMAIL_AUTH_WEB_HOSTS")); len(hosts) > 0 {
		return append(hosts, cfg.WebRedirectHosts()...)
	}
	hosts := []string{cfg.Hostname}
	if u, err := url.Parse(cfg.PublicURL); err == nil && u.Hostname() != "" {
		hosts = append(hosts, u.Hostname())
	}
	for _, n := range split(cfg.Getenv("UPLANCEMAIL_ACME_DOMAINS")) {
		// The captcha origin never runs the web app (captcha.go).
		if !strings.EqualFold(n, h.captchaSite.hostname) {
			hosts = append(hosts, n)
		}
	}
	hosts = append(hosts, cfg.WebRedirectHosts()...)
	if cfg.IsDev() {
		hosts = append(hosts, "localhost")
	}
	return hosts
}

// relatedRPIDs lets the public URL's host use the passkeys made on each
// former web host (UPLANCEMAIL_WEB_REDIRECT_FROM): WebAuthn Related Origin
// Requests, see internal/auth/passkey.go. One way only: a former host takes
// no passkeys of the public host or of another former host.
func (h *handler) relatedRPIDs() map[string][]string {
	cfg := h.a.Cfg
	to := config.PublicHost(cfg.PublicURL)
	var from []string
	for _, host := range cfg.WebRedirectHosts() {
		if host != to {
			from = append(from, host)
		}
	}
	if to == "" || len(from) == 0 {
		return nil
	}
	return map[string][]string{to: from}
}

// webauthnRelatedOrigins serves https://<each old host>/.well-known/webauthn:
// the origins allowed to use this host's passkeys (Related Origin
// Requests). 404 on a host that has none.
func (h *handler) webauthnRelatedOrigins(w http.ResponseWriter, r *http.Request) error {
	origins := h.a.Auth.RelatedOrigins(hostName(r.Host))
	if len(origins) == 0 {
		return httpapi.ErrNotFound
	}
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	httpapi.JSON(w, http.StatusOK, map[string][]string{"origins": origins})
	return nil
}

// twoFAError maps the auth package's 2FA errors to API errors.
func twoFAError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, auth.ErrMFATokenInvalid):
		return httpapi.BadRequest("mfa_expired", "This step has expired. Please start again.")
	case errors.Is(err, auth.ErrMFAFailed):
		return &httpapi.Error{Status: http.StatusUnauthorized, Code: "invalid_code", Message: "That was not accepted. Check the code and try again."}
	case errors.Is(err, auth.ErrPasskeyFailed):
		return &httpapi.Error{Status: http.StatusUnauthorized, Code: "passkey_failed", Message: "This passkey was not accepted."}
	case errors.Is(err, auth.ErrPasskeysUnavailable):
		return httpapi.BadRequest("passkeys_unavailable", "Passkeys are not available on this address.")
	case errors.Is(err, auth.ErrNoPasskey):
		return httpapi.BadRequest("no_passkey", "You have no passkey for this address.")
	case errors.Is(err, auth.ErrWrongPassword):
		return httpapi.Invalid(map[string]string{"password": "This is not your current password."}).
			WithCodes(map[string]string{"password": "current_password_wrong"})
	case errors.Is(err, auth.ErrSecondFactorRequired):
		return httpapi.Invalid(map[string]string{"code": "Enter a code from your authenticator app or a recovery code."}).
			WithCodes(map[string]string{"code": "second_factor_required"})
	case errors.Is(err, auth.ErrReauthRequired):
		return &httpapi.Error{Status: http.StatusForbidden, Code: "reauth_required", Message: "Confirm your password first."}
	case errors.Is(err, auth.ErrMFANotEnabled):
		return httpapi.Conflict("2fa_off", "Two-factor authentication is not on.")
	case errors.Is(err, auth.ErrTOTPExists):
		return httpapi.Conflict("totp_exists", "An authenticator app is already set up. Remove it first to set up a new one.")
	case errors.Is(err, auth.ErrNoPendingTOTP):
		return httpapi.BadRequest("totp_not_started", "The setup has expired. Start it again.")
	case errors.Is(err, auth.ErrTooManyPasskeys):
		return httpapi.BadRequest("too_many", "You have reached the number of passkeys an account can have. Remove one first.")
	case errors.Is(err, auth.ErrOwnMFAReset):
		return httpapi.BadRequest("self", "Turn off your own two-factor authentication in Settings, Password & security.")
	case errors.Is(err, auth.ErrAdminMFARequired):
		return httpapi.Conflict("admin_2fa_required", "Turn on two-factor authentication for your own account first.")
	}
	return err
}

// finishLogin answers a sign-in made with auth.Service.Login: the session,
// or, for an account with 2FA, the challenge for the second step (200, no
// session). Signup and password reset end with it, so neither can skip the
// second factor.
func (h *handler) finishLogin(w http.ResponseWriter, r *http.Request, cr auth.Credentials, recoveryKey string, token string, sess *store.Session, u *store.User, err error) error {
	// A v1 password also unlocks the mailbox (docs/E2EE.md); a v2 sign-in
	// answers the key material. recoveryKey is a new one a v1 password reset
	// made, shown once after the sign-in.
	return h.api.SignIn(w, r, cr, recoveryKey, token, sess, u, err)
}

// ---------------------------------------------------------------- signing in

func (h *handler) authMethods(w http.ResponseWriter, r *http.Request) error {
	emailLogin, err := h.a.Auth.WebEmailLogin(r.Context())
	if err != nil {
		return err
	}
	// legacyPasskeys: relying parties of the former web hosts whose
	// passkeys work here too ("Use a passkey of mail.uplance.cloud"), in
	// configured order; each still serves the sign-in at
	// https://<host>/login?legacy=1 for browsers without Related Origin
	// Requests. legacyOrigin is that address of the first one (older
	// clients).
	legacy := h.a.Auth.RelatedRPIDs(r.Host)
	if legacy == nil {
		legacy = []string{}
	}
	out := map[string]any{"passkeys": h.a.Auth.PasskeysAvailable(r.Host), "emailLogin": emailLogin, "legacyPasskeys": legacy}
	if len(legacy) > 0 {
		out["legacyOrigin"] = "https://" + legacy[0]
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

type mfaIn struct {
	MFAToken   string          `json:"mfaToken"`
	Token      string          `json:"token"`
	Code       string          `json:"code"`
	Credential json.RawMessage `json:"credential"`
}

func (h *handler) mfaVerify(w http.ResponseWriter, r *http.Request) error {
	var in mfaIn
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if strings.TrimSpace(in.Code) == "" {
		return httpapi.Invalid(map[string]string{"code": "Enter the code."})
	}
	token, sess, u, err := h.a.Auth.CompleteMFA(r.Context(), in.MFAToken, in.Code, h.client(r))
	if err != nil {
		return twoFAError(err)
	}
	h.api.MFASignIn(w, r, in.MFAToken, token, sess, u)
	return nil
}

func (h *handler) mfaPasskeyBegin(w http.ResponseWriter, r *http.Request) error {
	var in mfaIn
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	opts, err := h.a.Auth.BeginMFAPasskey(r.Context(), in.MFAToken, r.Host)
	if err != nil {
		return twoFAError(err)
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"publicKey": opts})
	return nil
}

func (h *handler) mfaPasskeyFinish(w http.ResponseWriter, r *http.Request) error {
	var in mfaIn
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	token, sess, u, err := h.a.Auth.CompleteMFAPasskey(r.Context(), in.MFAToken, r.Host, in.Credential, h.client(r))
	if err != nil {
		return twoFAError(err)
	}
	h.api.MFASignIn(w, r, in.MFAToken, token, sess, u)
	return nil
}

func (h *handler) passkeyLoginBegin(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		// RPID "" = this address's own passkeys; one of authMethods'
		// legacyPasskeys = the passkeys made on the former web host.
		RPID string `json:"rpId"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	token, opts, err := h.a.Auth.BeginPasskeyLogin(r.Context(), r.Host, in.RPID, h.client(r))
	if err != nil {
		return twoFAError(err)
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"token": token, "publicKey": opts})
	return nil
}

func (h *handler) passkeyLoginFinish(w http.ResponseWriter, r *http.Request) error {
	var in mfaIn
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	token, sess, u, err := h.a.Auth.CompletePasskeyLogin(r.Context(), in.Token, r.Host, in.Credential, h.client(r))
	if err != nil {
		return twoFAError(err)
	}
	h.api.StartSession(w, r, token, sess, u)
	return nil
}

// ---------------------------------------------------------------- status

type passkeyDTO struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Host       string     `json:"host"`       // the address it works on
	UsableHere bool       `json:"usableHere"` // ... which is the one of this request, or a former web host's (Legacy)
	Legacy     bool       `json:"legacy"`     // made on the former web host; works here, a new one is suggested
	CreatedAt  time.Time  `json:"createdAt"`
	LastUsedAt *time.Time `json:"lastUsedAt"`
}

type twoFADTO struct {
	Enabled           bool         `json:"enabled"`
	TOTP              bool         `json:"totp"`
	TOTPSince         *time.Time   `json:"totpSince"`
	Passkeys          []passkeyDTO `json:"passkeys"`
	RecoveryCodesLeft int          `json:"recoveryCodesLeft"`
	// PasskeysAvailable: the address of this request can register and use passkeys.
	PasskeysAvailable bool `json:"passkeysAvailable"`
	// RequiredForAdmins is the instance setting auth.require_2fa_admins,
	// reported to the team only (every staff role: it binds them all; false
	// for everyone else).
	RequiredForAdmins bool `json:"requiredForAdmins"`
}

func (h *handler) twoFA(r *http.Request, u *store.User) (*twoFADTO, error) {
	ctx := r.Context()
	st, err := h.a.Auth.MFAStatus(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	out := &twoFADTO{Enabled: st.Enabled, TOTP: st.TOTP, TOTPSince: timePtr(st.TOTPSince), Passkeys: []passkeyDTO{},
		RecoveryCodesLeft: st.RecoveryCodesLeft, PasskeysAvailable: h.a.Auth.PasskeysAvailable(r.Host)}
	here := ""
	if out.PasskeysAvailable {
		here = hostName(r.Host)
	}
	for _, pk := range st.Passkeys {
		usable := out.PasskeysAvailable && h.a.Auth.PasskeyUsableOn(r.Host, pk.RPID)
		out.Passkeys = append(out.Passkeys, passkeyDTO{ID: pk.ID, Name: pk.Name, Host: pk.RPID, UsableHere: usable,
			Legacy: usable && pk.RPID != here, CreatedAt: pk.CreatedAt.UTC(), LastUsedAt: timePtr(pk.LastUsedAt)})
	}
	if u.IsStaff() || httpapi.StaffRoleOf(ctx) != "" { // the second: kept out of the role until 2FA is on
		if out.RequiredForAdmins, err = h.a.Auth.RequireAdminMFA(ctx); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// hostName is the bare lowercase host of a Host header.
func hostName(host string) string {
	u := url.URL{Host: strings.ToLower(strings.TrimSpace(host))}
	return strings.TrimSuffix(u.Hostname(), ".")
}

func (h *handler) writeTwoFA(w http.ResponseWriter, r *http.Request, extra map[string]any) error {
	st, err := h.twoFA(r, httpapi.UserFrom(r.Context()))
	if err != nil {
		return err
	}
	if extra == nil {
		httpapi.JSON(w, http.StatusOK, st)
		return nil
	}
	extra["status"] = st
	httpapi.JSON(w, http.StatusOK, extra)
	return nil
}

func (h *handler) twoFAStatus(w http.ResponseWriter, r *http.Request) error {
	return h.writeTwoFA(w, r, nil)
}

// ---------------------------------------------------------------- confirming

func (h *handler) reauthPasskey(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in struct{}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	token, opts, err := h.a.Auth.BeginReauthPasskey(ctx, httpapi.UserFrom(ctx), httpapi.SessionFrom(ctx), r.Host)
	if err != nil {
		return twoFAError(err)
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"token": token, "publicKey": opts})
	return nil
}

func (h *handler) reauth(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in struct {
		Password     string          `json:"password"`
		AuthKey      []byte          `json:"authKey"`
		Code         string          `json:"code"`
		PasskeyToken string          `json:"passkeyToken"`
		Credential   json.RawMessage `json:"credential"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	token, err := h.a.Auth.Reauthenticate(ctx, httpapi.UserFrom(ctx), httpapi.SessionFrom(ctx),
		auth.Reauth{Password: in.Password, AuthKey: in.AuthKey, Code: in.Code, PasskeyToken: in.PasskeyToken, Credential: in.Credential}, h.client(r))
	if err != nil {
		return reauthError(err, in.PasskeyToken != "")
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"reauthToken": token, "expiresIn": 300})
	return nil
}

// reauthError maps an error of Auth.Reauthenticate or Auth.Confirm: a
// rejected second factor goes under the "code" field.
func reauthError(err error, passkey bool) error {
	if errors.Is(err, auth.ErrMFAFailed) {
		if passkey {
			return httpapi.Invalid(map[string]string{"code": "This passkey was not accepted."}).
				WithCodes(map[string]string{"code": "passkey_not_accepted"})
		}
		return httpapi.Invalid(map[string]string{"code": "That code was not accepted."}).
			WithCodes(map[string]string{"code": "code_not_accepted"})
	}
	return twoFAError(err)
}

type reauthIn struct {
	ReauthToken string `json:"reauthToken"`
	Name        string `json:"name"`
}

// ---------------------------------------------------------------- authenticator app

func (h *handler) totpBegin(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in reauthIn
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	setup, err := h.a.Auth.BeginTOTP(ctx, httpapi.UserFrom(ctx), httpapi.SessionFrom(ctx), in.ReauthToken, h.cfg.brand)
	if err != nil {
		return twoFAError(err)
	}
	httpapi.JSON(w, http.StatusOK, map[string]string{"secret": setup.Secret, "url": setup.URL, "qr": setup.QR})
	return nil
}

func (h *handler) totpConfirm(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in struct {
		Code string `json:"code"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	codes, err := h.a.Auth.ConfirmTOTP(ctx, httpapi.UserFrom(ctx), httpapi.SessionFrom(ctx), in.Code)
	if errors.Is(err, auth.ErrMFAFailed) {
		return httpapi.Invalid(map[string]string{"code": "That code does not match. Check the time on your phone and try the next code."}).
			WithCodes(map[string]string{"code": "totp_mismatch"})
	}
	if err != nil {
		return twoFAError(err)
	}
	return h.writeTwoFA(w, r, map[string]any{"recoveryCodes": nonNil(codes)})
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (h *handler) totpRemove(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in reauthIn
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := h.a.Auth.RemoveTOTP(ctx, httpapi.UserFrom(ctx), httpapi.SessionFrom(ctx), in.ReauthToken); err != nil {
		return twoFAError(err)
	}
	return h.writeTwoFA(w, r, nil)
}

// ---------------------------------------------------------------- passkeys

func (h *handler) passkeyBegin(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in reauthIn
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := h.refuseLegacyRegistration(r); err != nil {
		return err
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || !singleLine(name, 60) {
		return httpapi.Invalid(map[string]string{"name": "Give it a name of up to 60 characters, like \"Laptop\"."})
	}
	token, opts, err := h.a.Auth.BeginPasskeyRegistration(ctx, httpapi.UserFrom(ctx), httpapi.SessionFrom(ctx), in.ReauthToken, r.Host, name)
	if err != nil {
		return twoFAError(err)
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"token": token, "publicKey": opts})
	return nil
}

// refuseLegacyRegistration keeps new passkeys off the former web hosts
// (UPLANCEMAIL_WEB_REDIRECT_FROM): their passkeys stay usable, but after a
// sign-in there with ?legacy=1 a new one belongs on the public host.
func (h *handler) refuseLegacyRegistration(r *http.Request) error {
	if !slices.Contains(h.a.Cfg.WebRedirectHosts(), hostName(r.Host)) {
		return nil
	}
	return httpapi.BadRequest("passkey_register_public_host",
		"Create new passkeys on "+h.a.Cfg.PublicURLHost()+".")
}

func (h *handler) passkeyFinish(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in mfaIn
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := h.refuseLegacyRegistration(r); err != nil {
		return err
	}
	_, codes, err := h.a.Auth.FinishPasskeyRegistration(ctx, httpapi.UserFrom(ctx), httpapi.SessionFrom(ctx), in.Token, r.Host, in.Credential)
	if err != nil {
		return twoFAError(err)
	}
	return h.writeTwoFA(w, r, map[string]any{"recoveryCodes": nonNil(codes)})
}

func (h *handler) passkeyRename(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var in reauthIn
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || !singleLine(name, 60) {
		return httpapi.Invalid(map[string]string{"name": "Give it a name of up to 60 characters."})
	}
	if err := h.a.Auth.RenamePasskey(ctx, httpapi.UserFrom(ctx).ID, id, name); err != nil {
		return twoFAError(err)
	}
	return h.writeTwoFA(w, r, nil)
}

func (h *handler) passkeyRemove(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var in reauthIn
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := h.a.Auth.RemovePasskey(ctx, httpapi.UserFrom(ctx), httpapi.SessionFrom(ctx), in.ReauthToken, id); err != nil {
		return twoFAError(err)
	}
	return h.writeTwoFA(w, r, nil)
}

// ---------------------------------------------------------------- recovery codes, turning off

func (h *handler) recoveryCodes(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in reauthIn
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	codes, err := h.a.Auth.RegenerateRecoveryCodes(ctx, httpapi.UserFrom(ctx), httpapi.SessionFrom(ctx), in.ReauthToken)
	if err != nil {
		return twoFAError(err)
	}
	return h.writeTwoFA(w, r, map[string]any{"recoveryCodes": nonNil(codes)})
}

func (h *handler) twoFADisable(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in reauthIn
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := h.a.Auth.DisableMFA(ctx, httpapi.UserFrom(ctx), httpapi.SessionFrom(ctx), in.ReauthToken); err != nil {
		return twoFAError(err)
	}
	return h.writeTwoFA(w, r, nil)
}

// ---------------------------------------------------------------- administrators

func (h *handler) adminTwoFAUser(r *http.Request) (*store.User, error) {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return nil, err
	}
	// One's own, or an account below one's rank: the team does not read a
	// colleague's or a superior's passkeys, nor reset them.
	return h.api.SeeAccount(r.Context(), id)
}

func (h *handler) adminTwoFA(w http.ResponseWriter, r *http.Request) error {
	u, err := h.adminTwoFAUser(r)
	if err != nil {
		return err
	}
	st, err := h.twoFA(r, u)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, st)
	return nil
}

func (h *handler) adminTwoFAReset(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u, err := h.adminTwoFAUser(r)
	if err != nil {
		return err
	}
	var in struct{}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	actor := httpapi.UserFrom(ctx)
	// The rank was checked by adminTwoFAUser; their own: AdminResetMFA
	// answers "self".
	if u.ID != actor.ID {
		if err := domains.GuardReset(ctx, h.st, actor, u.ID); err != nil {
			return err
		}
		if err := domains.GuardResetPair(ctx, h.st, actor, u.Email, domains.AuditStaffPasswordReset); err != nil {
			return err
		}
	}
	if _, err := h.a.Auth.AdminResetMFA(ctx, actor, u.ID); err != nil {
		return twoFAError(err)
	}
	return h.adminTwoFA(w, r)
}

func (h *handler) adminTwoFASettings(w http.ResponseWriter, r *http.Request) error {
	on, err := h.a.Auth.RequireAdminMFA(r.Context())
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]bool{"requireAdmins": on})
	return nil
}

func (h *handler) adminPutTwoFASettings(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in struct {
		RequireAdmins *bool `json:"requireAdmins"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if in.RequireAdmins != nil {
		if err := h.a.Auth.SetRequireAdminMFA(ctx, httpapi.UserFrom(ctx), *in.RequireAdmins); err != nil {
			return twoFAError(err)
		}
	}
	return h.adminTwoFASettings(w, r)
}
