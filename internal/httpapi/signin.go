package httpapi

import (
	"bytes"
	"errors"
	"net/http"

	"uplancemail/internal/auth"
	"uplancemail/internal/keyring"
	"uplancemail/internal/store"
)

// Web sign-in and zero-access storage (docs/E2EE.md): a sign-in with the
// account password also unlocks the account's key and binds the unlock to
// the new session. An account without a key gets one here, and the answer
// carries its recovery key once (SessionDTO.RecoveryKey).

// PasswordSignIn answers a sign-in made with auth.Service.Login and the
// password the user typed: the session, or, for an account with 2FA, the
// challenge for the second step (200, no session). With 2FA the password
// step only unlocks: what it opened, and the password when a key generation
// is still to be made, wait in RAM for MFASignIn, so nothing is created
// before the second factor. recoveryKey is one the caller made already (a
// password reset that created a new key generation); it is only shown once
// the sign-in is complete.
func (s *Server) PasswordSignIn(w http.ResponseWriter, r *http.Request, password, recoveryKey string,
	token string, sess *store.Session, u *store.User, err error) error {
	return s.SignIn(w, r, auth.Credentials{Password: password}, recoveryKey, token, sess, u, err)
}

// SignIn is PasswordSignIn for any web credentials (auth.Service.LoginWith).
// An account still on v1 that sent the password and an auth key switches to
// sign-in v2 here, once its password was accepted (keyring.SwitchV2). A v2
// account gets no server-side unlock: the answer carries its key material
// (SessionDTO.Keys) and the browser unlocks.
func (s *Server) SignIn(w http.ResponseWriter, r *http.Request, cr auth.Credentials, recoveryKey string,
	token string, sess *store.Session, u *store.User, err error) error {
	var mfa *auth.MFARequiredError
	if errors.As(err, &mfa) {
		mu := mfa.User
		if s.keys != nil && mu.AuthVersion < 2 {
			var p *keyring.PendingLogin
			if auth.NeedsSwitch(mu, cr) {
				// The switch to v2 waits for the second factor (MFASignIn):
				// the password step alone changes nothing.
				p = &keyring.PendingLogin{SwitchPassword: cr.Password, SwitchAuthKey: bytes.Clone(cr.AuthKey)}
			} else {
				p = s.beginUnlock(r, mu, cr.Password)
			}
			if p == nil && recoveryKey != "" {
				p = &keyring.PendingLogin{}
			}
			if p != nil {
				p.RecoveryKey = recoveryKey
				s.keys.HoldMFA(mfa.Challenge.Token, p, auth.MFAPendingTTL)
			}
		}
		JSON(w, http.StatusOK, mfa.Challenge)
		return nil
	}
	if err != nil {
		return err
	}
	// Already signed in in another slot of this browser: refused before the
	// switch to v2, the unlock or a new key generation (accounts.go).
	if s.refuseDuplicate(w, r, token, u) {
		return nil
	}
	u = s.switchV2(r, u, cr)
	if u.AuthVersion >= 2 {
		s.startSession(w, r, token, sess, u, recoveryKey)
		return nil
	}
	var res *keyring.LoginResult
	if s.keys != nil {
		res = s.finishUnlock(r, u, s.beginUnlock(r, u, cr.Password))
	}
	if res != nil && res.RecoveryKey != "" {
		recoveryKey = res.RecoveryKey
	}
	s.bind(r, u, sess, token, res)
	s.startSession(w, r, token, sess, u, recoveryKey)
	return nil
}

// switchV2 moves u to sign-in v2 when the sign-in brought what it takes, and
// returns the user as it is now. A failed switch never fails the sign-in:
// the account stays on v1 and switches at a later one.
func (s *Server) switchV2(r *http.Request, u *store.User, cr auth.Credentials) *store.User {
	if s.keys == nil || !auth.NeedsSwitch(u, cr) {
		return u
	}
	ok, err := s.keys.SwitchV2(r.Context(), u, cr.Password, cr.AuthKey)
	if err != nil {
		s.log.Warn("switch to sign-in v2 failed", "user", u.ID, "err", err)
		return u
	}
	if !ok {
		return u
	}
	n, err := s.st.UserByID(r.Context(), u.ID)
	if err != nil {
		s.log.Error("reading the user after the switch to sign-in v2", "user", u.ID, "err", err)
		c := *u
		c.AuthVersion, c.PasswordHash = 2, ""
		return &c
	}
	return n
}

// MFASignIn answers the successful second step of a sign-in: it completes
// the unlock PasswordSignIn held for the challenge (making the key
// generation if one is due), binds it and opens the session. A v2 account
// gets its key material instead. A switch to v2 that SignIn held for the
// challenge runs here, after the second factor.
func (s *Server) MFASignIn(w http.ResponseWriter, r *http.Request, challengeToken string, token string, sess *store.Session, u *store.User) {
	// Already signed in in another slot: what the password step held goes
	// unused (nothing switched, unlocked or made), as with SignIn.
	if s.refuseDuplicate(w, r, token, u) {
		if s.keys != nil {
			s.keys.TakeMFA(challengeToken)
		}
		return
	}
	var res *keyring.LoginResult
	recoveryKey := ""
	if s.keys != nil {
		p := s.keys.TakeMFA(challengeToken)
		if p != nil && p.SwitchPassword != "" {
			// The switch to v2 the password step held back.
			cr := auth.Credentials{Password: p.SwitchPassword, AuthKey: p.SwitchAuthKey}
			p.SwitchPassword, p.SwitchAuthKey = "", nil
			if u = s.switchV2(r, u, cr); u.AuthVersion < 2 {
				// The switch failed: unlock on the server as for v1.
				rk := p.RecoveryKey
				if p = s.beginUnlock(r, u, cr.Password); p != nil {
					p.RecoveryKey = rk
				}
			}
			clear(cr.AuthKey)
		}
		if u.AuthVersion < 2 {
			res = s.finishUnlock(r, u, p)
		}
	}
	if res != nil {
		recoveryKey = res.RecoveryKey
	}
	s.bind(r, u, sess, token, res)
	s.startSession(w, r, token, sess, u, recoveryKey)
}

// beginUnlock runs keyring.Service.BeginLogin: it only unlocks. Failing to
// unlock never blocks the sign-in: the session is then locked and the web
// app asks again.
func (s *Server) beginUnlock(r *http.Request, u *store.User, password string) *keyring.PendingLogin {
	if s.keys == nil || u == nil || password == "" {
		return nil
	}
	p, err := s.keys.BeginLogin(r.Context(), u, password)
	if err != nil {
		s.log.Error("mailbox unlock at sign-in failed", "user", u.ID, "err", err)
		return nil
	}
	return p
}

// finishUnlock runs keyring.Service.FinishLogin once the sign-in is
// complete.
func (s *Server) finishUnlock(r *http.Request, u *store.User, p *keyring.PendingLogin) *keyring.LoginResult {
	if p == nil || u == nil {
		return nil
	}
	res, err := s.keys.FinishLogin(r.Context(), u, p)
	if err != nil {
		s.log.Error("making the mailbox key at sign-in failed", "user", u.ID, "err", err)
	}
	return res
}

func (s *Server) bind(r *http.Request, u *store.User, sess *store.Session, token string, res *keyring.LoginResult) {
	if s.keys == nil || res == nil || len(res.Unlocked) == 0 {
		return
	}
	if err := s.keys.BindSession(r.Context(), u.ID, sess.ID, token, res.Unlocked); err != nil {
		s.log.Error("binding the mailbox unlock to the session failed", "user", u.ID, "err", err)
	}
}
