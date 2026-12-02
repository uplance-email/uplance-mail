package accounts

import (
	"encoding/json"
	"errors"
	"net/http"

	"uplancemail/internal/auth"
	"uplancemail/internal/crypt"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// The setup link (docs/E2EE.md, "Account creation"): an account made by an
// administrator, a domain owner or the CLI waits without a credential
// (store.User.SetupPending) until the person it is for opens the link and
// chooses the password. As at sign-up v2 the password stays in the browser:
// it sends the auth key, its salt and the KDF, then makes the account key
// after the sign-in (keyring.Material.NeedsSetup). The token travels in the
// request body, never in an API path or query string (access logs).

func (h *handler) setupRoutes() {
	h.api.Public("POST /api/auth/setup/check", h.setupCheck)
	h.api.Public("POST /api/auth/setup", h.setupComplete)
}

// errSetupDone answers a link of an account that has a password already
// (set by the user through an earlier link, or by someone else).
var errSetupDone = httpapi.Conflict("setup_done", "This account already has a password. Sign in instead.")

// setupUser looks the link up without using it and loads its account.
func (h *handler) setupUser(r *http.Request, token string) (*store.User, error) {
	ctx := r.Context()
	uid, _, err := h.peekToken(ctx, store.SetupTokenKind, token)
	if err != nil {
		return nil, err
	}
	u, err := h.st.UserByID(ctx, uid)
	if err != nil || u.Status != store.UserActive {
		return nil, errBadToken
	}
	if !u.SetupPending() {
		return nil, errSetupDone
	}
	return u, nil
}

// setupCheck answers POST /api/auth/setup/check {token}: who the link is
// for and the KDF the browser derives the new password's keys with.
func (h *handler) setupCheck(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Token string `json:"token"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := h.limit(r.Context(), "accounts:token:"+auth.ClientKey(h.api.ClientIP(r)), limitResetClient, true); err != nil {
		return err
	}
	u, err := h.setupUser(r, in.Token)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"email": u.Email, "displayName": u.DisplayName,
		"accountNumber": u.AccountNumber, "userId": u.ID, "kdf": h.a.Keys.KDF()})
	return nil
}

// setupComplete answers POST /api/auth/setup {token, authKey, salt, kdf}:
// the account gets the browser's credential, the link is used up, and the
// answer is the sign-in (finishLogin).
func (h *handler) setupComplete(w http.ResponseWriter, r *http.Request) error {
	ctx := withBrowserLang(r)
	var in struct {
		Token   string          `json:"token"`
		AuthKey []byte          `json:"authKey"`
		Salt    []byte          `json:"salt"`
		KDF     json.RawMessage `json:"kdf"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := h.limit(ctx, "accounts:token:"+auth.ClientKey(h.api.ClientIP(r)), limitResetClient, true); err != nil {
		return err
	}
	if len(in.AuthKey) != 32 || len(in.Salt) != 16 {
		return httpapi.Invalid(map[string]string{"password": "Your browser sent an incomplete request. Reload the page and try again."})
	}
	kdf := h.a.Keys.KDF()
	if len(in.KDF) > 0 {
		if k, err := crypt.ParseKDF(string(in.KDF)); err != nil || k != kdf {
			return httpapi.Invalid(map[string]string{"password": "Your browser used old settings. Reload the page and try again."})
		}
	}
	// Refused before the link is used up: an account with a password keeps it.
	pu, err := h.setupUser(r, in.Token)
	if err != nil {
		return err
	}
	uid, _, err := h.useToken(ctx, store.SetupTokenKind, in.Token)
	if err != nil {
		return err
	}
	if uid != pu.ID {
		return errBadToken
	}
	err = h.st.Write(ctx, func(tx *store.Tx) error {
		return tx.CompleteSetup(ctx, uid, in.Salt, kdf.String(), crypt.Verifier(in.AuthKey))
	})
	if errors.Is(err, store.ErrSetupDone) {
		return errSetupDone
	} else if err != nil {
		return err
	}
	h.a.Keys.ForgetUser(uid)
	h.audit(ctx, store.AuditEntry{UserID: uid, Action: "account.setup", Target: pu.Email})
	cr := auth.Credentials{AuthKey: in.AuthKey}
	token, sess, u, err := h.a.Auth.LoginWith(ctx, pu.AccountNumber, cr, h.client(r))
	return h.finishLogin(w, r, cr, "", token, sess, u, err)
}
