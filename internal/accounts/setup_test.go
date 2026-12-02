package accounts_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/crypt"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// pendingAccount makes an account waiting for its setup link, as the admin
// panel, a domain owner or the CLI does, and returns it with a link token.
func pendingAccount(t *testing.T, env *apptest.Env, email string) (*store.User, string) {
	t.Helper()
	ctx := context.Background()
	u, err := env.App.Store.CreateUser(ctx, store.CreateUserParams{Email: email, PendingSetup: true, AuthKDF: env.App.Keys.KDF().String()})
	if err != nil {
		t.Fatal(err)
	}
	sl, err := env.App.Store.NewSetupToken(ctx, u.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	return u, sl.Token
}

type setupCheck struct {
	Email         string          `json:"email"`
	AccountNumber string          `json:"accountNumber"`
	UserID        int64           `json:"userId"`
	KDF           json.RawMessage `json:"kdf"`
}

// The setup link: checked, used once to set the browser's v2 credential,
// which signs in at once; the key is made in the browser afterwards.
func TestSetupLink(t *testing.T) {
	env, _ := start(t)
	ctx := context.Background()
	u, token := pendingAccount(t, env, "neu@uplance.test")
	anon := env.Client()

	var chk setupCheck
	if code := anon.Post("/api/auth/setup/check", map[string]string{"token": token}, &chk); code != http.StatusOK ||
		chk.Email != u.Email || chk.AccountNumber != u.AccountNumber || chk.UserID != u.ID {
		t.Fatalf("check: HTTP %d %+v", code, chk)
	}
	var e apptest.APIError
	if code := anon.Do(http.MethodPost, "/api/auth/setup/check", map[string]string{"token": "nope"}, nil, &e); code != http.StatusBadRequest || e.Error.Code != "invalid_token" {
		t.Fatalf("unknown token: HTTP %d %+v", code, e)
	}

	salt := crypt.NewSalt()
	bk := deriveKeys(t, pw, salt, chk.KDF)
	// Incomplete or with old KDF settings: refused, the link stays.
	if code := anon.Do(http.MethodPost, "/api/auth/setup", map[string]any{"token": token, "authKey": bk.authKey[:16], "salt": salt}, nil, &e); code != http.StatusUnprocessableEntity {
		t.Fatalf("incomplete: HTTP %d", code)
	}
	old := `{"alg":"argon2id","t":1,"m":8192,"p":1}`
	if string(chk.KDF) == old {
		old = `{"alg":"argon2id","t":2,"m":8192,"p":1}`
	}
	if code := anon.Do(http.MethodPost, "/api/auth/setup", map[string]any{"token": token, "authKey": bk.authKey, "salt": salt, "kdf": json.RawMessage(old)}, nil, &e); code != http.StatusUnprocessableEntity {
		t.Fatalf("other KDF: HTTP %d", code)
	}

	c := env.Client()
	var sess httpapi.SessionDTO
	if code := c.Post("/api/auth/setup", map[string]any{"token": token, "authKey": bk.authKey, "salt": salt, "kdf": chk.KDF}, &sess); code != http.StatusOK ||
		sess.User.ID != u.ID || sess.CSRFToken == "" || sess.User.AuthVersion != 2 || sess.User.PasswordChangeRequired {
		t.Fatalf("setup: HTTP %d %+v", code, sess)
	}
	if sess.Keys == nil || !sess.Keys.NeedsSetup {
		t.Fatalf("the browser should make the key now: %+v", sess.Keys)
	}
	after, _ := env.App.Store.UserByID(ctx, u.ID)
	if after.SetupPending() || after.PasswordHash != "" || string(after.AuthSalt) != string(salt) {
		t.Fatalf("after setup: %+v", after)
	}
	// Single use, and the password works for the next sign-in.
	if code := anon.Do(http.MethodPost, "/api/auth/setup", map[string]any{"token": token, "authKey": bk.authKey, "salt": salt}, nil, &e); code != http.StatusBadRequest || e.Error.Code != "invalid_token" {
		t.Fatalf("second use: HTTP %d %+v", code, e)
	}
	signInV2(t, env, "neu@uplance.test", pw)
	// No new link for an account with a password.
	if _, err := env.App.Store.NewSetupToken(ctx, u.ID, 0); err != store.ErrSetupDone {
		t.Fatalf("new link after setup: %v", err)
	}
}

// A link is refused once the account has a password someone else set, and
// after it expired; a new link replaces the older one.
func TestSetupLinkRefused(t *testing.T) {
	env, _ := start(t)
	ctx := context.Background()
	anon := env.Client()
	var e apptest.APIError

	u, first := pendingAccount(t, env, "eins@uplance.test")
	sl2, err := env.App.Store.NewSetupToken(ctx, u.ID, 0)
	if err != nil || !sl2.Replaced {
		t.Fatal(err, sl2)
	}
	second := sl2.Token
	if code := anon.Do(http.MethodPost, "/api/auth/setup/check", map[string]string{"token": first}, nil, &e); code != http.StatusBadRequest {
		t.Fatalf("older link after a new one: HTTP %d", code)
	}
	if err := env.App.Keys.SetInitialByOther(ctx, u, "set by an administrator"); err != nil {
		t.Fatal(err)
	}
	// The first password revoked the link in the same write.
	if code := anon.Do(http.MethodPost, "/api/auth/setup/check", map[string]string{"token": second}, nil, &e); code != http.StatusBadRequest || e.Error.Code != "invalid_token" {
		t.Fatalf("link after a first password: HTTP %d %+v", code, e)
	}
	salt := crypt.NewSalt()
	bk := deriveKeys(t, pw, salt, json.RawMessage(env.App.Keys.KDF().String()))
	if code := anon.Do(http.MethodPost, "/api/auth/setup", map[string]any{"token": second, "authKey": bk.authKey, "salt": salt}, nil, &e); code == http.StatusOK {
		t.Fatalf("setup over a set password: HTTP %d", code)
	}
	// A password reset (ResetByOther) of a pending account leaves its link,
	// which then answers 409 setup_done and changes nothing.
	r, rtok := pendingAccount(t, env, "reset@uplance.test")
	if err := env.App.Keys.ResetByOther(ctx, r, "set by an administrator", ""); err != nil {
		t.Fatal(err)
	}
	if code := anon.Do(http.MethodPost, "/api/auth/setup/check", map[string]string{"token": rtok}, nil, &e); code != http.StatusConflict || e.Error.Code != "setup_done" {
		t.Fatalf("link after a reset: HTTP %d %+v", code, e)
	}
	if code := anon.Do(http.MethodPost, "/api/auth/setup", map[string]any{"token": rtok, "authKey": bk.authKey, "salt": salt}, nil, &e); code != http.StatusConflict {
		t.Fatalf("setup over a reset password: HTTP %d", code)
	}
	if got, _ := env.App.Store.UserByID(ctx, u.ID); string(got.AuthSalt) == string(salt) {
		t.Fatal("the link overwrote the password someone else set")
	}
	if err := env.App.Keys.SetInitialByOther(ctx, u, "set by an administrator 2"); err != store.ErrSetupDone {
		t.Fatalf("a second first password: %v", err)
	}

	// Expired.
	v, third := pendingAccount(t, env, "zwei@uplance.test")
	if err := env.App.Store.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE accounts_tokens SET expires_at = 1 WHERE user_id = ?`, v.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if code := anon.Do(http.MethodPost, "/api/auth/setup/check", map[string]string{"token": third}, nil, &e); code != http.StatusBadRequest || e.Error.Code != "invalid_token" {
		t.Fatalf("expired link: HTTP %d %+v", code, e)
	}

	// A suspended account is not set up through its link.
	w, fourth := pendingAccount(t, env, "drei@uplance.test")
	s := store.UserSuspended
	if err := env.App.Store.UpdateUser(ctx, w.ID, store.UserUpdate{Status: &s}); err != nil {
		t.Fatal(err)
	}
	if code := anon.Do(http.MethodPost, "/api/auth/setup/check", map[string]string{"token": fourth}, nil, &e); code != http.StatusBadRequest {
		t.Fatalf("suspended: HTTP %d", code)
	}
	// The link stores only a hash.
	var n int
	env.App.Store.Reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM accounts_tokens WHERE id = ?`, fourth).Scan(&n)
	if n != 0 {
		t.Fatal("setup token stored in plain")
	}
}

// SetInitialByOther: the first password someone else set puts the account
// on v2 in "password change required", and its first key is by_other.
func TestInitialPasswordByOther(t *testing.T) {
	env, _ := start(t)
	ctx := context.Background()
	u, _ := pendingAccount(t, env, "gesetzt@uplance.test")
	if err := env.App.Keys.SetInitialByOther(ctx, u, "set by an administrator"); err != nil {
		t.Fatal(err)
	}
	got, _ := env.App.Store.UserByID(ctx, u.ID)
	if got.AuthVersion != 2 || got.PasswordHash != "" || len(got.AuthVerifier) != 32 || !got.PasswordChangeRequired() {
		t.Fatalf("after the first password: %+v", got)
	}
	_, sess, _ := signInV2(t, env, "gesetzt@uplance.test", "set by an administrator")
	if !sess.User.PasswordChangeRequired {
		t.Fatalf("sign-in does not ask for a new password: %+v", sess.User)
	}
	// Told as the account's first password, not as a reset.
	if !sess.User.PasswordInitial {
		t.Fatalf("sign-in tells a reset, not the first password: %+v", sess.User)
	}
	if n, err := env.App.Keys.ResetNoticeOf(ctx, u.ID); err != nil || n == nil || !n.Initial {
		t.Fatalf("notice after the first password: %+v, %v", n, err)
	}
	// A later reset by someone else is a reset again.
	if err := env.App.Keys.ResetByOther(ctx, got, "reset by an administrator", ""); err != nil {
		t.Fatal(err)
	}
	if initial, err := env.App.Keys.SetInitially(ctx, u.ID); err != nil || initial {
		t.Fatalf("after a reset: initial %v, %v", initial, err)
	}
	if n, err := env.App.Keys.ResetNoticeOf(ctx, u.ID); err != nil || n == nil || n.Initial {
		t.Fatalf("notice after a reset: %+v, %v", n, err)
	}
}
