package accounts_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/crypt"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/keyring"
)

// After a reset by someone else the session may only change the password
// (docs/E2EE.md): the change, made like the browser makes it (the slots
// re-wrapped, and a new account key because the active one is by_other),
// ends "password change required", and the account is whole again: the
// routes open, the notice can be answered.
func TestOwnPasswordChangeEndsRestriction(t *testing.T) {
	env, _ := start(t)
	ctx := context.Background()
	u := env.User("rhea@uplance.test", pw)
	{
		// Switch to v2 and make the key in the "browser", as the sign-in does.
		c0, s0, k0 := signInV2(t, env, u.AccountNumber, pw)
		ak := crypt.NewAK()
		k, err := crypt.GenerateKey(u.ID, 1, "", u.Email, ak, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		w, _ := crypt.WrapAK(k0.kek, ak, crypt.SlotAAD(u.ID, 1, crypt.SlotPassword, ""))
		setup := map[string]any{"authKey": k0.authKey, "generation": 1, "fingerprint": k.Fingerprint, "publicKey": k.Public, "sealedPrivate": k.SealedPrivate,
			"slots": []map[string]any{{"kind": "password", "salt": s0.Keys.Salt, "kdf": map[string]string{"alg": "v2"}, "wrapped": w}}}
		if code := c0.Post("/api/keys/setup", setup, nil); code != http.StatusOK {
			t.Fatalf("key setup: %d", code)
		}
	}
	u, _ = env.App.Store.UserByID(ctx, u.ID)
	if err := env.App.Keys.ResetByOther(ctx, u, "set by an administrator", ""); err != nil {
		t.Fatal(err)
	}
	u, _ = env.App.Store.UserByID(ctx, u.ID)
	c, sess, bk := signInV2(t, env, u.AccountNumber, "set by an administrator")
	if !sess.User.PasswordChangeRequired || sess.User.PasswordResetAt == nil {
		t.Fatalf("sign-in: %+v", sess.User)
	}
	other, _, _ := signInV2(t, env, u.AccountNumber, "set by an administrator")
	var e apptest.APIError
	for _, p := range []string{"/api/account", "/api/keys/reset-notice", "/api/keys/status"} {
		if code := c.Do(http.MethodGet, p, nil, nil, &e); code != http.StatusForbidden || e.Error.Code != "password_change_required" {
			t.Fatalf("GET %s while restricted: %d %+v", p, code, e)
		}
	}

	var m keyring.Material
	if code := c.Get("/api/keys/slots", &m); code != http.StatusOK || !m.ActiveByOther {
		t.Fatalf("material: %d %+v", code, m)
	}
	un, _ := openAll(t, &m, bk.kek)
	if len(un) == 0 {
		t.Fatal("the password set by the administrator opens nothing")
	}
	newSalt := crypt.NewSalt()
	nk := deriveKeys(t, "rhea's own password", newSalt, m.KDF)
	var slots []map[string]any
	for _, x := range un {
		w, _ := crypt.WrapAK(nk.kek, x.AK, crypt.SlotAAD(u.ID, x.Generation, crypt.SlotPassword, ""))
		slots = append(slots, map[string]any{"generation": x.Generation, "wrapped": w})
	}
	ak := crypt.NewAK()
	k, err := crypt.GenerateKey(u.ID, m.NextGeneration, "", u.Email, ak, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	w, _ := crypt.WrapAK(nk.kek, ak, crypt.SlotAAD(u.ID, m.NextGeneration, crypt.SlotPassword, ""))
	setup := map[string]any{"generation": m.NextGeneration, "fingerprint": k.Fingerprint, "publicKey": k.Public, "sealedPrivate": k.SealedPrivate,
		"slots": []map[string]any{{"kind": "password", "salt": newSalt, "kdf": map[string]string{"alg": "v2"}, "wrapped": w}}}
	change := map[string]any{"oldAuthKey": bk.authKey, "newAuthKey": nk.authKey, "newSalt": newSalt, "slots": slots, "setup": setup}
	if code := c.Do(http.MethodPost, "/api/auth/password", change, nil, &e); code != http.StatusNoContent {
		t.Fatalf("password change: %d %+v", code, e)
	}

	var me httpapi.SessionDTO
	if code := c.Get("/api/me", &me); code != http.StatusOK || me.User.PasswordChangeRequired || me.User.PasswordResetAt != nil {
		t.Fatalf("/api/me after the change: %d %+v", code, me.User)
	}
	if r, _ := env.App.Store.UserByID(ctx, u.ID); r.PasswordChangeRequired() {
		t.Fatal("still required in the store")
	}
	if _, active, _ := env.App.Store.AuthState(ctx, u.ID); !active {
		t.Fatal("protocol logins still refused")
	}
	if code := c.Get("/api/account", nil); code != http.StatusOK {
		t.Fatalf("GET /api/account after the change: %d", code)
	}
	var notice struct {
		Notice *struct {
			At string `json:"at"`
		} `json:"notice"`
	}
	if code := c.Get("/api/keys/reset-notice", &notice); code != http.StatusOK || notice.Notice == nil {
		t.Fatalf("the notice after the change: %d %+v", code, notice)
	}
	if code := c.Post("/api/keys/reset-notice", map[string]bool{"revoke": false}, nil); code != http.StatusOK {
		t.Fatalf("answering the notice: %d", code)
	}
	// The other session, made with the password someone else set, ended.
	if code := other.Get("/api/me", nil); code != http.StatusUnauthorized {
		t.Fatalf("the other session after the change: %d", code)
	}
	if keys, _ := env.App.Store.UserKeys(ctx, u.ID); keys[0].Generation != m.NextGeneration || keys[0].ByOther {
		t.Fatalf("active key after the change: %+v", keys[0])
	}
}

// A reset by email link is the user's own action: it does not restrict the
// account (and ends a restriction left by a reset by someone else).
func TestRecoverResetDoesNotRestrict(t *testing.T) {
	env, _ := start(t)
	ctx := context.Background()
	u := env.User("ruth@uplance.test", pw)
	if err := env.App.Auth.ResetPassword(ctx, u.ID, "a reset by link 1"); err != nil {
		t.Fatal(err)
	}
	if r, _ := env.App.Store.UserByID(ctx, u.ID); r.PasswordChangeRequired() {
		t.Fatal("a reset by email link restricted the account")
	}
	if err := env.App.Keys.ResetByOther(ctx, u, "set by an administrator", ""); err != nil {
		t.Fatal(err)
	}
	if r, _ := env.App.Store.UserByID(ctx, u.ID); !r.PasswordChangeRequired() {
		t.Fatal("not restricted after the reset by someone else")
	}
	salt := crypt.NewSalt()
	bk := deriveKeys(t, "a reset by link 2", salt, []byte(env.App.Keys.KDF().String()))
	if err := env.App.Auth.ResetAuthV2(ctx, u.ID, salt, env.App.Keys.KDF().String(), crypt.Verifier(bk.authKey)); err != nil {
		t.Fatal(err)
	}
	if r, _ := env.App.Store.UserByID(ctx, u.ID); r.PasswordChangeRequired() {
		t.Fatal("still restricted after the user's own reset by email link")
	}
}
