package accounts_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/auth"
	"uplancemail/internal/crypt"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/keyring"
	"uplancemail/internal/store"
)

// Sign-in v2 (docs/E2EE.md): these tests do in Go what the browser does.

type preloginDTO struct {
	Version int             `json:"version"`
	Salt    []byte          `json:"salt"`
	KDF     json.RawMessage `json:"kdf"`
}

func prelogin(t *testing.T, env *apptest.Env, login string) (preloginDTO, map[string]any) {
	t.Helper()
	var raw map[string]any
	var e apptest.APIError
	if code := env.Client().Do(http.MethodPost, "/api/auth/prelogin", map[string]string{"login": login}, &raw, &e); code != http.StatusOK {
		t.Fatalf("prelogin %s: HTTP %d %+v", login, code, e)
	}
	b, _ := json.Marshal(raw)
	var p preloginDTO
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	return p, raw
}

// browserKeys is what the browser derives from a password.
type browserKeys struct{ authKey, kek []byte }

func deriveKeys(t *testing.T, password string, salt []byte, kdf json.RawMessage) browserKeys {
	t.Helper()
	k, err := crypt.ParseKDF(string(kdf))
	if err != nil {
		t.Fatal(err)
	}
	master, err := crypt.DeriveMaster(password, salt, k)
	if err != nil {
		t.Fatal(err)
	}
	return browserKeys{crypt.AuthKey(master, salt), crypt.KEKv2(master, salt)}
}

// signInV2 signs in like the browser: prelogin, derive, the auth key; and
// when the account is still on v1 (409 password_required), once more with
// the password too (the one-time switch).
func signInV2(t *testing.T, env *apptest.Env, login, password string) (*apptest.Client, httpapi.SessionDTO, browserKeys) {
	t.Helper()
	p, _ := prelogin(t, env, login)
	bk := deriveKeys(t, password, p.Salt, p.KDF)
	body := map[string]any{"login": login, "authKey": bk.authKey}
	c := env.Client()
	var sess httpapi.SessionDTO
	var e apptest.APIError
	code := c.Do(http.MethodPost, "/api/auth/login", body, &sess, &e)
	if code == http.StatusConflict && e.Error.Code == "password_required" {
		body["password"] = password
		e = apptest.APIError{}
		code = c.Do(http.MethodPost, "/api/auth/login", body, &sess, &e)
	}
	if code != http.StatusOK {
		t.Fatalf("v2 sign-in %s: HTTP %d %+v", login, code, e)
	}
	c.CSRF = sess.CSRFToken
	return c, sess, bk
}

// openAll unwraps the password slots and opens the private keys.
func openAll(t *testing.T, m *keyring.Material, kek []byte) ([]crypt.Unlocked, *crypt.Keyring) {
	t.Helper()
	var un []crypt.Unlocked
	for _, sl := range m.Slots {
		if ak, err := crypt.UnwrapAK(kek, sl.Wrapped, crypt.SlotAAD(m.UserID, sl.Generation, crypt.SlotPassword, "")); err == nil {
			un = append(un, crypt.Unlocked{Generation: sl.Generation, AK: ak})
		}
	}
	kr := crypt.NewKeyring(m.UserID)
	for _, k := range m.PrivateKeys {
		for _, x := range un {
			if x.Generation == k.Generation {
				e, err := crypt.OpenPrivate(m.UserID, k.Generation, k.Fingerprint, x.AK, k.SealedPrivate)
				if err != nil {
					t.Fatal(err)
				}
				kr = crypt.NewKeyring(m.UserID, e)
			}
		}
	}
	return un, kr
}

func TestPrelogin(t *testing.T) {
	env, _ := start(t)
	u := env.User("anna@uplance.test", pw)
	real, rawReal := prelogin(t, env, u.AccountNumber)
	// M4: a v1 account answers version 2 like every other, with its real salt.
	if real.Version != 2 || !bytes.Equal(real.Salt, u.AuthSalt) || len(real.KDF) == 0 {
		t.Fatalf("real: %+v", real)
	}
	fake, rawFake := prelogin(t, env, "1234-5678-9012")
	if fake.Version != 2 || len(fake.Salt) != 16 || string(fake.KDF) != string(real.KDF) {
		t.Fatalf("fake: %+v", fake)
	}
	keys := func(m map[string]any) []string {
		var out []string
		for k := range m {
			out = append(out, k)
		}
		return out
	}
	if len(rawReal) != len(rawFake) {
		t.Fatalf("shapes differ: %v %v", keys(rawReal), keys(rawFake))
	}
	for k, v := range rawReal {
		if w, ok := rawFake[k]; !ok || reflect.TypeOf(v) != reflect.TypeOf(w) {
			t.Fatalf("shapes differ at %q", k)
		}
	}
	again, _ := prelogin(t, env, "1234-5678-9012")
	other, _ := prelogin(t, env, "1234-5678-9013")
	if !bytes.Equal(again.Salt, fake.Salt) || bytes.Equal(other.Salt, fake.Salt) {
		t.Fatal("the fake salt is not stable per login")
	}
	// The fake answer stays the same after a restart of the auth service
	// (the secret is in the settings table).
	if v, ok, _ := env.App.Store.GetSetting(context.Background(), auth.SettingPreloginSecret); !ok || v == "" {
		t.Fatal("prelogin secret not stored")
	}
	// A v2 sign-in of an unknown login fails like a wrong password.
	bk := deriveKeys(t, pw, fake.Salt, fake.KDF)
	var e apptest.APIError
	if code := env.Client().Do(http.MethodPost, "/api/auth/login", map[string]any{"login": "1234-5678-9012", "authKey": bk.authKey}, nil, &e); code != http.StatusUnauthorized {
		t.Fatalf("unknown v2 login: HTTP %d", code)
	}
}

// The first sign-in of a new browser switches a v1 account: its key stays,
// the browser opens it, and from then on the server has no password.
func TestSwitchToV2(t *testing.T) {
	env, _ := start(t)
	ctx := context.Background()
	u := env.User("anna@uplance.test", pw)
	login(t, env, u.AccountNumber, pw) // v1: makes the key
	box := sealed(t, env, u.ID, "hello anna")

	c, sess, bk := signInV2(t, env, u.AccountNumber, pw)
	if sess.Keys == nil || sess.Keys.Version != 2 || sess.Keys.NeedsSetup || sess.User.AuthVersion != 2 {
		t.Fatalf("sign-in answer: %+v", sess.Keys)
	}
	un, kr := openAll(t, sess.Keys, bk.kek)
	if len(un) != 1 || kr.Len() != 1 {
		t.Fatal("the browser does not open the re-wrapped key")
	}
	if got, err := kr.Open(strings.NewReader(string(box)), 1<<20); err != nil || string(got) != "hello anna" {
		t.Fatalf("old mail: %q %v", got, err)
	}
	n, _ := env.App.Store.UserByID(ctx, u.ID)
	if n.AuthVersion != 2 || n.PasswordHash != "" {
		t.Fatalf("after the switch: %d %q", n.AuthVersion, n.PasswordHash)
	}
	// No server-side unlock for a v2 session.
	if b, _ := env.App.Store.SessionUnlock(ctx, auth.SessionID(cookieOf(t, env, c))); len(b) != 0 {
		t.Fatal("the v2 session has a server unlock")
	}
	if status(t, c).Unlocked {
		t.Fatal("the server says the v2 session is unlocked")
	}
	var e apptest.APIError
	if code := c.Do(http.MethodPost, "/api/keys/unlock", map[string]string{"password": pw}, nil, &e); code != http.StatusConflict {
		t.Fatalf("server unlock of a v2 session: HTTP %d", code)
	}
	// The password alone no longer signs in; the auth key does.
	if code := env.Client().Do(http.MethodPost, "/api/auth/login", map[string]string{"login": u.AccountNumber, "password": pw}, nil, &e); code != http.StatusUnauthorized {
		t.Fatalf("password sign-in after the switch: HTTP %d", code)
	}
	signInV2(t, env, u.AccountNumber, pw)

	// Mail apps: the account password is refused exactly like a wrong
	// password of an unknown account (no v2 oracle), an app password made in
	// the browser works and opens the mailbox.
	_, err := env.App.Auth.AuthenticateProtocol(ctx, "imap", u.Email, pw, "192.0.2.1")
	_, unknown := env.App.Auth.AuthenticateProtocol(ctx, "imap", "nobody-here@"+strings.SplitN(u.Email, "@", 2)[1], pw, "192.0.2.1")
	if !errors.Is(err, auth.ErrInvalidCredentials) || errors.Is(err, auth.ErrAppPasswordRequired) || unknown == nil || err.Error() != unknown.Error() {
		t.Fatalf("imap with the account password: %v (unknown account: %v)", err, unknown)
	}
	if code := c.Do(http.MethodPost, "/api/account/app-passwords", map[string]any{"name": "Phone", "authKey": []byte("wrong-wrong-wrong-wrong-wrong-32b")}, nil, &e); code != http.StatusUnprocessableEntity {
		t.Fatalf("app password with a wrong auth key: HTTP %d", code)
	}
	var created struct {
		AppPassword struct {
			ID int64 `json:"id"`
		} `json:"appPassword"`
		Password string `json:"password"`
	}
	if code := c.Post("/api/account/app-passwords", map[string]any{"name": "Phone", "authKey": bk.authKey}, &created); code != http.StatusCreated {
		t.Fatalf("app password: HTTP %d", code)
	}
	ref := strconv.FormatInt(created.AppPassword.ID, 10)
	var slots []map[string]any
	for _, x := range un {
		salt := crypt.NewSalt()
		kek, _ := crypt.DeriveKEK(crypt.SlotApp, auth.NormalizeAppPassword(created.Password), salt, crypt.SecretKDF)
		w, _ := crypt.WrapAK(kek, x.AK, crypt.SlotAAD(u.ID, x.Generation, crypt.SlotApp, ref))
		slots = append(slots, map[string]any{"generation": x.Generation, "salt": salt, "wrapped": w})
	}
	if code := c.Put("/api/keys/app-slots/"+ref, map[string]any{"slots": slots}, nil); code != http.StatusNoContent {
		t.Fatalf("app slots: HTTP %d", code)
	}
	// M3: the slots go in once. Junk over the existing slots, or slots for
	// an app password older than the upload window, are refused.
	junk := []map[string]any{{"generation": un[0].Generation, "salt": crypt.NewSalt(), "wrapped": bytes.Repeat([]byte{7}, len(slots[0]["wrapped"].([]byte)))}}
	e = apptest.APIError{}
	if code := c.Do(http.MethodPut, "/api/keys/app-slots/"+ref, map[string]any{"slots": junk}, nil, &e); code != http.StatusConflict || e.Error.Code != "app_slots_closed" {
		t.Fatalf("app slots overwritten: HTTP %d %+v", code, e)
	}
	var old struct {
		AppPassword struct {
			ID int64 `json:"id"`
		} `json:"appPassword"`
	}
	if code := c.Post("/api/account/app-passwords", map[string]any{"name": "Old", "authKey": bk.authKey}, &old); code != http.StatusCreated {
		t.Fatalf("app password: HTTP %d", code)
	}
	if err := env.App.Store.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE app_passwords SET created_at = created_at - ? WHERE id = ?`, (11 * time.Minute).Milliseconds(), old.AppPassword.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if code := c.Do(http.MethodPut, "/api/keys/app-slots/"+strconv.FormatInt(old.AppPassword.ID, 10), map[string]any{"slots": junk}, nil, &e); code != http.StatusConflict {
		t.Fatalf("app slots after the window: HTTP %d", code)
	}
	au, err := env.App.Auth.AuthenticateProtocol(ctx, "imap", u.Email, created.Password, "192.0.2.1")
	if err != nil {
		t.Fatalf("imap with the app password: %v", err)
	}
	pkr, err := env.App.Keys.Protocol(ctx, au, created.Password)
	if err != nil || pkr == nil {
		t.Fatalf("app password keyring: %v", err)
	}
	if got, err := pkr.Open(strings.NewReader(string(box)), 1<<20); err != nil || string(got) != "hello anna" {
		t.Fatalf("imap keyring does not open the mail: %v", err)
	}
}

func TestClientUnlockLifecycle(t *testing.T) {
	env, _ := start(t)
	ctx := context.Background()
	u := env.User("anna@uplance.test", pw)
	c, _, _ := signInV2(t, env, u.AccountNumber, pw)
	var e apptest.APIError
	if code := c.Do(http.MethodGet, "/api/keys/client-unlock", nil, nil, &e); code != http.StatusNotFound {
		t.Fatalf("empty box: HTTP %d", code)
	}
	box := append([]byte{1}, bytes.Repeat([]byte{7}, 60)...)
	if code := c.Put("/api/keys/client-unlock", map[string]any{"box": box}, nil); code != http.StatusNoContent {
		t.Fatalf("put: HTTP %d", code)
	}
	var got struct {
		Box []byte `json:"box"`
	}
	if code := c.Get("/api/keys/client-unlock", &got); code != http.StatusOK || !bytes.Equal(got.Box, box) {
		t.Fatalf("get: HTTP %d", code)
	}
	// Another session does not see it.
	c2, _, _ := signInV2(t, env, u.AccountNumber, pw)
	if code := c2.Do(http.MethodGet, "/api/keys/client-unlock", nil, nil, &e); code != http.StatusNotFound {
		t.Fatalf("other session: HTTP %d", code)
	}
	if code := c.Delete("/api/keys/client-unlock"); code != http.StatusNoContent {
		t.Fatalf("delete: HTTP %d", code)
	}
	if code := c.Do(http.MethodGet, "/api/keys/client-unlock", nil, nil, &e); code != http.StatusNotFound {
		t.Fatalf("after delete: HTTP %d", code)
	}
	c.Put("/api/keys/client-unlock", map[string]any{"box": box}, nil)
	sid := auth.SessionID(cookieOf(t, env, c))
	if code := c.Post("/api/auth/logout", nil, nil); code != http.StatusNoContent {
		t.Fatalf("logout: HTTP %d", code)
	}
	if _, err := env.App.Store.SessionClientBox(ctx, sid); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("box after sign-out: %v", err)
	}
}

// Sign-up v2 makes the account without a password; the browser then makes
// the key. A password change re-wraps it under the new password.
func TestSignupSetupAndChangeV2(t *testing.T) {
	env, _ := start(t)
	ctx := context.Background()
	var cfg struct {
		KDF json.RawMessage `json:"kdf"`
	}
	env.Client().Get("/api/auth/signup/config", &cfg)
	salt := crypt.NewSalt()
	bk := deriveKeys(t, pw, salt, cfg.KDF)
	body := signupReq("berta", "")
	delete(body, "password")
	body["authKey"], body["salt"], body["kdf"] = bk.authKey, salt, cfg.KDF
	c := env.Client()
	var sess httpapi.SessionDTO
	var e apptest.APIError
	if code := c.Do(http.MethodPost, "/api/auth/signup", body, &sess, &e); code != http.StatusOK {
		t.Fatalf("signup v2: HTTP %d %+v", code, e)
	}
	c.CSRF = sess.CSRFToken
	m := sess.Keys
	if m == nil || !m.NeedsSetup || m.NextGeneration != 1 || sess.User.AuthVersion != 2 {
		t.Fatalf("after signup: %+v", m)
	}
	u, _ := env.App.Store.UserByID(ctx, sess.User.ID)
	if u.PasswordHash != "" {
		t.Fatal("a password hash was stored")
	}

	ak := crypt.NewAK()
	k, err := crypt.GenerateKey(u.ID, 1, "", u.Email, ak, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	w, _ := crypt.WrapAK(bk.kek, ak, crypt.SlotAAD(u.ID, 1, crypt.SlotPassword, ""))
	setup := map[string]any{"generation": 1, "fingerprint": k.Fingerprint, "publicKey": k.Public, "sealedPrivate": k.SealedPrivate,
		"slots": []map[string]any{{"kind": "password", "salt": m.Salt, "kdf": map[string]string{"alg": "v2"}, "wrapped": w}}}
	if code := c.Do(http.MethodPost, "/api/keys/setup", setup, nil, &e); code != http.StatusUnprocessableEntity {
		t.Fatalf("setup without the auth key: HTTP %d", code)
	}
	setup["authKey"] = bk.authKey
	var res struct {
		Keys keyring.Material `json:"keys"`
	}
	if code := c.Do(http.MethodPost, "/api/keys/setup", setup, &res, &e); code != http.StatusOK || res.Keys.NeedsSetup {
		t.Fatalf("setup: HTTP %d %+v", code, e)
	}
	if code := c.Do(http.MethodPost, "/api/keys/setup", setup, nil, &e); code != http.StatusConflict || e.Error.Code != "generation_changed" {
		t.Fatalf("second setup: HTTP %d %+v", code, e)
	}
	if has, _ := env.App.Store.HasKey(ctx, u.ID); !has {
		t.Fatal("no key after setup")
	}

	// Password change v2.
	newSalt := crypt.NewSalt()
	nk := deriveKeys(t, "a new password", newSalt, m.KDF)
	w2, _ := crypt.WrapAK(nk.kek, ak, crypt.SlotAAD(u.ID, 1, crypt.SlotPassword, ""))
	change := map[string]any{"oldAuthKey": nk.authKey, "newAuthKey": nk.authKey, "newSalt": newSalt,
		"slots": []map[string]any{{"generation": 1, "wrapped": w2}}}
	if code := c.Do(http.MethodPost, "/api/auth/password", change, nil, &e); code != http.StatusUnprocessableEntity || e.Error.Fields["currentPassword"] == "" {
		t.Fatalf("change with a wrong old key: HTTP %d %+v", code, e)
	}
	change["oldAuthKey"] = bk.authKey
	if code := c.Post("/api/auth/password", change, nil); code != http.StatusNoContent {
		t.Fatalf("change: HTTP %d", code)
	}
	if code := c.Get("/api/me", nil); code != http.StatusOK {
		t.Fatal("the session of the change ended")
	}
	_, s2, k2 := signInV2(t, env, u.AccountNumber, "a new password")
	if un, _ := openAll(t, s2.Keys, k2.kek); len(un) != 1 {
		t.Fatal("the new password does not open the key")
	}
	if code := env.Client().Do(http.MethodPost, "/api/auth/login", map[string]any{"login": u.AccountNumber, "authKey": bk.authKey}, nil, &e); code != http.StatusUnauthorized {
		t.Fatalf("old auth key still signs in: HTTP %d", code)
	}
}

// TestNoDowngradeToV1 (M2): the old reset form (a password, no authKey) and
// a v1 password hash never move an account on sign-in v2 back to v1.
func TestNoDowngradeToV1(t *testing.T) {
	env, _ := start(t)
	ctx := context.Background()
	u := env.User("vera@uplance.test", pw)
	login(t, env, u.AccountNumber, pw)
	signInV2(t, env, u.AccountNumber, pw)

	token := "reset-token-for-the-v1-form-test"
	sum := sha256.Sum256([]byte(token))
	if err := env.App.Store.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO accounts_tokens (id, kind, user_id, data, created_at, expires_at) VALUES (?, 'reset', ?, '', 0, ?)`,
			hex.EncodeToString(sum[:]), u.ID, int64(1)<<60)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var e apptest.APIError
	if code := env.Client().Do(http.MethodPost, "/api/auth/recover/reset", map[string]string{"token": token, "password": "a downgraded password"}, nil, &e); code != http.StatusConflict || e.Error.Code != "reset_needs_v2" {
		t.Fatalf("v1 reset of a v2 account: HTTP %d %+v", code, e)
	}
	if n, _ := env.App.Store.UserByID(ctx, u.ID); n.AuthVersion != 2 || n.PasswordHash != "" {
		t.Fatalf("after the refused reset: v%d %q", n.AuthVersion, n.PasswordHash)
	}
	// The link was not used up: the v2 reset still works with it.
	var used int64
	if err := env.App.Store.Reader().QueryRowContext(ctx, `SELECT used_at FROM accounts_tokens WHERE id = ?`, hex.EncodeToString(sum[:])).Scan(&used); err != nil || used != 0 {
		t.Fatalf("token used: %d %v", used, err)
	}

	h, err := auth.HashPassword("a downgraded password")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.App.Store.ChangeUserPassword(ctx, u.ID, h, ""); !errors.Is(err, store.ErrAuthV2) {
		t.Fatalf("ChangeUserPassword on a v2 account: %v", err)
	}
	if err := env.App.Auth.SetPassword(ctx, u.ID, "a downgraded password", ""); !errors.Is(err, store.ErrAuthV2) {
		t.Fatalf("SetPassword on a v2 account: %v", err)
	}
	if n, _ := env.App.Store.UserByID(ctx, u.ID); n.AuthVersion != 2 {
		t.Fatal("the account moved back to v1")
	}
	// Someone else setting the password (admin, domain admin, CLI) keeps v2.
	if err := env.App.Keys.ResetByOther(ctx, u, "set by an administrator", ""); err != nil {
		t.Fatal(err)
	}
	if n, _ := env.App.Store.UserByID(ctx, u.ID); n.AuthVersion != 2 || n.PasswordHash != "" {
		t.Fatalf("after ResetByOther: v%d", n.AuthVersion)
	}
	if err := env.App.Store.SetExemptPassword(ctx, u.ID, h, ""); err != nil {
		t.Fatal(err)
	}
	if n, _ := env.App.Store.UserByID(ctx, u.ID); n.AuthVersion != 1 {
		t.Fatal("an exempt account stays on v1")
	}
}

// TestPasswordRequiredCounts (M4): an auth key alone for a v1 account is a
// 409 password_required that counts against the login limits; the sign-in
// with the password and the auth key then switches the account.
func TestPasswordRequiredCounts(t *testing.T) {
	env, _ := start(t)
	ctx := context.Background()
	u := env.User("paul@uplance.test", pw)
	p, _ := prelogin(t, env, u.AccountNumber)
	bk := deriveKeys(t, pw, p.Salt, p.KDF)
	c := env.Client()
	limited := false
	for i := 0; i < 200 && !limited; i++ {
		var e apptest.APIError
		code := c.Do(http.MethodPost, "/api/auth/login", map[string]any{"login": u.AccountNumber, "authKey": bk.authKey}, nil, &e)
		switch {
		case code == http.StatusTooManyRequests:
			limited = true
		case code != http.StatusConflict || e.Error.Code != "password_required":
			t.Fatalf("auth key alone for a v1 account: HTTP %d %+v", code, e)
		}
	}
	if !limited {
		t.Fatal("password_required answers are not counted against the login limits")
	}
	if n, _ := env.App.Store.UserByID(ctx, u.ID); n.AuthVersion != 1 {
		t.Fatal("an auth key alone switched the account")
	}
	// Once the limits have passed, the sign-in with the password switches.
	later := time.Now().Add(48 * time.Hour)
	env.App.Auth.SetClock(func() time.Time { return later })
	if _, sess, _ := signInV2(t, env, u.AccountNumber, pw); sess.User.AuthVersion != 2 {
		t.Fatalf("after the switch: v%d", sess.User.AuthVersion)
	}
}

// TestMaterialHasRecoverySlots: the key material carries the recovery slots,
// so the unlock dialog can open a generation with the recovery key the way
// the Go code does.
func TestMaterialHasRecoverySlots(t *testing.T) {
	env, _ := start(t)
	u := env.User("rita@uplance.test", pw)
	_, s0 := login(t, env, u.AccountNumber, pw)
	if s0.RecoveryKey == "" {
		t.Fatal("no recovery key at the first sign-in")
	}
	_, sess, _ := signInV2(t, env, u.AccountNumber, pw)
	if sess.Keys == nil || len(sess.Keys.Recovery) == 0 {
		t.Fatal("no recovery slots in the key material")
	}
	norm, err := crypt.NormalizeRecoveryKey(s0.RecoveryKey)
	if err != nil {
		t.Fatal(err)
	}
	opened := 0
	for _, sl := range sess.Keys.Recovery {
		kek, err := crypt.DeriveKEK(crypt.SlotRecovery, norm, sl.Salt, crypt.SecretKDF)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := crypt.UnwrapAK(kek, sl.Wrapped, crypt.SlotAAD(u.ID, sl.Generation, crypt.SlotRecovery, "")); err == nil {
			opened++
		}
	}
	if opened == 0 {
		t.Fatal("the recovery key opens no recovery slot of the material")
	}
}
