package accounts_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/auth"
	"uplancemail/internal/crypt"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// keysStatus is GET /api/keys/status.
type keysStatus struct {
	Enabled           bool   `json:"enabled"`
	Fingerprint       string `json:"fingerprint"`
	Generations       int    `json:"generations"`
	RecoveryConfirmed bool   `json:"recoveryConfirmed"`
	MailApps          bool   `json:"mailApps"`
	Unlocked          bool   `json:"unlocked"`
	SealedPending     int64  `json:"sealedPending"`
	Total             int64  `json:"total"`
}

func status(t *testing.T, c *apptest.Client) keysStatus {
	t.Helper()
	var st keysStatus
	if code := c.Get("/api/keys/status", &st); code != http.StatusOK {
		t.Fatalf("keys status: HTTP %d", code)
	}
	return st
}

func login(t *testing.T, env *apptest.Env, login, password string) (*apptest.Client, httpapi.SessionDTO) {
	t.Helper()
	c := env.Client()
	var sess httpapi.SessionDTO
	var e apptest.APIError
	if code := c.Do(http.MethodPost, "/api/auth/login", map[string]string{"login": login, "password": password}, &sess, &e); code != http.StatusOK {
		t.Fatalf("login %s: HTTP %d %+v", login, code, e)
	}
	c.CSRF = sess.CSRFToken
	return c, sess
}

// rawSession opens a web session without going through the HTTP sign-in, so
// nothing unlocks it (like a session from before the account had a key).
func rawSession(t *testing.T, env *apptest.Env, u *store.User, password string) (*apptest.Client, string) {
	t.Helper()
	token, sess, _, err := env.App.Auth.Login(context.Background(), u.AccountNumber, password, auth.Client{})
	if err != nil {
		t.Fatal(err)
	}
	c := env.Client()
	base, _ := url.Parse(env.URL)
	c.HTTP.Jar.SetCookies(base, []*http.Cookie{{Name: httpapi.SessionCookie, Value: token, Path: "/"}})
	c.CSRF = sess.CSRFToken
	return c, token
}

func cookieOf(t *testing.T, env *apptest.Env, c *apptest.Client) string {
	t.Helper()
	base, _ := url.Parse(env.URL)
	for _, ck := range c.HTTP.Jar.Cookies(base) {
		if ck.Name == httpapi.SessionCookie {
			return ck.Value
		}
	}
	t.Fatal("no session cookie")
	return ""
}

// sealed seals text to the user's active key, as delivery does.
func sealed(t *testing.T, env *apptest.Env, userID int64, text string) []byte {
	t.Helper()
	pk, err := env.App.Store.ActivePublicKey(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	b, err := pk.SealBytes([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// opens reports whether the password (account or app password) opens the
// mailbox the way a mail app's login does and decrypts box.
func opens(t *testing.T, env *apptest.Env, u *store.User, password string, box []byte, want string) bool {
	t.Helper()
	kr, err := env.App.Keys.Protocol(context.Background(), u, password)
	if err != nil || kr == nil {
		return false
	}
	got, err := kr.Open(strings.NewReader(string(box)), 1<<20)
	return err == nil && string(got) == want
}

func TestKeysWebLogin(t *testing.T) {
	env, _ := start(t)
	ctx := context.Background()
	u := env.User("anna@uplance.test", pw)

	// The first sign-in makes the key and shows the recovery key once.
	c1, s1 := login(t, env, u.AccountNumber, pw)
	if s1.RecoveryKey == "" {
		t.Fatal("first sign-in: no recovery key")
	}
	if has, _ := env.App.Store.HasKey(ctx, u.ID); !has {
		t.Fatal("no key after the first sign-in")
	}
	st := status(t, c1)
	if !st.Enabled || !st.Unlocked || st.Generations != 1 || st.RecoveryConfirmed || !st.MailApps || st.Fingerprint == "" {
		t.Fatalf("status after first sign-in: %+v", st)
	}
	c2, s2 := login(t, env, u.AccountNumber, pw)
	if s2.RecoveryKey != "" {
		t.Fatal("second sign-in showed a recovery key again")
	}
	if !status(t, c2).Unlocked {
		t.Fatal("second session is locked")
	}

	// The session's keyring is in the request context: it decrypts.
	box := sealed(t, env, u.ID, "hello anna")
	sess1 := auth.SessionID(cookieOf(t, env, c1))
	kr, err := env.App.Keys.Session(ctx, u.ID, sess1, cookieOf(t, env, c1))
	if err != nil || kr == nil {
		t.Fatalf("session keyring: %v %v", kr, err)
	}
	if got, err := kr.Open(strings.NewReader(string(box)), 1<<20); err != nil || string(got) != "hello anna" {
		t.Fatalf("session keyring does not open the mail: %q %v", got, err)
	}

	// A session that was never unlocked is locked; another session's unlock
	// copied into its row does not open with its cookie.
	c3, tok3 := rawSession(t, env, u, pw)
	if status(t, c3).Unlocked {
		t.Fatal("raw session unlocked")
	}
	boxRow, err := env.App.Store.SessionUnlock(ctx, sess1)
	if err != nil || len(boxRow) == 0 {
		t.Fatalf("session 1 unlock row: %v", err)
	}
	if err := env.App.Store.SetSessionUnlock(ctx, auth.SessionID(tok3), boxRow); err != nil {
		t.Fatal(err)
	}
	env.App.Keys.Forget(auth.SessionID(tok3))
	if status(t, c3).Unlocked {
		t.Fatal("another session's unlock opened with this cookie")
	}

	// POST /api/keys/unlock with the password binds this session.
	var e apptest.APIError
	if code := c3.Do(http.MethodPost, "/api/keys/unlock", map[string]string{"password": "wrong password"}, nil, &e); code != http.StatusUnprocessableEntity {
		t.Fatalf("unlock with a wrong password: HTTP %d %+v", code, e)
	}
	var un struct {
		Unlocked    bool   `json:"unlocked"`
		RecoveryKey string `json:"recoveryKey"`
	}
	if code := c3.Post("/api/keys/unlock", map[string]string{"password": pw}, &un); code != http.StatusOK || !un.Unlocked || un.RecoveryKey != "" {
		t.Fatalf("unlock: HTTP %d %+v", code, un)
	}
	if !status(t, c3).Unlocked {
		t.Fatal("still locked after unlock")
	}
	// ... and with the recovery key.
	c4, _ := rawSession(t, env, u, pw)
	if code := c4.Do(http.MethodPost, "/api/keys/unlock", map[string]string{"recoveryKey": crypt.NewRecoveryKey()}, nil, &e); code != http.StatusUnprocessableEntity {
		t.Fatalf("unlock with a foreign recovery key: HTTP %d", code)
	}
	if code := c4.Post("/api/keys/unlock", map[string]string{"recoveryKey": strings.ToLower(s1.RecoveryKey)}, &un); code != http.StatusOK || !un.Unlocked {
		t.Fatalf("unlock with the recovery key: HTTP %d %+v", code, un)
	}
	if !status(t, c4).Unlocked {
		t.Fatal("still locked after the recovery key")
	}
	// Mutating key routes need the CSRF token.
	c4csrf := c4.CSRF
	c4.CSRF = ""
	if code := c4.Post("/api/keys/recovery/confirm", nil, nil); code != http.StatusForbidden {
		t.Fatalf("confirm without CSRF: HTTP %d", code)
	}
	c4.CSRF = c4csrf

	// Confirm, then a new recovery key: unconfirmed again, the old one is gone.
	if code := c1.Post("/api/keys/recovery/confirm", nil, nil); code != http.StatusNoContent {
		t.Fatalf("confirm: HTTP %d", code)
	}
	if !status(t, c1).RecoveryConfirmed {
		t.Fatal("not confirmed")
	}
	var rk struct {
		RecoveryKey string `json:"recoveryKey"`
	}
	if code := c1.Do(http.MethodPost, "/api/keys/recovery", map[string]string{"password": "wrong password"}, nil, &e); code != http.StatusUnprocessableEntity {
		t.Fatalf("new recovery key with a wrong password: HTTP %d", code)
	}
	if code := c1.Post("/api/keys/recovery", map[string]string{"password": pw}, &rk); code != http.StatusOK || rk.RecoveryKey == "" || rk.RecoveryKey == s1.RecoveryKey {
		t.Fatalf("new recovery key: HTTP %d %+v", code, rk)
	}
	if status(t, c1).RecoveryConfirmed {
		t.Fatal("a new recovery key is still confirmed")
	}
	if got, _ := env.App.Keys.UnlockRecovery(ctx, u.ID, s1.RecoveryKey); len(got) != 0 {
		t.Fatal("the old recovery key still opens")
	}
	if got, _ := env.App.Keys.UnlockRecovery(ctx, u.ID, rk.RecoveryKey); len(got) != 1 {
		t.Fatal("the new recovery key does not open")
	}

	// The public key as a download.
	req, _ := http.NewRequest(http.MethodGet, env.URL+"/api/keys/public", nil)
	resp, err := c1.HTTP.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/pgp-keys" ||
		!strings.Contains(resp.Header.Get("Content-Disposition"), `filename="anna@uplance.test.asc"`) ||
		!strings.Contains(string(body), "BEGIN PGP PUBLIC KEY BLOCK") {
		t.Fatalf("public key: HTTP %d %q %q", resp.StatusCode, resp.Header, body)
	}

	// Sign-out drops the session's keyring.
	if code := c2.Post("/api/auth/logout", nil, nil); code != http.StatusNoContent {
		t.Fatalf("logout: HTTP %d", code)
	}
	if code := c2.Get("/api/keys/status", nil); code != http.StatusUnauthorized {
		t.Fatalf("status after logout: HTTP %d", code)
	}
}

// Sign-up (v2 only) never makes a key on the server: the browser makes it
// after the sign-up (TestSignupSetupAndChangeV2), so no recovery key comes
// with the answer.
func TestKeysSignup(t *testing.T) {
	env, _ := start(t)
	body := signupReq("bea", pw)
	signupV2(t, env, body)
	var sess httpapi.SessionDTO
	if code := env.Client().Post("/api/auth/signup", body, &sess); code != http.StatusOK || sess.RecoveryKey != "" ||
		sess.Keys == nil || !sess.Keys.NeedsSetup {
		t.Fatalf("signup: HTTP %d %+v", code, sess)
	}
	if has, _ := env.App.Store.HasKey(context.Background(), sess.User.ID); has {
		t.Fatal("the server made a key at sign-up")
	}
}

func TestKeysTwoFA(t *testing.T) {
	env, _, clk := startTwoFA(t)
	u := env.User("carl@uplance.test", pw)
	w := signIn(t, env, hostMain, "carl@uplance.test", pw)
	secret, _ := enrollTOTP(t, w, clk, pw, "")

	// Retire the key, so the next sign-in makes one: its recovery key must
	// only come with the second step.
	if err := env.App.Keys.Retire(context.Background(), u.ID); err != nil {
		t.Fatal(err)
	}
	w2 := newWeb(t, env, hostMain)
	var raw map[string]any
	if code, e := w2.post("/api/auth/login", map[string]string{"email": "carl@uplance.test", "password": pw}, &raw); code != http.StatusOK || raw["mfaRequired"] != true {
		t.Fatalf("password step: HTTP %d %+v %+v", code, raw, e)
	}
	if _, ok := raw["recoveryKey"]; ok {
		t.Fatal("recovery key before the second factor")
	}
	// Someone with only the password creates nothing.
	if keys, _ := env.App.Store.UserKeys(context.Background(), u.ID); len(keys) != 1 || keys[0].Active {
		t.Fatalf("key made before the second factor: %+v", keys)
	}
	var sess httpapi.SessionDTO
	if code, e := w2.post("/api/auth/mfa/verify", map[string]string{"mfaToken": raw["mfaToken"].(string), "code": clk.code(t, secret)}, &sess); code != http.StatusOK {
		t.Fatalf("second step: HTTP %d %+v", code, e)
	}
	clk.step()
	if sess.RecoveryKey == "" {
		t.Fatal("no recovery key after the second step")
	}
	w2.c.CSRF = sess.CSRFToken
	var st keysStatus
	if code, _ := w2.get("/api/keys/status", &st); code != http.StatusOK || !st.Unlocked || st.Generations != 2 {
		t.Fatalf("status after 2FA sign-in: HTTP %d %+v", code, st)
	}
	if env.App.Keys.TakeMFA(raw["mfaToken"].(string)) != nil {
		t.Fatal("the held unlock outlived the second step")
	}
}

func TestKeysAppPasswordsAndMailApps(t *testing.T) {
	env, _ := start(t)
	ctx := context.Background()
	u := env.User("dora@uplance.test", pw)
	c, _ := login(t, env, u.AccountNumber, pw)
	box := sealed(t, env, u.ID, "for the phone")

	var ap struct {
		AppPassword struct {
			ID int64 `json:"id"`
		} `json:"appPassword"`
		Password string `json:"password"`
	}
	if code := c.Post("/api/account/app-passwords", map[string]string{"name": "Phone", "password": pw}, &ap); code != http.StatusCreated {
		t.Fatalf("app password: HTTP %d", code)
	}
	slots, err := env.App.Store.KeySlots(ctx, u.ID, crypt.SlotApp, store.AppSlotRef(ap.AppPassword.ID))
	if err != nil || len(slots) != 1 {
		t.Fatalf("app slots: %d %v", len(slots), err)
	}
	if !opens(t, env, u, ap.Password, box, "for the phone") {
		t.Fatal("the app password does not open the mailbox")
	}
	if _, err := env.App.Auth.AuthenticateProtocol(ctx, "imap", u.Email, ap.Password, "192.0.2.1"); err != nil {
		t.Fatalf("imap with the app password: %v", err)
	}

	// Mail apps off: needs the password, deletes app passwords, refuses protocol logins.
	var e apptest.APIError
	if code := c.Do(http.MethodPut, "/api/keys/mail-apps", map[string]any{"enabled": false, "password": "wrong password"}, nil, &e); code != http.StatusUnprocessableEntity {
		t.Fatalf("mail apps off with a wrong password: HTTP %d", code)
	}
	var st keysStatus
	if code := c.Put("/api/keys/mail-apps", map[string]any{"enabled": false, "password": pw}, &st); code != http.StatusOK || st.MailApps {
		t.Fatalf("mail apps off: HTTP %d %+v", code, st)
	}
	if aps, _ := env.App.Store.ListAppPasswords(ctx, u.ID); len(aps) != 0 {
		t.Fatalf("%d app passwords survived mail apps off", len(aps))
	}
	if slots, _ := env.App.Store.KeySlots(ctx, u.ID, crypt.SlotApp, ""); len(slots) != 0 {
		t.Fatalf("%d app slots survived mail apps off", len(slots))
	}
	for _, proto := range []string{"imap", "smtp", "dav"} {
		if _, err := env.App.Auth.AuthenticateProtocol(ctx, proto, u.Email, pw, "192.0.2.1"); !errors.Is(err, auth.ErrMailAppsOff) {
			t.Fatalf("%s with mail apps off: %v", proto, err)
		}
	}
	if code := c.Do(http.MethodPost, "/api/account/app-passwords", map[string]string{"name": "Phone", "password": pw}, nil, &e); code != http.StatusConflict || e.Error.Code != "mail_apps_off" {
		t.Fatalf("app password with mail apps off: HTTP %d %+v", code, e)
	}
	if code := c.Put("/api/keys/mail-apps", map[string]any{"enabled": true, "password": pw}, &st); code != http.StatusOK || !st.MailApps {
		t.Fatalf("mail apps on: HTTP %d %+v", code, st)
	}
	if _, err := env.App.Auth.AuthenticateProtocol(ctx, "imap", u.Email, pw, "192.0.2.1"); err != nil {
		t.Fatalf("imap with mail apps on: %v", err)
	}
}

func TestKeysPasswordChange(t *testing.T) {
	env, _ := start(t)
	u := env.User("emil@uplance.test", pw)
	c, _ := login(t, env, u.AccountNumber, pw)
	box := sealed(t, env, u.ID, "old mail")
	if code := c.Post("/api/auth/password", map[string]string{"currentPassword": pw, "newPassword": "a changed password"}, nil); code != http.StatusNoContent {
		t.Fatalf("change: HTTP %d", code)
	}
	if !opens(t, env, u, "a changed password", box, "old mail") {
		t.Fatal("the new password does not open the old mail")
	}
	if opens(t, env, u, pw, box, "old mail") {
		t.Fatal("the old password still opens the mailbox")
	}
	if !status(t, c).Unlocked {
		t.Fatal("the current session got locked by the change")
	}
	c2, s2 := login(t, env, u.AccountNumber, "a changed password")
	if s2.RecoveryKey != "" || !status(t, c2).Unlocked {
		t.Fatal("sign-in after the change")
	}
}

func TestKeysSelfServiceReset(t *testing.T) {
	env, out := start(t)
	ctx := context.Background()
	// An account still on sign-in v1 (these resets are the v1 form; sign-up
	// makes v2 accounts only): its first sign-in makes the key.
	u := env.User("fritz@uplance.test", pw)
	addr := "fritz@elsewhere.test"
	if err := env.App.Store.UpdateUser(ctx, u.ID, store.UserUpdate{RecoveryEmail: &addr}); err != nil {
		t.Fatal(err)
	}
	var s0 httpapi.SessionDTO
	if code := env.Client().Post("/api/auth/login", map[string]string{"email": "fritz@uplance.test", "password": pw}, &s0); code != http.StatusOK || s0.RecoveryKey == "" {
		t.Fatalf("first sign-in: HTTP %d", code)
	}
	box1 := sealed(t, env, u.ID, "first mail")

	reset := func(n int, body map[string]string) (int, httpapi.SessionDTO, apptest.APIError) {
		anon := env.Client()
		if code := anon.Post("/api/auth/recover", map[string]string{"email": "fritz@uplance.test"}, nil); code != http.StatusNoContent {
			t.Fatalf("recover: HTTP %d", code)
		}
		_, tok := out.waitToken(t, "fritz@elsewhere.test", n)
		body["token"] = tok
		var sess httpapi.SessionDTO
		var e apptest.APIError
		code := anon.Do(http.MethodPost, "/api/auth/recover/reset", body, &sess, &e)
		if code == http.StatusUnprocessableEntity {
			// The link stays valid after a wrong recovery key: try it without.
			delete(body, "recoveryKey")
			var e2 apptest.APIError
			if code2 := anon.Do(http.MethodPost, "/api/auth/recover/reset", body, &sess, &e2); code2 != http.StatusOK {
				t.Fatalf("reset after a wrong recovery key: HTTP %d %+v", code2, e2)
			}
		}
		return code, sess, e
	}

	// With the recovery key: same key, the new password opens the old mail.
	code, sess, e := reset(1, map[string]string{"password": "second password", "recoveryKey": s0.RecoveryKey})
	if code != http.StatusOK || sess.RecoveryKey != "" {
		t.Fatalf("reset with recovery key: HTTP %d %+v %+v", code, sess, e)
	}
	if !opens(t, env, u, "second password", box1, "first mail") {
		t.Fatal("after a reset with the recovery key the old mail is locked")
	}

	// A wrong recovery key is refused without using up the link.
	code, _, e = reset(2, map[string]string{"password": "third password", "recoveryKey": crypt.NewRecoveryKey()})
	if code != http.StatusUnprocessableEntity || e.Error.Fields["recoveryKey"] == "" {
		t.Fatalf("reset with a wrong recovery key: HTTP %d %+v", code, e)
	}
	// (reset() then reset without the key: that made generation 2.)
	keys, _ := env.App.Store.UserKeys(ctx, u.ID)
	if len(keys) != 2 {
		t.Fatalf("keys after a reset without recovery key: %d", len(keys))
	}
	if opens(t, env, u, "third password", box1, "first mail") {
		t.Fatal("the new generation opens mail sealed to the old one")
	}
	box2 := sealed(t, env, u.ID, "second mail")
	if !opens(t, env, u, "third password", box2, "second mail") {
		t.Fatal("the new password does not open new mail")
	}

	// Without the recovery key: the answer carries the new one.
	code, sess, e = reset(3, map[string]string{"password": "fourth password"})
	if code != http.StatusOK || sess.RecoveryKey == "" {
		t.Fatalf("reset without recovery key: HTTP %d %+v %+v", code, sess, e)
	}
	// The old password and the old recovery key still open generation 1.
	if got, _ := env.App.Keys.UnlockPassword(ctx, u.ID, "second password"); len(got) != 1 || got[0].Generation != 1 {
		t.Fatalf("old password no longer opens generation 1: %+v", got)
	}
	if got, _ := env.App.Keys.UnlockRecovery(ctx, u.ID, s0.RecoveryKey); len(got) != 1 || got[0].Generation != 1 {
		t.Fatalf("old recovery key no longer opens generation 1: %+v", got)
	}
}
