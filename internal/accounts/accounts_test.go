package accounts_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	_ "uplancemail/internal/accounts"
	"uplancemail/internal/apptest"
	"uplancemail/internal/config"
	"uplancemail/internal/crypt"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// ---------------------------------------------------------------- fakes

type sentMail struct {
	To      string
	From    string
	Headers string
	Body    string
}

type fakeOutbound struct {
	mu   sync.Mutex
	sent []sentMail
}

func (f *fakeOutbound) Submit(_ context.Context, sub submit.Submission) (submit.Receipt, error) {
	if sub.Kind != submit.KindSystem {
		return submit.Receipt{}, submit.ErrSenderRefused
	}
	r, err := sub.Message.Open()
	if err != nil {
		return submit.Receipt{}, err
	}
	defer r.Close()
	raw, _ := io.ReadAll(r)
	head, body, _ := bytes.Cut(raw, []byte("\r\n\r\n"))
	dec, _ := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body)))
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, to := range sub.Rcpts {
		f.sent = append(f.sent, sentMail{To: to, From: sub.MailFrom, Headers: string(head), Body: string(dec)})
	}
	return submit.Receipt{ID: int64(len(f.sent))}, nil
}

func (f *fakeOutbound) SubmitTx(ctx context.Context, _ *store.Tx, sub submit.Submission) (submit.Receipt, error) {
	return f.Submit(ctx, sub)
}

var tokenRe = regexp.MustCompile(`token=([A-Za-z0-9_-]+)`)

// subjectOf is the decoded Subject of a sent mail.
func subjectOf(m sentMail) string {
	for _, line := range strings.Split(m.Headers, "\r\n") {
		if v, ok := strings.CutPrefix(line, "Subject: "); ok {
			s, err := new(mime.WordDecoder).DecodeHeader(v)
			if err != nil {
				return v
			}
			return s
		}
	}
	return ""
}

// waitMail waits for the n-th (1-based) mail to `to` and returns its token.
func (f *fakeOutbound) waitToken(t *testing.T, to string, n int) (sentMail, string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		var got []sentMail
		for _, m := range f.sent {
			if m.To == to {
				got = append(got, m)
			}
		}
		f.mu.Unlock()
		if len(got) >= n {
			m := got[n-1]
			match := tokenRe.FindStringSubmatch(m.Body)
			if match == nil {
				t.Fatalf("no token in mail to %s: %q", to, m.Body)
			}
			return m, match[1]
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no mail #%d to %s", n, to)
	return sentMail{}, ""
}

func (f *fakeOutbound) count(to string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, m := range f.sent {
		if m.To == to {
			n++
		}
	}
	return n
}

func start(t *testing.T, opts ...apptest.Option) (*apptest.Env, *fakeOutbound) {
	t.Helper()
	env := apptest.Start(t, opts...)
	env.Domain("uplance.test")
	out := &fakeOutbound{}
	env.App.Outbound.Set(out)
	return env, out
}

type signupBody = map[string]any

func signupReq(local, pw string) signupBody {
	return signupBody{"localPart": local, "domain": "uplance.test", "password": pw, "displayName": "Test Person", "acceptTerms": true}
}

// signupV2 turns a request with a password into what the browser sends
// (sign-up v2 is the only kind): the auth key derived from the password
// under a new salt and the sign-up config's KDF, and no password. It
// returns the browser's keys.
func signupV2(t *testing.T, env *apptest.Env, body signupBody) browserKeys {
	t.Helper()
	password, _ := body["password"].(string)
	delete(body, "password")
	var cfg struct {
		KDF json.RawMessage `json:"kdf"`
	}
	if code := env.Client().Get("/api/auth/signup/config", &cfg); code != http.StatusOK {
		t.Fatalf("signup config: HTTP %d", code)
	}
	salt := crypt.NewSalt()
	bk := deriveKeys(t, password, salt, cfg.KDF)
	body["authKey"], body["salt"], body["kdf"] = bk.authKey, salt, cfg.KDF
	return bk
}

func signup(t *testing.T, env *apptest.Env, body signupBody) (*apptest.Client, int, apptest.APIError) {
	t.Helper()
	if _, ok := body["authKey"]; !ok {
		signupV2(t, env, body)
	}
	c := env.Client()
	var sess httpapi.SessionDTO
	var e apptest.APIError
	status := c.Do(http.MethodPost, "/api/auth/signup", body, &sess, &e)
	c.CSRF = sess.CSRFToken
	return c, status, e
}

const pw = "correct horse battery"

// ---------------------------------------------------------------- signup

func TestSignup(t *testing.T) {
	env, _ := start(t)
	anon := env.Client()

	var cfg struct {
		Enabled          bool
		Domains          []string
		TurnstileSiteKey string
	}
	if anon.Get("/api/auth/signup/config", &cfg); !cfg.Enabled || len(cfg.Domains) != 1 || cfg.Domains[0] != "uplance.test" || cfg.TurnstileSiteKey != "" {
		t.Fatalf("config = %+v", cfg)
	}

	check := func(local, want string) {
		t.Helper()
		var res struct {
			Available bool
			Reason    string
		}
		anon.Get("/api/auth/signup/check?localPart="+local+"&domain=uplance.test", &res)
		if res.Reason != want || res.Available != (want == "") {
			t.Errorf("check %q = %+v, want reason %q", local, res, want)
		}
	}
	check("alice", "")
	check("postmaster", "reserved")
	check("ab", "invalid")
	check("a%2Bb", "not_allowed") // "+" is subaddressing, never part of a new address
	check("a..b", "invalid")

	c, status, e := signup(t, env, signupReq("Alice", pw))
	if status != http.StatusOK {
		t.Fatalf("signup: %d %+v", status, e)
	}
	var me httpapi.SessionDTO
	if c.Get("/api/me", &me); me.User.Email != "alice@uplance.test" || me.User.DisplayName != "Test Person" {
		t.Fatalf("me = %+v", me)
	}
	check("alice", "taken")
	// "alice+x" would catch the mail meant for alice's tagged address.
	check("alice%2Bx", "not_allowed")
	if _, status, e = signup(t, env, signupReq("alice+x", pw)); status != http.StatusUnprocessableEntity ||
		!strings.Contains(e.Error.Fields["localPart"], "+") {
		t.Errorf("plus: %d %+v", status, e)
	}

	if _, status, e = signup(t, env, signupReq("alice", pw)); status != http.StatusConflict || e.Error.Code != "address_taken" {
		t.Errorf("duplicate: %d %+v", status, e)
	}
	// The password rules are the browser's (sign-up v2); a request without
	// an auth key (a password, the v1 sign-up) makes no account at all.
	if _, status, e = signup(t, env, signupBody{"localPart": "bob", "domain": "uplance.test", "password": pw, "acceptTerms": true,
		"authKey": nil}); status != http.StatusBadRequest || e.Error.Code != "needs_v2" {
		t.Errorf("v1 sign-up: %d %+v", status, e)
	}
	if _, err := env.App.Store.UserByEmail(context.Background(), "bob@uplance.test"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("v1 sign-up made an account: %v", err)
	}
	b0 := signupReq("bob", pw)
	b0["authKey"] = make([]byte, 16) // incomplete
	if _, status, e = signup(t, env, b0); status != http.StatusUnprocessableEntity || e.Error.Fields["password"] == "" {
		t.Errorf("incomplete v2 sign-up: %d %+v", status, e)
	}
	if _, status, e = signup(t, env, signupReq("admin", pw)); status != http.StatusUnprocessableEntity || e.Error.Fields["localPart"] == "" {
		t.Errorf("reserved: %d %+v", status, e)
	}
	b := signupReq("bob", pw)
	b["acceptTerms"] = false
	if _, status, e = signup(t, env, b); status != http.StatusUnprocessableEntity || e.Error.Fields["acceptTerms"] == "" {
		t.Errorf("terms: %d %+v", status, e)
	}
	b = signupReq("bob", pw)
	b["domain"] = "elsewhere.test"
	if _, status, e = signup(t, env, b); status != http.StatusUnprocessableEntity || e.Error.Fields["domain"] == "" {
		t.Errorf("domain: %d %+v", status, e)
	}

	// The global switch.
	if err := env.App.Store.SetSetting(context.Background(), store.SettingSignupEnabled, "0"); err != nil {
		t.Fatal(err)
	}
	if _, status, e = signup(t, env, signupReq("carol", pw)); status != http.StatusForbidden || e.Error.Code != "signup_disabled" {
		t.Errorf("disabled: %d %+v", status, e)
	}
}

func TestSignupLimits(t *testing.T) {
	t.Run("per client", func(t *testing.T) {
		env, _ := start(t)
		for i, name := range []string{"one", "two", "three"} {
			if _, status, e := signup(t, env, signupReq(name, pw)); status != http.StatusOK {
				t.Fatalf("signup %d: %d %+v", i, status, e)
			}
		}
		if _, status, e := signup(t, env, signupReq("four", pw)); status != http.StatusTooManyRequests || e.Error.Code != "rate_limited" {
			t.Fatalf("4th signup: %d %+v", status, e)
		}
	})
	t.Run("global", func(t *testing.T) {
		env, _ := start(t, apptest.WithEnv("UPLANCEMAIL_ACCOUNTS_SIGNUP_PER_IP_DAY", "100"),
			apptest.WithEnv("UPLANCEMAIL_ACCOUNTS_SIGNUP_PER_HOUR", "2"))
		for _, name := range []string{"one", "two"} {
			if _, status, _ := signup(t, env, signupReq(name, pw)); status != http.StatusOK {
				t.Fatalf("signup %s: %d", name, status)
			}
		}
		if _, status, _ := signup(t, env, signupReq("three", pw)); status != http.StatusTooManyRequests {
			t.Fatalf("over global cap: %d", status)
		}
		// The runtime setting overrides the environment.
		_ = env.App.Store.SetSetting(context.Background(), "accounts.signup.per_hour", "5")
		if _, status, _ := signup(t, env, signupReq("three", pw)); status != http.StatusOK {
			t.Fatalf("after raising the cap: %d", status)
		}
	})
	t.Run("attempts", func(t *testing.T) {
		env, _ := start(t)
		var status int
		for i := 0; i < 21; i++ {
			_, status, _ = signup(t, env, signupReq("x", pw)) // invalid every time
		}
		if status != http.StatusTooManyRequests {
			t.Fatalf("21st attempt: %d", status)
		}
	})
}

func TestSignupCaptcha(t *testing.T) {
	env, _ := start(t, apptest.WithEnv("UPLANCEMAIL_ACCOUNTS_TURNSTILE_SECRET", "secret"),
		apptest.WithEnv("UPLANCEMAIL_ACCOUNTS_TURNSTILE_SITEKEY", "site-key"))
	var cfg struct{ TurnstileSiteKey string }
	if env.Client().Get("/api/auth/signup/config", &cfg); cfg.TurnstileSiteKey != "site-key" {
		t.Fatalf("site key = %q", cfg.TurnstileSiteKey)
	}
	if _, status, e := signup(t, env, signupReq("alice", pw)); status != http.StatusBadRequest || e.Error.Code != "captcha_required" {
		t.Errorf("no token: %d %+v", status, e)
	}
	b := signupReq("alice", pw)
	b["captchaToken"] = "fail"
	if _, status, e := signup(t, env, b); status != http.StatusBadRequest || e.Error.Code != "captcha_failed" {
		t.Errorf("bad token: %d %+v", status, e)
	}
	b["captchaToken"] = "ok"
	if _, status, e := signup(t, env, b); status != http.StatusOK {
		t.Errorf("good token: %d %+v", status, e)
	}
}

// ---------------------------------------------------------------- recovery

func TestRecovery(t *testing.T) {
	env, out := start(t)
	b := signupReq("alice", pw)
	b["recoveryEmail"] = "alice@elsewhere.test"
	c, status, e := signup(t, env, b)
	if status != http.StatusOK {
		t.Fatalf("signup: %d %+v", status, e)
	}
	m, token := out.waitToken(t, "alice@elsewhere.test", 1)
	if m.From != "noreply@uplance.test" || !strings.Contains(m.Body, "/verify?") {
		t.Fatalf("confirmation mail: %+v", m)
	}
	// web.language is automatic: system mail is German.
	if s := subjectOf(m); s != "Bestätige deine Wiederherstellungsadresse" || !strings.HasPrefix(m.Body, "Hallo,") {
		t.Errorf("confirmation mail not German: %q %q", s, m.Body)
	}
	var acct struct{ RecoveryEmail, RecoveryEmailPending string }
	if c.Get("/api/account", &acct); acct.RecoveryEmail != "" || acct.RecoveryEmailPending != "alice@elsewhere.test" {
		t.Fatalf("before confirm: %+v", acct)
	}
	anon := env.Client()
	if status := anon.Post("/api/auth/recover/confirm", map[string]string{"token": token}, nil); status != http.StatusOK {
		t.Fatalf("confirm: %d", status)
	}
	if status := anon.Post("/api/auth/recover/confirm", map[string]string{"token": token}, nil); status != http.StatusBadRequest {
		t.Fatalf("confirm twice: %d", status)
	}
	if c.Get("/api/account", &acct); acct.RecoveryEmail != "alice@elsewhere.test" || acct.RecoveryEmailPending != "" {
		t.Fatalf("after confirm: %+v", acct)
	}

	// Unknown accounts look the same.
	if status := anon.Post("/api/auth/recover", map[string]string{"email": "nobody@uplance.test"}, nil); status != http.StatusNoContent {
		t.Fatalf("unknown: %d", status)
	}
	// English for an account that chose English.
	if status := c.Put("/api/settings/preferences", map[string]any{"language": "en"}, nil); status != http.StatusOK {
		t.Fatalf("language: %d", status)
	}
	if status := anon.Post("/api/auth/recover", map[string]string{"email": "alice@uplance.test"}, nil); status != http.StatusNoContent {
		t.Fatalf("request: %d", status)
	}
	m, token = out.waitToken(t, "alice@elsewhere.test", 2)
	if !strings.Contains(m.Body, "/reset?token=") || !strings.Contains(m.Headers, "Reset your password") {
		t.Fatalf("reset mail: %+v", m)
	}
	var peek struct{ Email string }
	if status := anon.Post("/api/auth/recover/token", map[string]string{"token": token}, &peek); status != http.StatusOK || peek.Email != "alice@uplance.test" {
		t.Fatalf("peek: %d %+v", status, peek)
	}
	var ae apptest.APIError
	if status := anon.Do(http.MethodPost, "/api/auth/recover/reset", map[string]string{"token": token, "password": "x"}, nil, &ae); status != http.StatusUnprocessableEntity {
		t.Fatalf("weak reset: %d", status)
	}
	// The account is on sign-in v2 (sign-up v2): the browser sends the new
	// password's auth key and salt.
	newSalt := crypt.NewSalt()
	var kdf struct {
		KDF json.RawMessage `json:"kdf"`
	}
	env.Client().Get("/api/auth/signup/config", &kdf)
	nk := deriveKeys(t, "a brand new password", newSalt, kdf.KDF)
	var sess httpapi.SessionDTO
	if status := anon.Post("/api/auth/recover/reset", map[string]any{"token": token, "authKey": nk.authKey, "salt": newSalt}, &sess); status != http.StatusOK || sess.User.Email != "alice@uplance.test" {
		t.Fatalf("reset: %d %+v", status, sess)
	}
	if status := anon.Post("/api/auth/recover/reset", map[string]any{"token": token, "authKey": nk.authKey, "salt": newSalt}, nil); status != http.StatusBadRequest {
		t.Fatalf("token reuse: %d", status)
	}
	if status := c.Get("/api/me", nil); status != http.StatusUnauthorized {
		t.Fatalf("old session survived the reset: %d", status)
	}
	signInV2(t, env, "alice@uplance.test", "a brand new password")

	// Per-account cap: 3 reset mails an hour (one already sent), per-client cap 5 requests.
	for i := 0; i < 3; i++ {
		anon.Post("/api/auth/recover", map[string]string{"email": "alice@uplance.test"}, nil)
	}
	// The mails go out asynchronously: wait until the expected ones arrived
	// (slow under -race), then a moment longer so an extra one would show.
	for deadline := time.Now().Add(10 * time.Second); out.count("alice@elsewhere.test") < 4 && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if n := out.count("alice@elsewhere.test"); n != 4 { // confirm + 3 resets
		t.Errorf("mails = %d, want 4", n)
	}
	if status := anon.Post("/api/auth/recover", map[string]string{"email": "alice@uplance.test"}, nil); status != http.StatusTooManyRequests {
		t.Errorf("6th request from one client: %d", status)
	}
}

// ---------------------------------------------------------------- account

func TestPasswordAndSessions(t *testing.T) {
	env, _ := start(t)
	env.User("alice@uplance.test", pw)
	c := env.Login("alice@uplance.test", pw)
	other := env.Login("alice@uplance.test", pw)

	var sessions []struct {
		ID      string
		Current bool
	}
	if c.Get("/api/account/sessions", &sessions); len(sessions) != 2 {
		t.Fatalf("sessions = %+v", sessions)
	}
	var e apptest.APIError
	if status := c.Do(http.MethodPost, "/api/auth/password", map[string]string{"currentPassword": "wrong", "newPassword": "new password 123"}, nil, &e); status != http.StatusUnprocessableEntity || e.Error.Fields["currentPassword"] == "" ||
		e.Error.FieldCodes["currentPassword"] != "current_password_wrong" {
		t.Fatalf("wrong current: %d %+v", status, e)
	}
	if status := c.Post("/api/auth/password", map[string]string{"currentPassword": pw, "newPassword": "new password 123"}, nil); status != http.StatusNoContent {
		t.Fatalf("change: %d", status)
	}
	if other.Get("/api/me", nil) != http.StatusUnauthorized {
		t.Fatal("other session survived")
	}
	if c.Get("/api/me", nil) != http.StatusOK {
		t.Fatal("current session ended")
	}
	third := env.Login("alice@uplance.test", "new password 123")
	c.Get("/api/account/sessions", &sessions)
	for _, s := range sessions {
		if s.Current {
			if c.Delete("/api/account/sessions/"+s.ID) != http.StatusBadRequest {
				t.Error("revoking the current session")
			}
		} else if c.Delete("/api/account/sessions/"+s.ID) != http.StatusNoContent {
			t.Error("revoke")
		}
	}
	if third.Get("/api/me", nil) != http.StatusUnauthorized {
		t.Fatal("revoked session still works")
	}
	if c.Delete("/api/account/sessions/nope") != http.StatusNotFound {
		t.Error("unknown session")
	}

	// Wrong-password guesses are capped.
	var status int
	for i := 0; i < 11; i++ {
		status = c.Do(http.MethodPost, "/api/auth/password", map[string]string{"currentPassword": "wrong", "newPassword": "new password 456"}, nil, nil)
	}
	if status != http.StatusTooManyRequests {
		t.Errorf("11th wrong password: %d", status)
	}
}

func TestAccountProfileAppPasswordsDelete(t *testing.T) {
	env, _ := start(t)
	env.User("alice@uplance.test", pw)
	c := env.Login("alice@uplance.test", pw)

	var acct struct {
		DisplayName string
		Tier        struct{ Name string }
	}
	if status := c.Patch("/api/account", map[string]string{"displayName": "Alice A."}, &acct); status != http.StatusOK || acct.DisplayName != "Alice A." {
		t.Fatalf("patch: %d %+v", status, acct)
	}
	var created struct {
		AppPassword struct{ ID int64 }
		Password    string
	}
	// A stolen session alone cannot make one: it signs in without the
	// second factor and survives the session.
	for _, wrong := range []string{"", "not the password"} {
		var e apptest.APIError
		if status := c.Do(http.MethodPost, "/api/account/app-passwords", map[string]string{"name": "Phone", "password": wrong}, nil, &e); status != http.StatusUnprocessableEntity || e.Error.Fields["password"] == "" {
			t.Fatalf("app password without the account password: %d %+v", status, e)
		}
	}
	if status := c.Post("/api/account/app-passwords", map[string]string{"name": "Phone", "password": pw}, &created); status != http.StatusCreated || created.Password == "" {
		t.Fatalf("create app password: %d %+v", status, created)
	}
	if _, err := env.App.Auth.AuthenticateProtocol(context.Background(), "imap", "alice@uplance.test", created.Password, "127.0.0.1"); err != nil {
		t.Fatalf("app password does not work: %v", err)
	}
	var list []map[string]any
	if c.Get("/api/account/app-passwords", &list); len(list) != 1 || list[0]["name"] != "Phone" {
		t.Fatalf("list = %+v", list)
	}
	if c.Delete("/api/account/app-passwords/"+itoa(created.AppPassword.ID)) != http.StatusNoContent {
		t.Fatal("delete app password")
	}
	var storage struct {
		Mailboxes []struct{ Name string }
	}
	if c.Get("/api/account/storage", &storage); len(storage.Mailboxes) == 0 {
		t.Fatal("no mailboxes in storage")
	}

	if status := c.Do(http.MethodPost, "/api/account/delete", map[string]string{"password": "wrong"}, nil, nil); status != http.StatusUnprocessableEntity {
		t.Fatalf("delete with wrong password: %d", status)
	}
	if status := c.Do(http.MethodPost, "/api/account/delete", map[string]string{"password": pw}, nil, nil); status != http.StatusNoContent {
		t.Fatalf("delete: %d", status)
	}
	if _, err := env.App.Store.UserByEmail(context.Background(), "alice@uplance.test"); err == nil {
		t.Fatal("user still exists")
	}

	env.Admin("root@uplance.test", pw)
	admin := env.Login("root@uplance.test", pw)
	if status := admin.Do(http.MethodPost, "/api/account/delete", map[string]string{"password": pw}, nil, nil); status != http.StatusBadRequest {
		t.Fatalf("admin self-delete: %d", status)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// ---------------------------------------------------------------- settings

func TestSettings(t *testing.T) {
	env, out := start(t, apptest.WithConfig(func(cfg *config.Config) {
		// Not bound in this test binary (imap/outbound are not linked); only shown.
		cfg.IMAPAddr, cfg.IMAPSAddr, cfg.SubmissionAddr, cfg.SubmissionsAddr = "127.0.0.1:1143", "127.0.0.1:1993", "127.0.0.1:1587", "127.0.0.1:1465"
	}))
	env.User("alice@uplance.test", pw)
	c := env.Login("alice@uplance.test", pw)

	// identities
	var ids []struct {
		ID        int64
		Email     string
		IsDefault bool
	}
	if c.Get("/api/settings/identities", &ids); len(ids) != 1 || !ids[0].IsDefault {
		t.Fatalf("identities = %+v", ids)
	}
	var e apptest.APIError
	if status := c.Do(http.MethodPost, "/api/settings/identities", map[string]any{"email": "ceo@bank.test"}, nil, &e); status != http.StatusUnprocessableEntity {
		t.Fatalf("foreign identity: %d", status)
	}
	// A second identity for the same address: a code the web app translates.
	e = apptest.APIError{}
	if status := c.Do(http.MethodPost, "/api/settings/identities", map[string]any{"email": ids[0].Email}, nil, &e); status != http.StatusConflict ||
		e.Error.Code != "identity_exists" || strings.Contains(e.Error.Message, "store:") {
		t.Fatalf("duplicate identity: %d %+v", status, e)
	}
	if c.Delete("/api/settings/identities/"+itoa(ids[0].ID)) != http.StatusBadRequest {
		t.Error("deleting the default identity")
	}
	var addrs struct{ Addresses []struct{ Email string } }
	if c.Get("/api/settings/addresses", &addrs); len(addrs.Addresses) != 1 {
		t.Fatalf("addresses = %+v", addrs)
	}

	// signatures: HTML is sanitized
	var sig struct {
		ID         int64
		HTML, Text string
	}
	if status := c.Post("/api/settings/signatures", map[string]any{"name": "Work", "html": `<b>Alice</b><script>alert(1)</script>`}, &sig); status != http.StatusCreated {
		t.Fatalf("signature: %d", status)
	}
	if strings.Contains(sig.HTML, "script") || !strings.Contains(sig.Text, "Alice") {
		t.Fatalf("signature not cleaned: %+v", sig)
	}
	if status := c.Put("/api/settings/identities/"+itoa(ids[0].ID), map[string]any{"email": ids[0].Email, "displayName": "Alice", "signatureId": sig.ID, "isDefault": true}, nil); status != http.StatusOK {
		t.Fatalf("identity update: %d", status)
	}

	// vacation
	var vac struct {
		Enabled      bool
		IntervalDays int
	}
	if status := c.Put("/api/settings/vacation", map[string]any{"enabled": true, "subject": "Away", "bodyText": "Back Monday."}, &vac); status != http.StatusOK || !vac.Enabled || vac.IntervalDays != 7 {
		t.Fatalf("vacation: %d %+v", status, vac)
	}
	if status := c.Do(http.MethodPut, "/api/settings/vacation", map[string]any{"enabled": true, "subject": "Away"}, nil, nil); status != http.StatusUnprocessableEntity {
		t.Fatalf("vacation without body: %d", status)
	}

	// forwarding: targets need confirmation
	var fw struct {
		Enabled bool
		Targets []struct {
			Address  string
			Verified bool
		}
	}
	if status := c.Do(http.MethodPut, "/api/settings/forwarding", map[string]any{"enabled": true, "keepCopy": true, "targets": []string{"alice@uplance.test"}}, nil, nil); status != http.StatusUnprocessableEntity {
		t.Fatalf("forward to self: %d", status)
	}
	if status := c.Put("/api/settings/forwarding", map[string]any{"enabled": true, "keepCopy": true, "targets": []string{"Me@Elsewhere.test"}, "password": pw}, &fw); status != http.StatusOK || len(fw.Targets) != 1 || fw.Targets[0].Verified {
		t.Fatalf("forwarding: %d %+v", status, fw)
	}
	// filter forwarding to an unconfirmed address is refused
	filter := map[string]any{"name": "Boss", "enabled": true, "matchAll": true,
		"conditions": []map[string]string{{"field": "from", "op": "contains", "value": "boss"}},
		"actions":    []map[string]string{{"type": "forward", "value": "me@elsewhere.test"}}}
	if status := c.Do(http.MethodPost, "/api/settings/filters", filter, nil, nil); status != http.StatusUnprocessableEntity {
		t.Fatalf("filter forward to unconfirmed: %d", status)
	}
	_, token := out.waitToken(t, "me@elsewhere.test", 1)
	var conf struct{ Address, From string }
	if status := env.Client().Post("/api/settings/forwarding/confirm", map[string]string{"token": token}, &conf); status != http.StatusOK || conf.Address != "me@elsewhere.test" {
		t.Fatalf("confirm forward: %d %+v", status, conf)
	}
	if c.Get("/api/settings/forwarding", &fw); !fw.Targets[0].Verified {
		t.Fatalf("not verified: %+v", fw)
	}
	if c.Post("/api/settings/forwarding/resend", map[string]string{"address": "me@elsewhere.test"}, nil) != http.StatusBadRequest {
		t.Error("resend to a confirmed target")
	}

	// filters
	var f1, f2 struct{ ID int64 }
	if status := c.Post("/api/settings/filters", filter, &f1); status != http.StatusCreated {
		t.Fatalf("filter: %d", status)
	}
	filter["name"] = "News"
	filter["actions"] = []map[string]string{{"type": "move", "value": "News"}}
	if status := c.Post("/api/settings/filters", filter, &f2); status != http.StatusCreated {
		t.Fatalf("filter 2: %d", status)
	}
	var filters []struct {
		ID   int64
		Name string
	}
	if status := c.Put("/api/settings/filters/order", map[string]any{"ids": []int64{f2.ID, f1.ID}}, &filters); status != http.StatusOK || filters[0].ID != f2.ID {
		t.Fatalf("reorder: %d %+v", status, filters)
	}
	if c.Delete("/api/settings/filters/"+itoa(f1.ID)) != http.StatusNoContent {
		t.Error("delete filter")
	}

	// preferences
	var prefs struct {
		Theme      string
		ShowImages bool
		PageSize   int
	}
	if c.Get("/api/settings/preferences", &prefs); prefs.ShowImages || prefs.Theme != "system" {
		t.Fatalf("default prefs: %+v", prefs)
	}
	if status := c.Put("/api/settings/preferences", map[string]any{"theme": "dark", "pageSize": 100}, &prefs); status != http.StatusOK || prefs.Theme != "dark" || prefs.PageSize != 100 {
		t.Fatalf("prefs: %d %+v", status, prefs)
	}
	if status := c.Do(http.MethodPut, "/api/settings/preferences", map[string]any{"theme": "neon"}, nil, nil); status != http.StatusUnprocessableEntity {
		t.Fatalf("bad theme: %d", status)
	}

	// connect
	var conn struct {
		Username string
		IMAP     []struct {
			Host     string
			Port     int
			Security string
		}
		SMTP []struct{ Port int }
	}
	if c.Get("/api/settings/connect", &conn); conn.Username != "alice@uplance.test" || len(conn.IMAP) != 2 || conn.IMAP[0].Security != "SSL/TLS" || len(conn.SMTP) != 2 {
		t.Fatalf("connect = %+v", conn)
	}

	// Settings of another user are out of reach.
	env.User("bob@uplance.test", pw)
	bob := env.Login("bob@uplance.test", pw)
	if bob.Delete("/api/settings/filters/"+itoa(f2.ID)) != http.StatusNotFound {
		t.Error("bob deleted alice's filter")
	}
	if bob.Delete("/api/settings/signatures/"+itoa(sig.ID)) != http.StatusNotFound {
		t.Error("bob deleted alice's signature")
	}
}
