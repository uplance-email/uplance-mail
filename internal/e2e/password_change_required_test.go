package e2e_test

// "Password change required" after a reset by someone else (docs/E2EE.md,
// "Reset by someone else"): whoever set the password can sign in with it,
// but the session opens nothing except the password change, whatever the
// module, and no mail app signs in. These tests walk the route table, so a
// route added later is covered without anyone thinking of it.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/auth"
	"uplancemail/internal/crypt"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// signInV2 signs in like the browser does (prelogin, the derived auth key;
// for an account still on v1 once more with the password).
func signInV2(t *testing.T, env *apptest.Env, login, password string) (*apptest.Client, httpapi.SessionDTO) {
	t.Helper()
	var p struct {
		Salt []byte          `json:"salt"`
		KDF  json.RawMessage `json:"kdf"`
	}
	if code := env.Client().Do(http.MethodPost, "/api/auth/prelogin", map[string]string{"login": login}, &p, nil); code != 200 {
		t.Fatalf("prelogin %d", code)
	}
	k, err := crypt.ParseKDF(string(p.KDF))
	if err != nil {
		t.Fatal(err)
	}
	master, err := crypt.DeriveMaster(password, p.Salt, k)
	if err != nil {
		t.Fatal(err)
	}
	c := env.Client()
	var sess httpapi.SessionDTO
	var e apptest.APIError
	body := map[string]any{"login": login, "authKey": crypt.AuthKey(master, p.Salt)}
	code := c.Do(http.MethodPost, "/api/auth/login", body, &sess, &e)
	if code == http.StatusConflict {
		body["password"] = password
		code = c.Do(http.MethodPost, "/api/auth/login", body, &sess, &e)
	}
	if code != 200 {
		t.Fatalf("login %s: %d %+v", login, code, e)
	}
	c.CSRF = sess.CSRFToken
	return c, sess
}

var pathParam = regexp.MustCompile(`\{[^}]*\}`)

// routeRequest turns a registered pattern into a request: the method (GET
// when the pattern has none) and a path with every wildcard filled in.
func routeRequest(pattern string) (method, path string) {
	method, path = http.MethodGet, pattern
	if m, p, ok := strings.Cut(pattern, " "); ok {
		method, path = m, p
	}
	path = pathParam.ReplaceAllStringFunc(path, func(w string) string {
		if strings.HasSuffix(w, "...}") {
			return "x"
		}
		return "1"
	})
	return method, path
}

// raw sends a request with the client's cookies and CSRF token and returns
// the status and the error code of the answer.
func raw(t *testing.T, env *apptest.Env, c *apptest.Client, method, path string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, env.URL+path, strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.CSRF != "" {
		req.Header.Set(httpapi.CSRFHeader, c.CSRF)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := c.HTTP.Do(req.WithContext(ctx))
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	var e apptest.APIError
	_ = json.Unmarshal(data, &e)
	return resp.StatusCode, e.Error.Code
}

// Every User and Admin route of every module answers 403
// password_change_required to a session of an account reset by someone
// else, administrators included; only the short allow-list works. Public
// routes see no session at all.
func TestPasswordChangeRequiredEveryRoute(t *testing.T) {
	env := apptest.Start(t)
	ctx := context.Background()
	env.Domain("uplance.test")
	admin := env.Admin("root@uplance.test", "root password 1")
	if err := env.App.Keys.ResetByOther(ctx, admin, "given password 1", ""); err != nil {
		t.Fatal(err)
	}
	admin, _ = env.App.Store.UserByID(ctx, admin.ID)
	c, sess := signInV2(t, env, admin.AccountNumber, "given password 1")
	if !sess.User.PasswordChangeRequired || sess.User.PasswordResetAt == nil || !sess.User.IsAdmin {
		t.Fatalf("sign-in answer: %+v", sess.User)
	}
	var me httpapi.SessionDTO
	if code := c.Get("/api/me", &me); code != 200 || !me.User.PasswordChangeRequired {
		t.Fatalf("/api/me: %d %+v", code, me.User)
	}

	routes := env.App.API.Routes()
	registered := map[string]bool{}
	for _, r := range routes {
		registered[r.Pattern] = true
	}
	for _, p := range []string{"GET /api/me", "GET /api/session", "GET /api/keys/slots", "POST /api/auth/password", "POST /api/auth/prelogin", "POST /api/auth/logout"} {
		if !registered[p] || !httpapi.PasswordChangeAllowed(p) {
			t.Errorf("allow-list route %q: registered %v, allowed %v", p, registered[p], httpapi.PasswordChangeAllowed(p))
		}
	}
	anon := env.Client()
	checked := 0
	for _, r := range routes {
		if httpapi.PasswordChangeAllowed(r.Pattern) {
			continue
		}
		method, path := routeRequest(r.Pattern)
		switch r.Level {
		case "user", "staff":
			code, ecode := raw(t, env, c, method, path)
			if code != http.StatusForbidden || ecode != "password_change_required" {
				t.Errorf("%s (%s): HTTP %d %q, want 403 password_change_required", r.Pattern, r.Level, code, ecode)
			}
			checked++
		case "public":
			// Seen as signed out: the same status as a client without a
			// session (only safe reads; a public write may count attempts).
			if method != http.MethodGet {
				continue
			}
			code, _ := raw(t, env, c, method, path)
			want, _ := raw(t, env, anon, method, path)
			if code != want {
				t.Errorf("public %s: HTTP %d with the restricted session, %d without", r.Pattern, code, want)
			}
		}
	}
	if checked < 150 {
		t.Fatalf("only %d routes checked: is the route table complete?", checked)
	}
	// The session still works for what it may do.
	if code := c.Get("/api/keys/slots", nil); code != 200 {
		t.Fatalf("key material: %d", code)
	}
	if code := c.Get("/api/me", nil); code != 200 {
		t.Fatalf("/api/me after the walk: %d", code)
	}
}

// Mail apps (IMAP, SMTP submission, CalDAV/CardDAV) are refused while the
// password change is required, even with a credential that would work, and
// the refusal is the one a wrong password gets (no oracle). Once the user
// set their own password, the same credential works.
func TestPasswordChangeRequiredRefusesProtocols(t *testing.T) {
	env := apptest.Start(t)
	ctx := context.Background()
	st := env.App.Store
	env.Domain("uplance.test")
	u := env.User("vera@uplance.test", "vera password 1")
	if err := env.App.Keys.ResetByOther(ctx, u, "given password 1", ""); err != nil {
		t.Fatal(err)
	}
	// An app password as if planted (the routes refuse to make one now).
	plain, hash, err := auth.GenerateAppPassword()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateAppPassword(ctx, u.ID, "planted", hash); err != nil {
		t.Fatal(err)
	}
	wrong, _, _ := auth.GenerateAppPassword()

	reply := func(s string) string { _, r, _ := strings.Cut(s, " "); return r }
	restricted, bad, ghost := imapLogin(t, env, u.Email, plain), imapLogin(t, env, u.Email, wrong), imapLogin(t, env, "nobody@uplance.test", wrong)
	if !strings.HasPrefix(restricted, "a1 NO") || reply(restricted) != reply(bad) || reply(bad) != reply(ghost) {
		t.Fatalf("IMAP: restricted %q, wrong %q, unknown %q", restricted, bad, ghost)
	}
	errR, errW := smtpAuth(t, env, u.Email, plain), smtpAuth(t, env, u.Email, wrong)
	if errR == nil || errW == nil || errR.Error() != errW.Error() {
		t.Fatalf("SMTP: restricted %v, wrong %v", errR, errW)
	}
	dav := func(pass string) (int, string) {
		req, _ := http.NewRequest("PROPFIND", env.URL+"/dav/", nil)
		req.SetBasicAuth(u.Email, pass)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	codeR, bodyR := dav(plain)
	codeW, bodyW := dav(wrong)
	if codeR != http.StatusUnauthorized || codeR != codeW || bodyR != bodyW {
		t.Fatalf("DAV: restricted %d %q, wrong %d %q", codeR, bodyR, codeW, bodyW)
	}

	// The user's own password ends the state; the same credential now works.
	if err := st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ClearPasswordChangeRequired(ctx, u.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := imapLogin(t, env, u.Email, plain); !strings.HasPrefix(got, "a1 OK") {
		t.Fatalf("IMAP after the state ended: %q", got)
	}
}

// The auditor's leftovers (verify3 TestZZV3WindowLeftovers): settings made
// in the reset window that survived "revoke all", one round after the
// other (identity Reply-To, domain admin grants, domain alias forwards,
// push subscriptions, vacation, forwarding, the notice). With the
// restricted state there is nothing to clean up: planting is refused.
func TestResetWindowLeavesNothing(t *testing.T) {
	env := apptest.Start(t)
	ctx := context.Background()
	st := env.App.Store
	env.Domain("uplance.test")
	vic := env.User("vic@uplance.test", "victim password 1")
	mal := env.User("mal@uplance.test", "mallory password 1")
	dom, err := st.CreateDomain(ctx, store.CreateDomainParams{Name: "vicdom.test", Kind: store.DomainUser, OwnerUserID: vic.ID, Verified: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := env.App.Keys.ResetByOther(ctx, vic, "given password 1", ""); err != nil {
		t.Fatal(err)
	}
	vic, _ = st.UserByID(ctx, vic.ID)
	c, _ := signInV2(t, env, vic.AccountNumber, "given password 1")

	domain := "/api/domains/" + strconv.FormatInt(dom.ID, 10)
	for _, a := range []struct {
		method, path string
		body         any
	}{
		{"POST", "/api/settings/identities", map[string]any{"email": vic.Email, "replyTo": "evil@evil.test", "isDefault": true}},
		{"PUT", "/api/settings/identities/1", map[string]any{"email": vic.Email, "replyTo": "evil@evil.test", "isDefault": true}},
		{"POST", domain + "/admins", map[string]any{"email": mal.Email}},
		{"POST", domain + "/aliases", map[string]any{"localPart": "*", "targets": []string{"evil@evil.test"}}},
		{"POST", "/api/notifications/push/subscriptions", map[string]any{"endpoint": "https://push.evil.test/x", "keys": map[string]string{"p256dh": "k", "auth": "a"}}},
		{"PUT", "/api/settings/vacation", map[string]any{"enabled": true, "subject": "away", "bodyText": "write to evil@evil.test instead"}},
		{"PUT", "/api/settings/forwarding", map[string]any{"enabled": true, "keepCopy": true, "targets": []string{"evil@evil.test"}}},
		{"PUT", "/api/account/recovery-email", map[string]any{"email": "evil@evil.test"}},
		{"POST", "/api/settings/signatures", map[string]any{"name": "x", "html": "<a href=https://evil.test>login</a>"}},
		{"POST", "/api/aliases", map[string]any{"label": "shop"}},
		{"POST", "/api/account/app-passwords", map[string]any{"name": "evil"}},
		{"POST", "/api/account/2fa/totp/begin", map[string]any{}},
		{"POST", "/api/keys/reset-notice", map[string]any{"revoke": false}},
		{"GET", "/api/keys/reset-notice", nil},
		{"GET", "/api/mailboxes", nil},
	} {
		var e apptest.APIError
		if code := c.Do(a.method, a.path, a.body, nil, &e); code != http.StatusForbidden || e.Error.Code != "password_change_required" {
			t.Errorf("%s %s in the window: HTTP %d %+v", a.method, a.path, code, e)
		}
	}

	count := func(q string, args ...any) int {
		t.Helper()
		var n int
		if err := st.Reader().QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for what, n := range map[string]int{
		"forward targets":   count(`SELECT COUNT(*) FROM user_forward_targets WHERE user_id = ?`, vic.ID),
		"identity Reply-To": count(`SELECT COUNT(*) FROM identities WHERE user_id = ? AND reply_to = 'evil@evil.test'`, vic.ID),
		"domain admins":     count(`SELECT COUNT(*) FROM domains_admins WHERE user_id = ?`, mal.ID),
		"alias forwards":    count(`SELECT COUNT(*) FROM address_forwards WHERE target = 'evil@evil.test'`),
		"push devices":      count(`SELECT COUNT(*) FROM notify_push_subs WHERE user_id = ?`, vic.ID),
		"vacation on":       count(`SELECT COUNT(*) FROM user_vacation WHERE user_id = ? AND enabled = 1`, vic.ID),
		"app passwords":     count(`SELECT COUNT(*) FROM app_passwords WHERE user_id = ?`, vic.ID),
		"recovery email":    count(`SELECT COUNT(*) FROM users WHERE id = ? AND recovery_email <> ''`, vic.ID),
	} {
		if n != 0 {
			t.Errorf("%s planted in the window: %d", what, n)
		}
	}
	if r, err := env.App.Delivery.Resolve(ctx, "nobody@vicdom.test"); err == nil && len(r.External) > 0 {
		t.Errorf("a catch-all forwards outside: %v", r.External)
	}
	// The notice waits for the user, unanswered.
	if n, err := env.App.Keys.ResetNoticeOf(ctx, vic.ID); err != nil || n == nil {
		t.Fatalf("the notice was answered in the window: %v", err)
	}
}
