package accounts_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/accountnum"
	"uplancemail/internal/apptest"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// Sign-up hands out the account number (shown once by the web app), the
// account signs in with it, and "I have saved it" is remembered.
func TestSignupAccountNumber(t *testing.T) {
	env, _ := start(t)
	body := signupReq("maria", pw)
	delete(body, "displayName") // no name needed
	c, status, e := signup(t, env, body)
	if status != http.StatusOK {
		t.Fatalf("signup: %d %+v", status, e)
	}
	var me httpapi.SessionDTO
	c.Get("/api/me", &me)
	n := me.User.AccountNumber
	if !accountnum.Valid(n) || me.User.AccountNumberConfirmed || me.User.DisplayName != "" {
		t.Fatalf("me after signup = %+v", me.User)
	}
	var acct struct {
		AccountNumber          string
		AccountNumberConfirmed bool
	}
	if c.Get("/api/account", &acct); acct.AccountNumber != n || acct.AccountNumberConfirmed {
		t.Fatalf("account = %+v", acct)
	}
	if st := c.Post("/api/account/account-number/confirm", nil, nil); st != http.StatusNoContent {
		t.Fatalf("confirm: %d", st)
	}
	if st := c.Post("/api/account/account-number/confirm", nil, nil); st != http.StatusNoContent {
		t.Fatalf("confirm again: %d", st)
	}
	if c.Get("/api/me", &me); !me.User.AccountNumberConfirmed {
		t.Fatal("confirmation not shown")
	}

	// Signing in with the number, as people type it.
	anon := env.Client()
	if _, sess, _ := signInV2(t, env, strings.ToLower(accountnum.Format(n)), pw); sess.User.Email != "maria@uplance.test" || sess.User.AccountNumber != n {
		t.Fatalf("login by number: %+v", sess.User)
	}
	var ae apptest.APIError
	if st := anon.Do(http.MethodPost, "/api/auth/login", map[string]string{"login": n, "password": "wrong password"}, nil, &ae); st != http.StatusUnauthorized ||
		ae.Error.Code != "invalid_credentials" || strings.Contains(ae.Error.Message, "email") {
		t.Fatalf("wrong password: %d %+v", st, ae)
	}
}

// With auth.web_email_login off, the web sign-in refuses email addresses
// (for every address alike) and says to use the account number.
func TestWebEmailLoginSwitchHTTP(t *testing.T) {
	env, _ := start(t)
	u := env.User("alice@uplance.test", pw)
	anon := env.Client()
	var methods struct{ Passkeys, EmailLogin bool }
	if anon.Get("/api/auth/methods", &methods); !methods.EmailLogin {
		t.Fatalf("default methods = %+v", methods)
	}
	if err := env.App.Auth.SetWebEmailLogin(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if anon.Get("/api/auth/methods", &methods); methods.EmailLogin {
		t.Fatalf("methods after switching off = %+v", methods)
	}
	for _, login := range []string{"alice@uplance.test", "nobody@uplance.test"} {
		var ae apptest.APIError
		if st := anon.Do(http.MethodPost, "/api/auth/login", map[string]string{"login": login, "password": pw}, nil, &ae); st != http.StatusBadRequest ||
			ae.Error.Code != "email_login_disabled" {
			t.Fatalf("%s: %d %+v", login, st, ae)
		}
	}
	// The older field name still works, with the number.
	if st := anon.Post("/api/auth/login", map[string]string{"email": u.AccountNumber, "password": pw}, nil); st != http.StatusOK {
		t.Fatalf("number in the old field: %d", st)
	}
}

// Forgotten password: the account number, the recovery address or the
// mailbox address all lead to a reset link at the recovery address; the
// link shows the account number and signs in with it.
func TestRecoverByAccountNumberOrRecoveryEmail(t *testing.T) {
	env, out := start(t)
	u := env.User("alice@uplance.test", pw)
	ctx := context.Background()
	rec := "alice@elsewhere.test"
	if err := env.App.Store.UpdateUser(ctx, u.ID, store.UserUpdate{RecoveryEmail: &rec}); err != nil {
		t.Fatal(err)
	}
	if err := env.App.Auth.SetWebEmailLogin(ctx, false); err != nil {
		t.Fatal(err)
	}
	anon := env.Client()
	var ae apptest.APIError
	if st := anon.Do(http.MethodPost, "/api/auth/recover", map[string]string{"identifier": "not a thing"}, nil, &ae); st != http.StatusUnprocessableEntity ||
		ae.Error.Fields["identifier"] == "" {
		t.Fatalf("garbage: %d %+v", st, ae)
	}
	for i, ident := range []string{accountnum.Format(u.AccountNumber), "Alice@Elsewhere.test", "alice@uplance.test", accountnum.New()} {
		if st := anon.Post("/api/auth/recover", map[string]string{"identifier": ident}, nil); st != http.StatusNoContent {
			t.Fatalf("recover %q: %d", ident, st)
		}
		if i < 3 {
			out.waitToken(t, rec, i+1)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if n := out.count(rec); n != 3 { // the unknown number sent nothing (and the answer was the same)
		t.Fatalf("reset mails: %d", n)
	}
	_, token := out.waitToken(t, rec, 3)
	var peek struct{ Email, AccountNumber string }
	if anon.Post("/api/auth/recover/token", map[string]string{"token": token}, &peek); peek.AccountNumber != u.AccountNumber || peek.Email != "alice@uplance.test" {
		t.Fatalf("token check: %+v", peek)
	}
	var sess httpapi.SessionDTO
	if st := anon.Post("/api/auth/recover/reset", map[string]string{"token": token, "password": "a brand new password"}, &sess); st != http.StatusOK || sess.User.ID != u.ID {
		t.Fatalf("reset with email sign-in off: %d %+v", st, sess)
	}
}

// Sessions, app passwords and the audit log carry no client address.
func TestNoClientAddressInAccountData(t *testing.T) {
	env, _ := start(t)
	env.User("alice@uplance.test", pw)
	c := env.Login("alice@uplance.test", pw)
	var created struct{ Password string }
	if st := c.Post("/api/account/app-passwords", map[string]string{"name": "Phone", "password": pw}, &created); st != http.StatusCreated {
		t.Fatalf("app password: %d", st)
	}
	if _, err := env.App.Auth.AuthenticateProtocol(context.Background(), "imap", "alice@uplance.test", created.Password, "192.0.2.55"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/account/sessions", "/api/account/app-passwords"} {
		var raw json.RawMessage
		c.Get(path, &raw)
		s := string(raw)
		if strings.Contains(s, `"ip"`) || strings.Contains(s, "lastUsedIp") || strings.Contains(s, "127.0.0.1") || strings.Contains(s, "192.0.2.55") {
			t.Errorf("%s shows a client address: %s", path, s)
		}
	}
	var n int
	if err := env.App.Store.Reader().QueryRow(`SELECT count(*) FROM audit_log WHERE target LIKE '%127.0.0.1%' OR detail LIKE '%127.0.0.1%'
		OR target LIKE '%192.0.2.55%' OR detail LIKE '%192.0.2.55%'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("audit entries with an address: %d %v", n, err)
	}
}
