package accounts_test

import (
	"net/http"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/legal/terms"
)

func TestTermsNotice(t *testing.T) {
	env, _ := start(t)
	type notice struct {
		Current string
		Show    bool
	}
	// An account that never saw this version (made before it, or by an administrator).
	env.User("old@uplance.test", pw)
	c := env.Login("old@uplance.test", pw)
	var n notice
	if c.Get("/api/account/terms-notice", &n); !n.Show || n.Current != terms.Version {
		t.Fatalf("before: %+v", n)
	}
	var e apptest.APIError
	if status := c.Do(http.MethodPost, "/api/account/terms-notice", map[string]string{"version": "1999-01-01"}, nil, &e); status != http.StatusConflict || e.Error.Code != "terms_changed" {
		t.Fatalf("an old version: %d %+v", status, e)
	}
	if status := c.Do(http.MethodPost, "/api/account/terms-notice", map[string]string{"version": terms.Version}, &n, &e); status != http.StatusOK || n.Show {
		t.Fatalf("dismiss: %d %+v %+v", status, n, e)
	}
	n = notice{}
	if c.Get("/api/account/terms-notice", &n); n.Show {
		t.Fatalf("after dismissing: %+v", n)
	}
	// Signed up with the current version: never shown.
	s, status, e := signup(t, env, signupReq("fresh", pw))
	if status != http.StatusOK {
		t.Fatalf("signup: %d %+v", status, e)
	}
	if s.Get("/api/account/terms-notice", &n); n.Show {
		t.Fatalf("new account: %+v", n)
	}
	// Signed out: no answer; without the CSRF token: refused.
	if status := env.Client().Do(http.MethodGet, "/api/account/terms-notice", nil, nil, nil); status != http.StatusUnauthorized {
		t.Fatalf("anonymous: %d", status)
	}
	c.CSRF = ""
	if status := c.Do(http.MethodPost, "/api/account/terms-notice", map[string]string{"version": terms.Version}, nil, nil); status == http.StatusOK {
		t.Fatal("dismissed without the CSRF token")
	}
}
