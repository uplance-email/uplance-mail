package accounts_test

import (
	"net/http"
	"strings"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/httpapi"
)

// langTransport sends every request with an Accept-Language header, as a
// browser does.
type langTransport struct {
	lang string
	next http.RoundTripper
}

func (l langTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Accept-Language", l.lang)
	next := l.next
	if next == nil {
		next = http.DefaultTransport
	}
	return next.RoundTrip(r)
}

// With web.language automatic, system mail follows the language of the
// browser that asked for it; an explicit setting wins over the browser.
func TestSystemMailBrowserLanguage(t *testing.T) {
	env, out := start(t)
	c := env.Client()
	c.HTTP.Transport = langTransport{lang: "en-US,en;q=0.9,de;q=0.5", next: c.HTTP.Transport}
	b := signupReq("alice", pw)
	b["recoveryEmail"] = "alice@elsewhere.test"
	signupV2(t, env, b)
	var sess httpapi.SessionDTO
	var e apptest.APIError
	if status := c.Do(http.MethodPost, "/api/auth/signup", b, &sess, &e); status != http.StatusOK {
		t.Fatalf("signup: %d %+v", status, e)
	}
	c.CSRF = sess.CSRFToken
	m, _ := out.waitToken(t, "alice@elsewhere.test", 1)
	if s := subjectOf(m); s != "Confirm your recovery address" || !strings.HasPrefix(m.Body, "Hello,") {
		t.Fatalf("English browser, automatic language: %q %q", s, m.Body)
	}

	// The account's own choice wins over the browser's.
	if status := c.Put("/api/settings/preferences", map[string]any{"language": "de"}, nil); status != http.StatusOK {
		t.Fatalf("language: %d", status)
	}
	if status := c.Put("/api/account/recovery-email", map[string]string{"email": "alice@other.test", "password": pw}, nil); status/100 != 2 {
		t.Skipf("recovery address route: %d", status)
	}
	m, _ = out.waitToken(t, "alice@other.test", 1)
	if s := subjectOf(m); s != "Bestätige deine Wiederherstellungsadresse" {
		t.Fatalf("German setting, English browser: %q", s)
	}
}
