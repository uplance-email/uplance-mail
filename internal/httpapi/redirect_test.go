package httpapi

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"uplancemail/internal/config"
)

func TestWebRedirectFromOldHost(t *testing.T) {
	cfg := config.ForTest(t.TempDir(), nil)
	cfg.PublicURL = "https://uplance.email"
	cfg.WebRedirectFrom = "mail.uplance.cloud, MAIL.CASACLONER.COM."
	web := fstest.MapFS{
		"index.html":         {Data: []byte("<!doctype html><head><!--social-meta--></head>")},
		"assets/app-1a2b.js": {Data: []byte("console.log(1)")},
		"sw.js":              {Data: []byte("// sw")},
	}
	s := New(Options{Config: cfg, WebFS: web})
	s.Public("GET /api/test/ping", func(w http.ResponseWriter, r *http.Request) error {
		JSON(w, http.StatusOK, map[string]bool{"ok": true})
		return nil
	})
	s.Public("POST /api/stripe/webhook", func(w http.ResponseWriter, r *http.Request) error {
		JSON(w, http.StatusOK, map[string]bool{"ok": true})
		return nil
	})
	s.Public("GET /.well-known/webauthn", func(w http.ResponseWriter, r *http.Request) error {
		JSON(w, http.StatusOK, map[string][]string{"origins": {"https://uplance.email"}})
		return nil
	})
	s.Public("GET /mail/config-v1.1.xml", func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	})
	s.Public("GET /autodiscover/autodiscover.xml", func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		return nil
	})
	s.Handle("/dav/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(207) }))

	for _, tc := range []struct {
		method, target string
		code           int
		location       string
	}{
		// Page loads move, with path and query.
		{"GET", "http://mail.uplance.cloud/", 308, "https://uplance.email/"},
		{"GET", "http://mail.uplance.cloud/login?next=%2Fmail", 308, "https://uplance.email/login?next=%2Fmail"},
		{"HEAD", "http://mail.uplance.cloud/mail/inbox", 308, "https://uplance.email/mail/inbox"},
		{"GET", "http://MAIL.UPLANCE.CLOUD:443/settings", 308, "https://uplance.email/settings"},
		{"GET", "http://mail.uplance.cloud/index.html", 308, "https://uplance.email/index.html"},
		// Everything a program or an open tab calls stays.
		{"GET", "http://mail.uplance.cloud/api/test/ping", 200, ""},
		{"POST", "http://mail.uplance.cloud/api/stripe/webhook", 200, ""},
		{"GET", "http://mail.uplance.cloud/.well-known/webauthn", 200, ""},
		{"GET", "http://mail.uplance.cloud/.well-known/change-password", 200, ""},
		{"GET", "http://mail.uplance.cloud/mail/config-v1.1.xml", 200, ""},
		{"GET", "http://mail.uplance.cloud/autodiscover/autodiscover.xml", 200, ""},
		{"PROPFIND", "http://mail.uplance.cloud/dav/calendars/", 207, ""},
		{"GET", "http://mail.uplance.cloud/assets/app-1a2b.js", 200, ""},
		{"GET", "http://mail.uplance.cloud/sw.js", 200, ""},
		{"GET", "http://mail.uplance.cloud/missing.png", 404, ""},
		// The way back for one sign-in.
		{"GET", "http://mail.uplance.cloud/login?legacy=1", 200, ""},
		// The second former host: the same moves, the same exemptions.
		{"GET", "http://mail.casacloner.com/", 308, "https://uplance.email/"},
		{"GET", "http://mail.casacloner.com/login?next=%2Fmail", 308, "https://uplance.email/login?next=%2Fmail"},
		{"HEAD", "http://Mail.CasaCloner.com:443/settings", 308, "https://uplance.email/settings"},
		{"GET", "http://mail.casacloner.com/api/test/ping", 200, ""},
		{"POST", "http://mail.casacloner.com/api/stripe/webhook", 200, ""},
		{"GET", "http://mail.casacloner.com/.well-known/webauthn", 200, ""},
		{"GET", "http://mail.casacloner.com/.well-known/change-password", 200, ""},
		{"GET", "http://mail.casacloner.com/mail/config-v1.1.xml", 200, ""},
		{"GET", "http://mail.casacloner.com/autodiscover/autodiscover.xml", 200, ""},
		{"PROPFIND", "http://mail.casacloner.com/dav/calendars/", 207, ""},
		{"GET", "http://mail.casacloner.com/assets/app-1a2b.js", 200, ""},
		{"GET", "http://mail.casacloner.com/sw.js", 200, ""},
		{"GET", "http://mail.casacloner.com/login?legacy=1", 200, ""},
		// Other hosts are not touched, subdomains of a former host neither.
		{"GET", "http://uplance.email/login", 200, ""},
		{"GET", "http://other.example/login", 200, ""},
		{"GET", "http://sub.mail.casacloner.com/login", 200, ""},
		{"GET", "http://casacloner.com/login", 200, ""},
	} {
		rec := do(s, tc.method, tc.target, "")
		if rec.Code != tc.code || rec.Header().Get("Location") != tc.location {
			t.Errorf("%s %s: %d Location %q, want %d %q", tc.method, tc.target, rec.Code, rec.Header().Get("Location"), tc.code, tc.location)
		}
	}
}

func TestWebRedirectOffByDefault(t *testing.T) {
	cfg := config.ForTest(t.TempDir(), nil)
	cfg.PublicURL = "https://mail.uplance.cloud"
	s := New(Options{Config: cfg, WebFS: fstest.MapFS{"index.html": {Data: []byte("<!doctype html>")}}})
	if rec := do(s, "GET", "http://mail.uplance.cloud/login", ""); rec.Code != 200 {
		t.Fatalf("without UPLANCEMAIL_WEB_REDIRECT_FROM: %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestWebRedirectConfig(t *testing.T) {
	for _, tc := range []struct {
		public, from string
		ok           bool
	}{
		{"https://uplance.email", "mail.uplance.cloud", true},
		{"https://uplance.email", "MAIL.UPLANCE.CLOUD.", true},
		{"https://uplance.email", "uplance.email", false},
		{"https://uplance.email", "https://mail.uplance.cloud", false},
		{"", "localhost", false}, // dev default public URL http://localhost:8025
		{"https://uplance.email", "mail.uplance.cloud,mail.casacloner.com", true},
		{"https://uplance.email", " mail.uplance.cloud , mail.casacloner.com. ", true},
		{"https://uplance.email", "mail.uplance.cloud,uplance.email", false},
		{"https://uplance.email", "mail.uplance.cloud,,mail.casacloner.com", false},
		{"https://uplance.email", "mail.uplance.cloud,mail.casacloner.com/x", false},
		{"https://uplance.email", "mail.uplance.cloud,*.casacloner.com", false},
		{"https://uplance.email", "mail.uplance.cloud mail.casacloner.com", false},
		{"https://uplance.email", "-bad.example", false},
		{"https://uplance.email", "198.51.100.10", false},
		{"https://uplance.email", "mail.uplance.cloud,127.0.0.1", false},
		{"https://uplance.email", "[::1]", false},
		{"https://uplance.email", "localhost", false},
		{"https://uplance.email", "LOCALHOST.", false},
		{"https://uplance.email", "mail.uplance.cloud,intranet", false},
		{"https://uplance.email", "pay.uplance.email", false},
		{"https://uplance.email", "mail.uplance.cloud,PAY.uplance.email.", false},
	} {
		env := map[string]string{"UPLANCEMAIL_PUBLIC_URL": tc.public, "UPLANCEMAIL_WEB_REDIRECT_FROM": tc.from,
			"UPLANCEMAIL_PAY_HOST": "pay.uplance.email"}
		_, _, err := config.Load("serve", nil, func(k string) string { return env[k] }, nil)
		if (err == nil) != tc.ok {
			t.Errorf("public %q from %q: err %v", tc.public, tc.from, err)
		}
	}
	env := map[string]string{"UPLANCEMAIL_PUBLIC_URL": "https://uplance.email", "UPLANCEMAIL_WEB_REDIRECT_FROM": " Mail.Uplance.Cloud., mail.casacloner.com,mail.uplance.cloud"}
	cfg, _, err := config.Load("serve", nil, func(k string) string { return env[k] }, nil)
	if err != nil || cfg.WebRedirectFrom != "mail.uplance.cloud,mail.casacloner.com" || cfg.FirstWebRedirectHost() != "mail.uplance.cloud" {
		t.Fatalf("normalized list: %v %q", err, cfg.WebRedirectFrom)
	}
}

// Raw request lines a browser would never send must not turn the redirect
// into an open one: every Location stays on the public URL (or is a path on
// the same host from the mux's own cleaning), and every 308 carries HSTS.
func TestWebRedirectNoOpenRedirect(t *testing.T) {
	cfg := config.ForTest(t.TempDir(), nil)
	cfg.PublicURL = "https://uplance.email"
	cfg.WebRedirectFrom = "mail.uplance.cloud"
	cfg.CookieSecure = true
	web := fstest.MapFS{"index.html": {Data: []byte("<!doctype html>")}, "assets/a.js": {Data: []byte("x")}}
	s := New(Options{Config: cfg, WebFS: web})
	s.Handle("/dav/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(207) }))
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	raw := func(line, host string) (int, http.Header) {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := c.Write([]byte(line + "\r\nHost: " + host + "\r\nConnection: close\r\n\r\n")); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			return 0, nil
		}
		resp.Body.Close()
		return resp.StatusCode, resp.Header
	}
	for _, tc := range []struct{ line, host string }{
		{"GET //evil.com HTTP/1.1", "mail.uplance.cloud"},
		{"GET ///evil.com HTTP/1.1", "mail.uplance.cloud"},
		{"GET /" + string(rune(92)) + "evil.com HTTP/1.1", "mail.uplance.cloud"},
		{"GET /%2F%2Fevil.com HTTP/1.1", "mail.uplance.cloud"},
		{"GET /%5Cevil.com HTTP/1.1", "mail.uplance.cloud"},
		{"GET /..//evil.com HTTP/1.1", "mail.uplance.cloud"},
		{"GET /./@evil.com HTTP/1.1", "mail.uplance.cloud"},
		{"GET http://evil.com/x HTTP/1.1", "mail.uplance.cloud"},
		{"GET http://mail.uplance.cloud//evil.com HTTP/1.1", "x"},
		{"GET https://mail.uplance.cloud/@evil.com HTTP/1.1", "mail.uplance.cloud"},
		{"GET evil.com:443 HTTP/1.1", "mail.uplance.cloud"},
		{"GET foo:bar HTTP/1.1", "mail.uplance.cloud"},
		{"GET * HTTP/1.1", "mail.uplance.cloud"},
		{"GET /x?a=%0d%0aSet-Cookie:x=1 HTTP/1.1", "mail.uplance.cloud"},
		{"GET /x?next=//evil.com HTTP/1.1", "mail.uplance.cloud"},
		{"GET /dav HTTP/1.1", "mail.uplance.cloud"},
		{"GET /api HTTP/1.1", "mail.uplance.cloud"},
		{"GET /.well-known HTTP/1.1", "mail.uplance.cloud"},
		{"GET /x HTTP/1.1", "mail.uplance.cloud."},
		{"GET /x HTTP/1.1", "mail.uplance.cloud:80"},
		{"GET /assets/a.js HTTP/1.1", "mail.uplance.cloud"},
		{"GET /assets/ HTTP/1.1", "mail.uplance.cloud"},
		{"GET /x?legacy=1&legacy=2 HTTP/1.1", "mail.uplance.cloud"},
	} {
		code, h := raw(tc.line, tc.host)
		if h == nil {
			continue // refused before a response
		}
		loc := h.Get("Location")
		if h.Get("Set-Cookie") != "" || strings.ContainsAny(loc, "\r\n") {
			t.Errorf("%q: header injection: %q", tc.line, h)
		}
		switch {
		case loc == "":
		case strings.HasPrefix(loc, "https://uplance.email/"):
		case strings.HasPrefix(loc, "/") && !strings.HasPrefix(loc, "//") && !strings.HasPrefix(loc, "/\\"):
		default:
			t.Errorf("%q Host %s: Location %q leaves the site", tc.line, tc.host, loc)
		}
		if code == http.StatusPermanentRedirect && h.Get("Strict-Transport-Security") == "" {
			t.Errorf("%q: 308 without HSTS", tc.line)
		}
	}
	// The plain case: 308 with HSTS.
	if code, h := raw("GET /login HTTP/1.1", "mail.uplance.cloud"); code != 308 || h.Get("Strict-Transport-Security") == "" ||
		h.Get("Location") != "https://uplance.email/login" {
		t.Fatalf("GET /login: %d %v", code, h)
	}
}
