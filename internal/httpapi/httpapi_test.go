package httpapi

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"uplancemail/internal/config"
)

const themeScript = `try{document.documentElement.dataset.theme=localStorage.getItem("t")}catch(e){}`

func testServer(t *testing.T, withUI bool) *Server {
	t.Helper()
	var web fstest.MapFS
	if withUI {
		web = fstest.MapFS{
			"index.html":         {Data: []byte("<!doctype html><title>App</title><script>" + themeScript + `</script><script type="module" src="/assets/app-1a2b.js"></script>`)},
			"assets/app-1a2b.js": {Data: []byte("console.log(1)")},
			"favicon.svg":        {Data: []byte("<svg/>")},
		}
	}
	s := New(Options{Config: config.ForTest(t.TempDir(), nil), WebFS: web})
	s.Public("GET /api/test/page", func(w http.ResponseWriter, r *http.Request) error {
		limit, cursor, err := PageParams(r, 2, 5)
		if err != nil {
			return err
		}
		start := 0
		if cursor != "" {
			if start, err = strconv.Atoi(cursor); err != nil {
				return ErrInvalidCursor
			}
		}
		var rows []int
		for i := start; i < 7 && len(rows) < limit+1; i++ {
			rows = append(rows, i)
		}
		JSON(w, http.StatusOK, NewPage(rows, limit, func(i int) string { return "item" + strconv.Itoa(i) },
			func(i int) string { return strconv.Itoa(i + 1) }))
		return nil
	})
	s.Public("POST /api/test/decode", func(w http.ResponseWriter, r *http.Request) error {
		var in struct{ A int }
		if err := Decode(w, r, &in); err != nil {
			return err
		}
		NoContent(w)
		return nil
	})
	s.Public("GET /api/test/panic", func(http.ResponseWriter, *http.Request) error { panic("boom") })
	return s
}

func do(s *Server, method, target, body string, hdr ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

func errCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error struct{ Code, Message string }
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Error.Message == "" {
		t.Fatalf("not an error body (HTTP %d): %q", rec.Code, rec.Body.String())
	}
	return body.Error.Code
}

func TestHSTS(t *testing.T) {
	cfg := config.ForTest(t.TempDir(), nil)
	if rec := do(New(Options{Config: cfg}), "GET", "/api/health", ""); rec.Header().Get("Strict-Transport-Security") != "" {
		t.Fatal("HSTS without secure cookies")
	}
	cfg.CookieSecure = true
	if rec := do(New(Options{Config: cfg}), "GET", "/api/health", ""); rec.Header().Get("Strict-Transport-Security") != "max-age=31536000" {
		t.Fatalf("HSTS = %q", rec.Header().Get("Strict-Transport-Security"))
	}

	// includeSubDomains only when switched on, and only on the public web host.
	cfg = config.ForTest(t.TempDir(), map[string]string{EnvHSTSIncludeSubdomains: "1"})
	cfg.CookieSecure, cfg.PublicURL = true, "https://web.example.test"
	s := New(Options{Config: cfg})
	for host, want := range map[string]string{
		"web.example.test":  "max-age=31536000; includeSubDomains",
		"mail.example.test": "max-age=31536000",
	} {
		req := httptest.NewRequest("GET", "/api/health", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if got := rec.Header().Get("Strict-Transport-Security"); got != want {
			t.Errorf("HSTS on %s = %q, want %q", host, got, want)
		}
	}
}

func TestSPAAndSecurityHeaders(t *testing.T) {
	s := testServer(t, true)
	for _, path := range []string{"/", "/mail/inbox", "/settings"} {
		rec := do(s, "GET", path, "")
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "<title>App</title>") {
			t.Errorf("GET %s: %d %q", path, rec.Code, rec.Body.String())
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-cache" {
			t.Errorf("GET %s: index.html must be revalidated, Cache-Control %q", path, cc)
		}
	}
	rec := do(s, "GET", "/assets/app-1a2b.js", "")
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
		t.Errorf("asset: %d %v", rec.Code, rec.Header())
	}
	if rec := do(s, "GET", "/assets/missing.js", ""); rec.Code != 404 {
		t.Errorf("missing asset must be a 404, not the app: %d", rec.Code)
	}
	// Unclean paths are redirected by the mux or resolved inside the UI
	// directory; they never reach the file system outside it.
	if rec := do(s, "GET", "/../../etc/passwd", ""); rec.Code >= 500 || strings.Contains(rec.Body.String(), "root:") {
		t.Errorf("path traversal attempt: %d %q", rec.Code, rec.Body.String())
	}

	// The app page allows exactly its own inline script; the API is inert.
	sum := sha256.Sum256([]byte(themeScript))
	csp := do(s, "GET", "/", "").Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self' 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"' 'wasm-unsafe-eval';") || strings.Contains(csp, turnstileOrigin) ||
		strings.Contains(csp, "script-src 'self' 'unsafe-inline'") || !strings.Contains(csp, "frame-ancestors 'none'") ||
		!strings.Contains(csp, "img-src 'self' data: blob:;") {
		t.Errorf("app CSP: %s", csp)
	}
	if !strings.Contains(csp, "; require-trusted-types-for 'script'; trusted-types uplance-quote ") || strings.Contains(csp, "allow-duplicates") ||
		strings.Contains(csp, "'none' default") {
		t.Errorf("app CSP without Trusted Types: %s", csp)
	}
	api := do(s, "GET", "/api/health", "")
	if got := api.Header().Get("Content-Security-Policy"); got != apiCSP {
		t.Errorf("api CSP: %q", got)
	}
	if api.Header().Get("X-Content-Type-Options") != "nosniff" || api.Header().Get("X-Frame-Options") != "DENY" {
		t.Errorf("security headers missing: %v", api.Header())
	}

	// Without a built UI the server still answers.
	if rec := do(testServer(t, false), "GET", "/", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), "Uplance Mail") {
		t.Errorf("placeholder: %d", rec.Code)
	}
}

func TestErrorsPaginationDecode(t *testing.T) {
	s := testServer(t, false)
	if rec := do(s, "GET", "/api/unknown", ""); rec.Code != 404 || errCode(t, rec) != "not_found" {
		t.Errorf("unknown route: %d", rec.Code)
	}
	if rec := do(s, "GET", "/api/test/panic", ""); rec.Code != 500 || errCode(t, rec) != "internal" {
		t.Errorf("panic: %d", rec.Code)
	}

	type page struct {
		Items      []string
		NextCursor *string
	}
	var got []string
	cursor := ""
	for i := 0; i < 10; i++ {
		rec := do(s, "GET", "/api/test/page?limit=3&cursor="+cursor, "")
		var p page
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil || rec.Code != 200 {
			t.Fatalf("page: %d %v", rec.Code, err)
		}
		got = append(got, p.Items...)
		if p.NextCursor == nil {
			break
		}
		cursor = *p.NextCursor
	}
	if strings.Join(got, ",") != "item0,item1,item2,item3,item4,item5,item6" {
		t.Errorf("pagination walked %v", got)
	}
	if rec := do(s, "GET", "/api/test/page", ""); !strings.Contains(rec.Body.String(), `"nextCursor":"2"`) {
		t.Errorf("default limit: %s", rec.Body.String())
	}
	// An empty list is [] and null, never missing keys.
	if rec := do(s, "GET", "/api/test/page?cursor=7", ""); strings.TrimSpace(rec.Body.String()) != `{"items":[],"nextCursor":null}` {
		t.Errorf("empty page: %s", rec.Body.String())
	}
	if rec := do(s, "GET", "/api/test/page?limit=6", ""); rec.Code != 400 || errCode(t, rec) != "invalid_limit" {
		t.Errorf("limit above max: %d", rec.Code)
	}
	if rec := do(s, "GET", "/api/test/page?cursor=x", ""); rec.Code != 400 || errCode(t, rec) != "invalid_cursor" {
		t.Errorf("bad cursor: %d", rec.Code)
	}

	json1 := []string{"Content-Type", "application/json"}
	if rec := do(s, "POST", "/api/test/decode", `{"a":1}`, json1...); rec.Code != 204 {
		t.Errorf("decode ok: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(s, "POST", "/api/test/decode", `a=1`, "Content-Type", "application/x-www-form-urlencoded"); rec.Code != 415 {
		t.Errorf("form post must be refused: %d", rec.Code)
	}
	if rec := do(s, "POST", "/api/test/decode", `{"a":`, json1...); rec.Code != 400 || errCode(t, rec) != "bad_json" {
		t.Errorf("malformed json: %d", rec.Code)
	}
	if rec := do(s, "POST", "/api/test/decode", `{"a":1}{"a":2}`, json1...); rec.Code != 400 {
		t.Errorf("trailing data: %d", rec.Code)
	}
	big := `{"a":1,"pad":"` + strings.Repeat("x", MaxJSONBody) + `"}`
	if rec := do(s, "POST", "/api/test/decode", big, json1...); rec.Code != 413 || errCode(t, rec) != "too_large" {
		t.Errorf("oversized body: %d", rec.Code)
	}
	// Cross-site browser requests are refused before they reach a handler.
	if rec := do(s, "POST", "/api/test/decode", `{"a":1}`, "Content-Type", "application/json", "Sec-Fetch-Site", "cross-site"); rec.Code != 403 || errCode(t, rec) != "cross_origin" {
		t.Errorf("cross-site post: %d", rec.Code)
	}
	if rec := do(s, "POST", "/api/test/decode", `{"a":1}`, "Content-Type", "application/json", "Sec-Fetch-Site", "same-origin"); rec.Code != 204 {
		t.Errorf("same-origin post: %d", rec.Code)
	}
}

func TestClientIP(t *testing.T) {
	s := testServer(t, false)
	// By default only loopback proxies are trusted: a peer on a private
	// network cannot pick its own client IP.
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.0.0.5:1234"
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	if got := s.ClientIP(req); got != "10.0.0.5" {
		t.Fatalf("untrusted private peer: ClientIP = %s", got)
	}
	cfg := config.ForTest(t.TempDir(), nil)
	cfg.TrustedProxies = append(cfg.TrustedProxies, netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"))
	s = New(Options{Config: cfg})
	for _, c := range []struct{ remote, xff, want string }{
		{"203.0.113.9:1234", "", "203.0.113.9"},
		{"203.0.113.9:1234", "1.2.3.4", "203.0.113.9"},                // untrusted peer: header ignored
		{"10.0.0.5:1234", "198.51.100.7", "198.51.100.7"},             // behind the proxy
		{"10.0.0.5:1234", "6.6.6.6, 198.51.100.7", "198.51.100.7"},    // client-supplied prefix ignored
		{"10.0.0.5:1234", "198.51.100.7, 172.16.0.2", "198.51.100.7"}, // two proxies
		{"10.0.0.5:1234", "garbage", "10.0.0.5"},
		{"[::1]:1234", "2001:db8::1", "2001:db8::1"},
	} {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = c.remote
		if c.xff != "" {
			req.Header.Set("X-Forwarded-For", c.xff)
		}
		if got := s.ClientIP(req); got != c.want {
			t.Errorf("ClientIP(remote=%s, xff=%q) = %s, want %s", c.remote, c.xff, got, c.want)
		}
	}
}

// HandleHost gives a whole host to another handler: none of the app's
// routes or headers there, ACME challenges excepted; other hosts are the app.
func TestHandleHost(t *testing.T) {
	s := testServer(t, true)
	s.HandleHost("Pay.Example.Test.", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Other", "1")
		w.WriteHeader(http.StatusTeapot)
	}))
	s.Handle("GET /.well-known/acme-challenge/{token}", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The real ACME route looks the token up: it must arrive.
		_, _ = w.Write([]byte("challenge:" + r.PathValue("token")))
	}))
	h := s.Handler()
	get := func(host, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	for _, host := range []string{"pay.example.test", "PAY.example.test:8443"} {
		for _, p := range []string{"/", "/api/test/page", "/assets/app-1a2b.js"} {
			rec := get(host, p)
			if rec.Code != http.StatusTeapot || rec.Header().Get("X-Other") != "1" || rec.Header().Get("Content-Security-Policy") != "" {
				t.Errorf("%s%s: %d %v", host, p, rec.Code, rec.Header())
			}
		}
		if rec := get(host, "/.well-known/acme-challenge/abc_-Z9"); rec.Code != http.StatusOK || rec.Body.String() != "challenge:abc_-Z9" {
			t.Errorf("%s challenge: %d %q", host, rec.Code, rec.Body.String())
		}
		// Anything else under the prefix stays with the host's handler: no
		// way into the app (its SPA) through an escaped or odd path.
		for _, p := range []string{"/.well-known/acme-challenge/", "/.well-known/acme-challenge/a.b", "/.well-known/acme-challenge/%2e%2e",
			"/.well-known/acme-challenge/%2e%2e/%2e%2e/index.html", "/.well-known/acme-challenge/a/b", "/.well-known/acme-challenge/a%2Fb"} {
			if rec := get(host, p); rec.Code != http.StatusTeapot {
				t.Errorf("%s%s: %d %q", host, p, rec.Code, rec.Body.String())
			}
		}
	}
	for _, host := range []string{"mail.example.test", "example.test", "x.pay.example.test"} {
		if rec := get(host, "/api/test/page"); rec.Code != http.StatusOK || rec.Header().Get("X-Other") != "" {
			t.Errorf("%s: %d", host, rec.Code)
		}
	}
}
