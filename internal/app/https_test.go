package app_test

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"

	"uplancemail/internal/app"
	"uplancemail/internal/apptest"
	"uplancemail/internal/config"
	"uplancemail/internal/httpapi"
)

// A stand-in for the acme module's challenge route and the domains module's
// autoconfig route (neither is linked into this test binary).
func init() {
	app.Register(app.Module{
		Name: "httpstest",
		Init: func(a *app.App) error {
			a.API.Public("GET /.well-known/acme-challenge/{token}", func(w http.ResponseWriter, r *http.Request) error {
				_, err := io.WriteString(w, "keyauth-"+r.PathValue("token"))
				return err
			})
			a.API.Public("GET /mail/config-v1.1.xml", func(w http.ResponseWriter, r *http.Request) error {
				_, err := io.WriteString(w, "<clientConfig/>")
				return err
			})
			return nil
		},
	})
}

func TestNativeHTTPS(t *testing.T) {
	e := apptest.Start(t, apptest.WithEnv(app.EnvHTTPSAddr, "127.0.0.1:0"),
		apptest.WithConfig(func(c *config.Config) { c.CookieSecure = true }))
	httpsAddr := e.App.HTTPSAddr()
	if httpsAddr == "" || !e.App.ServesHTTPS() {
		t.Fatal("HTTPS listener not started")
	}
	_, httpsPort, _ := net.SplitHostPort(httpsAddr)
	noFollow := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	plain := &http.Client{CheckRedirect: noFollow}
	secure := &http.Client{CheckRedirect: noFollow, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true}}
	do := func(c *http.Client, method, url, host, origin string) (*http.Response, string) {
		t.Helper()
		req, err := http.NewRequest(method, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if host != "" {
			req.Host = host
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}

	// HTTPS serves the app (HTTP/2) with HSTS.
	resp, _ := do(secure, "GET", "https://"+httpsAddr+"/api/health", "", "")
	if resp.StatusCode != 200 || resp.TLS == nil || resp.ProtoMajor != 2 {
		t.Fatalf("https health: %d tls=%v proto=%s", resp.StatusCode, resp.TLS != nil, resp.Proto)
	}
	if got := resp.Header.Get("Strict-Transport-Security"); got != "max-age=31536000" {
		t.Errorf("HSTS = %q", got)
	}

	// Plain HTTP redirects to the same host on the HTTPS port; GET 301, others 308.
	resp, _ = do(plain, "GET", e.URL+"/mail/inbox?x=1&y=%2F", "Mail.Example.org", "")
	if want := "https://mail.example.org:" + httpsPort + "/mail/inbox?x=1&y=%2F"; resp.StatusCode != 301 || resp.Header.Get("Location") != want {
		t.Errorf("GET redirect: %d %q, want %q", resp.StatusCode, resp.Header.Get("Location"), want)
	}
	if resp.Header.Get("Strict-Transport-Security") != "" {
		t.Error("HSTS sent over plain HTTP")
	}
	resp, _ = do(plain, "POST", e.URL+"/api/auth/login", "mail.example.org", "")
	if resp.StatusCode != 308 || !strings.HasPrefix(resp.Header.Get("Location"), "https://mail.example.org:") {
		t.Errorf("POST redirect: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	// An IP literal (or junk) as Host redirects to the server's name.
	resp, _ = do(plain, "GET", e.URL+"/", "", "")
	if want := "https://mail.test:" + httpsPort + "/"; resp.Header.Get("Location") != want {
		t.Errorf("IP host redirect: %q, want %q", resp.Header.Get("Location"), want)
	}
	// /api/health is redirected too: plain HTTP serves no app content.
	if resp, _ = do(plain, "GET", e.URL+"/api/health", "", ""); resp.StatusCode != 301 {
		t.Errorf("plain /api/health: %d", resp.StatusCode)
	}

	// ACME HTTP-01 challenges pass through on plain HTTP, without HSTS.
	resp, body := do(plain, "GET", e.URL+"/.well-known/acme-challenge/tok-1", "mail.example.org", "")
	if resp.StatusCode != 200 || body != "keyauth-tok-1" {
		t.Errorf("challenge: %d %q", resp.StatusCode, body)
	}
	if resp.Header.Get("Strict-Transport-Security") != "" {
		t.Error("HSTS on the plain challenge response")
	}
	// Thunderbird autoconfig (GET only) passes through as well.
	if resp, body = do(plain, "GET", e.URL+"/mail/config-v1.1.xml?emailaddress=a%40b.test", "autoconfig.b.test", ""); resp.StatusCode != 200 || body != "<clientConfig/>" {
		t.Errorf("autoconfig: %d %q", resp.StatusCode, body)
	}
	if resp, _ = do(plain, "POST", e.URL+"/mail/config-v1.1.xml", "autoconfig.b.test", ""); resp.StatusCode != 308 {
		t.Errorf("POST autoconfig: %d", resp.StatusCode)
	}

	// Cross-origin protection works on the direct TLS connection (Origin vs
	// Host), and cookies are Secure. Logout needs no session.
	self := "https://" + httpsAddr
	resp, _ = do(secure, "POST", self+"/api/auth/logout", "", self)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("same-origin logout: %d", resp.StatusCode)
	}
	var cookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == httpapi.SessionCookieSecure {
			cookie = c
		}
	}
	// __Host-: Secure, Path=/, no Domain (a sibling host cannot plant it).
	if cookie == nil || !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.Domain != "" {
		t.Errorf("session cookie %+v", cookie)
	}
	if resp, body = do(secure, "POST", self+"/api/auth/logout", "", "https://evil.example"); resp.StatusCode != 403 || !strings.Contains(body, "cross_origin") {
		t.Errorf("cross-origin logout: %d %s", resp.StatusCode, body)
	}
}

// Without UPLANCEMAIL_HTTPS_ADDR (Docker behind Caddy) the HTTP listener
// serves the whole app as before.
func TestProxyModeUnchanged(t *testing.T) {
	e := apptest.Start(t)
	if e.App.ServesHTTPS() || e.App.HTTPSAddr() != "" {
		t.Fatal("HTTPS listener without UPLANCEMAIL_HTTPS_ADDR")
	}
	resp, err := http.Get(e.URL + "/api/health")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("health over plain HTTP: %d", resp.StatusCode)
	}
}
