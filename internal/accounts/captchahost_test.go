package accounts_test

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"uplancemail/internal/accounts"
	"uplancemail/internal/apptest"
	"uplancemail/internal/config"
)

func get(t *testing.T, base, host, path string) (int, http.Header, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, base+path, nil)
	if host != "" {
		req.Host = host
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

// Pre-audit M2: Turnstile runs on the captcha origin only. That host serves
// its one page (framed by the mail app only) and nothing of the app; the
// app's CSP names the captcha origin as a frame and Cloudflare nowhere.
func TestCaptchaOrigin(t *testing.T) {
	env := apptest.Start(t,
		apptest.WithEnv("UPLANCEMAIL_ACCOUNTS_TURNSTILE_SECRET", "s"),
		apptest.WithEnv("UPLANCEMAIL_ACCOUNTS_TURNSTILE_SITEKEY", "0x4AAA-site"),
		apptest.WithEnv(accounts.EnvCaptchaHost, "captcha.uplance.test"),
		apptest.WithConfig(func(c *config.Config) { c.PublicURL = "https://mail.uplance.test" }))

	code, h, body := get(t, env.URL, "captcha.uplance.test", "/turnstile?lang=en")
	csp := h.Get("Content-Security-Policy")
	if code != http.StatusOK || !strings.Contains(body, `data-parent="https://mail.uplance.test"`) || !strings.Contains(body, `data-sitekey="0x4AAA-site"`) ||
		!strings.Contains(body, `lang="en"`) || strings.Contains(body, "__") {
		t.Fatalf("captcha page: %d\n%s", code, body)
	}
	for _, want := range []string{"default-src 'none'", "script-src 'self' https://challenges.cloudflare.com", "frame-ancestors https://mail.uplance.test"} {
		if !strings.Contains(csp, want) {
			t.Errorf("captcha CSP lacks %q: %s", want, csp)
		}
	}
	if strings.Contains(csp, "trusted-types") || h.Get("X-Frame-Options") != "" {
		t.Errorf("captcha page answered like the app: %v", h)
	}
	if code, h, body := get(t, env.URL, "captcha.uplance.test", "/captcha.js"); code != http.StatusOK || !strings.Contains(h.Get("Content-Type"), "javascript") ||
		!strings.Contains(body, "postMessage(msg, parentOrigin)") {
		t.Errorf("captcha.js: %d %v", code, h)
	}
	for _, p := range []string{"/", "/signup", "/api/health", "/api/auth/signup/config", "/index.html", "/captchaweb/turnstile.html", "/../go.mod"} {
		code, h, body := get(t, env.URL, "captcha.uplance.test", p)
		if code != http.StatusNotFound || strings.Contains(h.Get("Content-Security-Policy"), "trusted-types") || strings.Contains(body, "<html") {
			t.Errorf("captcha host %s: %d %s", p, code, body)
		}
	}

	// The app: Cloudflare in no policy of its own, the captcha origin as a frame.
	_, h, _ = get(t, env.URL, "", "/signup")
	app := h.Get("Content-Security-Policy")
	if strings.Contains(app, "challenges.cloudflare.com") || !strings.Contains(app, "frame-src 'self' blob: https://captcha.uplance.test;") {
		t.Errorf("app CSP: %s", app)
	}
	var cfg struct {
		TurnstileSiteKey string `json:"turnstileSiteKey"`
		CaptchaURL       string `json:"captchaUrl"`
	}
	_, _, body = get(t, env.URL, "", "/api/auth/signup/config")
	if err := json.Unmarshal([]byte(body), &cfg); err != nil || cfg.CaptchaURL != "https://captcha.uplance.test/turnstile" || cfg.TurnstileSiteKey == "" {
		t.Errorf("signup config: %s", body)
	}
}

// Development without a captcha host: the old inline mode, Cloudflare in
// the app's CSP. (Production refuses it: TestProdSignupNeedsCaptcha.)
func TestCaptchaInlineInDevelopment(t *testing.T) {
	env := apptest.Start(t, apptest.WithEnv("UPLANCEMAIL_ACCOUNTS_TURNSTILE_SECRET", "s"),
		apptest.WithEnv("UPLANCEMAIL_ACCOUNTS_TURNSTILE_SITEKEY", "0x4AAA-site"))
	_, h, _ := get(t, env.URL, "", "/signup")
	if app := h.Get("Content-Security-Policy"); !strings.Contains(app, "'wasm-unsafe-eval' https://challenges.cloudflare.com;") {
		t.Errorf("dev inline CSP: %s", app)
	}
	// Without a captcha at all, Cloudflare is in no policy.
	plain := apptest.Start(t)
	_, h, _ = get(t, plain.URL, "", "/signup")
	if app := h.Get("Content-Security-Policy"); strings.Contains(app, "challenges.cloudflare.com") {
		t.Errorf("CSP without a captcha: %s", app)
	}
}

// Review F8: sign-up and booking pages are served on the onion service too;
// its origin may frame the captcha and gets the token there, and only an
// allowed origin is ever named as the page's parent.
func TestCaptchaOriginOnion(t *testing.T) {
	onion := strings.Repeat("a", 56) + ".onion"
	env := apptest.Start(t,
		apptest.WithEnv("UPLANCEMAIL_ACCOUNTS_TURNSTILE_SECRET", "s"),
		apptest.WithEnv("UPLANCEMAIL_ACCOUNTS_TURNSTILE_SITEKEY", "0x4AAA-site"),
		apptest.WithEnv(accounts.EnvCaptchaHost, "captcha.uplance.test"),
		apptest.WithEnv("UPLANCEMAIL_ONION_HOST", onion),
		apptest.WithConfig(func(c *config.Config) { c.PublicURL = "https://mail.uplance.test" }))

	_, h, body := get(t, env.URL, "captcha.uplance.test", "/turnstile?parent=http://"+onion)
	if !strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors https://mail.uplance.test http://"+onion) ||
		!strings.Contains(body, `data-parent="http://`+onion+`"`) {
		t.Fatalf("onion parent: %v\n%s", h, body)
	}
	_, _, body = get(t, env.URL, "captcha.uplance.test", "/turnstile?parent=https://evil.example")
	if !strings.Contains(body, `data-parent="https://mail.uplance.test"`) || strings.Contains(body, "evil") {
		t.Fatalf("a parent outside the list: %s", body)
	}
}
