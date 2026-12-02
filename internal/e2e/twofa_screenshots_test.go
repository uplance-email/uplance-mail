package e2e_test

import (
	"bytes"
	"context"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"uplancemail/internal/apptest"
	"uplancemail/internal/config"
	"uplancemail/internal/store"
)

// twoFAScenes drives the web app inside headless Chrome (which can only load
// a URL and take a picture): the proxy appends this script to the page, and
// ?__s=<scene> selects what it clicks and types before the screenshot.
const twoFAScenes = `<script>(async () => {
  const scene = new URLSearchParams(location.search).get("__s");
  if (!scene) return;
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  const until = async (fn, what) => { for (let i = 0; i < 160; i++) { const v = fn(); if (v) return v; await sleep(50); } throw new Error("timeout: " + what); };
  const set = (el, v) => { Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(el, v); el.dispatchEvent(new Event("input", { bubbles: true })); };
  const btn = text => [...document.querySelectorAll("button")].find(b => b.textContent.trim() === text && !b.disabled);
  const click = async text => (await until(() => btn(text), "button " + text)).click();
  const has = text => document.body.textContent.includes(text);
  const password = async () => {
    set(await until(() => document.querySelector("input[name=email]"), "email"), "alice@example.test");
    set(document.querySelector("input[name=password]"), "correct horse battery staple");
    await click("Sign in");
    await until(() => has("Two-step sign-in"), "second step");
  };
  const confirm = async (ok) => {
    set(await until(() => document.querySelector("dialog[open] input[autocomplete=current-password]"), "password field"), "correct horse battery staple");
    await sleep(100);
    await click(ok);
  };
  const scenes = {
    "mfa-passkey": password,
    "mfa-totp": async () => { await password(); await click("Use the authenticator app"); },
    "mfa-recovery": async () => { await password(); await click("Use a recovery code"); },
    "mfa-wrong": async () => {
      await password(); await click("Use the authenticator app");
      set(await until(() => document.querySelector("input[name=code]"), "code"), "000000");
      await sleep(100); await click("Sign in");
      await until(() => document.querySelector(".alert-error"), "error");
    },
    "setup-confirm": async () => { await click("Set up"); await until(() => document.querySelector("dialog[open]"), "dialog"); },
    "setup-qr": async () => { await click("Set up"); await confirm("Continue"); await until(() => document.querySelector(".tfa-qr img"), "qr"); },
    "setup-codes": async () => {
      await click("Set up"); await confirm("Continue");
      set(await until(() => document.querySelector("dialog[open] input[name=code]"), "code"), "000000");
      await sleep(100); await click("Turn on");
      await until(() => document.querySelector(".tfa-codes"), "recovery codes");
    },
    "passkey-confirm": async () => { await click("Add a passkey"); await until(() => document.querySelector("dialog[open]"), "dialog"); },
    "disable-confirm": async () => { await click("Turn off"); await until(() => document.querySelector("dialog[open]"), "dialog"); },
    "wait": async () => { await until(() => has("Two-factor authentication"), "page"); },
  };
  try { await scenes[scene](); await sleep(400); } catch (e) {
    const d = document.createElement("pre");
    d.textContent = "SCENE FAILED: " + e;
    d.style = "position:fixed;top:0;left:0;z-index:99999;background:#c00;color:#fff;padding:8px";
    document.body.append(d);
  }
})();</script>`

// TestTwoFactorScreenshots is a development aid, skipped unless UM_SHOTS_WEB
// (a built web/dist) and UM_SHOTS_OUT (a directory for PNGs) are set. It
// photographs the second sign-in step, the 2FA section of the Security page
// in its states, and the admin's view of a user.
//
//	UM_SHOTS_WEB=... UM_SHOTS_OUT=... go test ./internal/e2e -run TwoFactorScreenshots -v
func TestTwoFactorScreenshots(t *testing.T) {
	web, out := os.Getenv("UM_SHOTS_WEB"), os.Getenv("UM_SHOTS_OUT")
	if web == "" || out == "" {
		t.Skip("UM_SHOTS_WEB and UM_SHOTS_OUT not set")
	}
	chrome := os.Getenv("UM_SHOTS_CHROME")
	if chrome == "" {
		chrome = `C:\Program Files\Google\Chrome\Application\chrome.exe`
	}
	env := apptest.Start(t, apptest.WithConfig(func(c *config.Config) { c.WebDir = web }),
		apptest.WithEnv("UPLANCEMAIL_AUTH_WEB_HOSTS", "localhost, mail.casacloner.com"))
	ctx := context.Background()
	env.Domain("example.test")
	alice := env.User("alice@example.test", password)
	bob := env.User("bob@example.test", password)
	env.Admin("maria@example.test", password)
	target, _ := url.Parse(env.URL)

	post := func(c *apptest.Client, path string, body, out any) {
		t.Helper()
		if s := c.Post(path, body, out); s != http.StatusOK {
			t.Fatalf("%s: HTTP %d", path, s)
		}
	}
	// Alice: authenticator app and two passkeys (one for this address, one for another).
	ac := env.Login("alice@example.test", password)
	var ra struct{ ReauthToken string }
	post(ac, "/api/account/2fa/reauth", map[string]string{"password": password}, &ra)
	var setup struct{ Secret string }
	post(ac, "/api/account/2fa/totp/begin", map[string]string{"reauthToken": ra.ReauthToken}, &setup)
	code, _ := totp.GenerateCode(setup.Secret, time.Now())
	post(ac, "/api/account/2fa/totp/confirm", map[string]string{"code": code}, nil)
	err := env.App.Store.Write(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO auth_passkey_users (user_id, handle) VALUES (?, ?)`, alice.ID, []byte("0123456789abcdef0123456789abcdef")); err != nil {
			return err
		}
		for i, pk := range []struct{ name, host string }{{"MacBook Touch ID", "localhost"}, {"YubiKey 5C", "mail.casacloner.com"}} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO auth_passkeys (user_id, rp_id, credential_id, name, data, created_at, last_used_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
				alice.ID, pk.host, []byte{byte(i), 1, 2, 3}, pk.name, `{"id":"AQID","publicKey":"AQID","flags":{},"authenticator":{}}`,
				time.Now().Add(-240*time.Hour).UnixMilli(), int64(i)*time.Now().Add(-3*time.Hour).UnixMilli()); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	bc := env.Login("bob@example.test", password)
	mc := env.Login("maria@example.test", password)

	cookieOf := func(c *apptest.Client) string {
		for _, ck := range c.HTTP.Jar.Cookies(target) {
			return ck.Name + "=" + ck.Value
		}
		return ""
	}
	// serve puts a proxy in front of the server that signs every request in
	// as one user (cookie "" = nobody) and appends the scene script to pages.
	serve := func(cookie string, userID int64) string {
		proxy := &httputil.ReverseProxy{}
		proxy.Rewrite = func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			r := pr.Out
			r.Host = pr.In.Host // the server sees the name in the address bar (passkey relying party)
			r.Header.Del("Accept-Encoding")
			if cookie != "" {
				r.Header.Set("Cookie", cookie)
			}
			// The page types 000000; send what the authenticator app would show.
			if r.Method == http.MethodPost && r.URL.Path == "/api/account/2fa/totp/confirm" {
				var secret string
				_ = env.App.Store.Reader().QueryRowContext(r.Context(), `SELECT secret FROM auth_totp WHERE user_id = ?`, userID).Scan(&secret)
				code, _ := totp.GenerateCode(secret, time.Now())
				b, _ := json.Marshal(map[string]string{"code": code})
				r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
				r.Header.Set("Content-Length", strconv.Itoa(len(b)))
			}
		}
		// Headless Chrome will not make its window narrower than ~500px, so
		// phone widths are rendered in a 390px iframe (the proxy drops the frame ban).
		proxy.ModifyResponse = func(r *http.Response) error {
			r.Header.Del("X-Frame-Options")
			r.Header.Del("Content-Security-Policy")
			if !strings.HasPrefix(r.Header.Get("Content-Type"), "text/html") {
				return nil
			}
			b, err := io.ReadAll(r.Body)
			if err != nil {
				return err
			}
			b = append(b, twoFAScenes...)
			r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
			r.Header.Set("Content-Length", strconv.Itoa(len(b)))
			return nil
		}
		mux := http.NewServeMux()
		mux.HandleFunc("/__phone", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<!doctype html><body style="margin:0;background:#888"><iframe src="` +
				html.EscapeString(r.URL.Query().Get("u")) + `" style="width:390px;height:1500px;border:0;display:block"></iframe>`))
		})
		// The push stream never ends, and headless Chrome's virtual time waits
		// for every pending request: keep it away from the pages.
		mux.HandleFunc("/api/events", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "", http.StatusServiceUnavailable)
		})
		mux.Handle("/", proxy)
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		return strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	}
	anon, asAlice, asBob, asMaria := serve("", 0), serve(cookieOf(ac), alice.ID), serve(cookieOf(bc), bob.ID), serve(cookieOf(mc), 0)

	shots := []struct {
		name, base, path string
		once             bool // changes state: desktop size only
	}{
		{"login", anon, "/login", false},
		{"login-mfa-passkey", anon, "/login?__s=mfa-passkey", false},
		{"login-mfa-totp", anon, "/login?__s=mfa-totp", false},
		{"login-mfa-recovery", anon, "/login?__s=mfa-recovery", false},
		{"login-mfa-wrong", anon, "/login?__s=mfa-wrong", false},
		{"security-off", asBob, "/settings/security?__s=wait", false},
		{"security-setup-confirm", asBob, "/settings/security?__s=setup-confirm", false},
		{"security-setup-qr", asBob, "/settings/security?__s=setup-qr", false},
		{"security-passkey-confirm", asBob, "/settings/security?__s=passkey-confirm", false},
		{"security-on", asAlice, "/settings/security?__s=wait", false},
		{"security-disable-confirm", asAlice, "/settings/security?__s=disable-confirm", false},
		{"admin-user-2fa", asMaria, "/admin/users/" + itoa(alice.ID), false},
		// Last: this one really turns Bob's 2FA on.
		{"security-setup-codes", asBob, "/settings/security?__s=setup-codes", true},
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, s := range shots {
		for _, size := range []struct{ tag, dim, url string }{
			{"", "1440,1500", s.base + s.path},
			{"-390", "390,1500", s.base + "/__phone?u=" + url.QueryEscape(s.path)},
		} {
			if s.once && size.tag != "" {
				continue
			}
			png := filepath.Join(out, s.name+size.tag+".png")
			cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
			cmd := exec.CommandContext(cctx, chrome, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--virtual-time-budget=12000",
				"--user-data-dir="+filepath.Join(t.TempDir(), "chrome"), "--window-size="+size.dim, "--screenshot="+png, size.url)
			if b, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("%s: %v %s", s.name, err, b)
			}
			cancel()
		}
	}
	t.Logf("screenshots in %s", out)
}
