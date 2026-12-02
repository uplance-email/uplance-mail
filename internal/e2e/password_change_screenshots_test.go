package e2e_test

import (
	"bytes"
	"context"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/config"
	"uplancemail/internal/httpapi"
)

// pcrFrame shows a page at an exact size in an iframe (headless Chrome will
// not make its window narrower than ~500px) and, after it settled, reports
// what breaks the layout rules: horizontal overflow, controls under 44px,
// fields under 16px.
const pcrFrame = `<!doctype html><body style="margin:0;background:#555">
<iframe id="f" src="%s" style="width:%dpx;height:%dpx;border:0;display:block"></iframe>
<pre id="report" style="display:none"></pre>
<script>setTimeout(() => {
  const d = document.getElementById("f").contentDocument, w = d.defaultView, bad = [];
  const root = d.documentElement;
  if (root.scrollWidth > root.clientWidth + 1) bad.push("overflow " + root.scrollWidth + ">" + root.clientWidth);
  if (!d.querySelector(".pcr")) bad.push("no .pcr screen");
  for (const el of d.querySelectorAll(".pcr button, .pcr input:not([type=hidden]):not([type=checkbox]), .pcr label:has(> input[type=checkbox])")) {
    const r = el.getBoundingClientRect();
    if (r.width === 0) continue;
    if (r.height < 43.5) bad.push("small target " + el.tagName + " " + (el.textContent || el.name || "").trim().slice(0, 20) + " " + r.height);
    if (r.right > root.clientWidth + 1) bad.push("outside " + el.tagName + " " + r.right);
  }
  for (const el of d.querySelectorAll(".pcr input:not([type=hidden]):not([type=checkbox])")) {
    if (el.getBoundingClientRect().width === 0) continue; // the hidden username for password managers
    if (parseFloat(w.getComputedStyle(el).fontSize) < 16) bad.push("font " + el.name + " " + w.getComputedStyle(el).fontSize);
  }
  const rep = document.getElementById("report");
  rep.textContent = "PCR-REPORT[" + bad.join("; ") + "]";
}, %d);</script>`

// TestPasswordChangeScreenshots is a development aid, skipped unless
// UM_SHOTS_WEB (a built web/dist) and UM_SHOTS_OUT (a directory for PNGs)
// are set. It photographs "Neues Passwort festlegen" (the only screen after
// a reset by an administrator) in German and English at the phone, tablet
// and desktop widths, checks each for overflow, 44px targets and 16px
// fields. (The recovery key step after it is RecoveryKeyView, as at sign-up;
// headless Chrome's virtual time does not wait for the real Argon2id.)
func TestPasswordChangeScreenshots(t *testing.T) {
	web, out := os.Getenv("UM_SHOTS_WEB"), os.Getenv("UM_SHOTS_OUT")
	if web == "" || out == "" {
		t.Skip("UM_SHOTS_WEB and UM_SHOTS_OUT not set")
	}
	chrome := os.Getenv("UM_SHOTS_CHROME")
	if chrome == "" {
		chrome = `C:\Program Files\Google\Chrome\Application\chrome.exe`
	}
	env := apptest.Start(t, apptest.WithConfig(func(c *config.Config) { c.WebDir = web }))
	ctx := context.Background()
	env.Domain("uplance.test")
	target, _ := url.Parse(env.URL)

	// A restricted session per language: a keyed account, reset by an administrator.
	restricted := func(email string) string {
		u := env.User(email, "own password 1")
		env.Login(email, "own password 1") // makes the account key
		if err := env.App.Keys.ResetByOther(ctx, u, "given password 1", ""); err != nil {
			t.Fatal(err)
		}
		u, _ = env.App.Store.UserByID(ctx, u.ID)
		c, sess := signInV2(t, env, u.AccountNumber, "given password 1")
		if !sess.User.PasswordChangeRequired {
			t.Fatal("not restricted")
		}
		for _, ck := range c.HTTP.Jar.Cookies(target) {
			if ck.Name == httpapi.SessionCookie {
				return ck.Name + "=" + ck.Value
			}
		}
		t.Fatal("no cookie")
		return ""
	}
	serve := func(cookie, lang string) string {
		proxy := &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host
			pr.Out.Header.Del("Accept-Encoding")
			pr.Out.Header.Set("Cookie", cookie)
		}}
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
			b = bytes.Replace(b, []byte("<head>"), []byte(`<head><script>localStorage.setItem("uplance-lang", "`+lang+`")</script>`), 1)
			r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
			r.Header.Set("Content-Length", strconv.Itoa(len(b)))
			return nil
		}
		mux := http.NewServeMux()
		mux.HandleFunc("/__frame", func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			fw, _ := strconv.Atoi(q.Get("w"))
			fh, _ := strconv.Atoi(q.Get("h"))
			wait, _ := strconv.Atoi(q.Get("wait"))
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, pcrFrame, html.EscapeString(q.Get("u")), fw, fh, wait)
		})
		mux.HandleFunc("/api/events", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "", http.StatusServiceUnavailable)
		})
		mux.Handle("/", proxy)
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		return strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	report := regexp.MustCompile(`PCR-REPORT\[([^\]]*)\]`)
	chromeRun := func(args ...string) []byte {
		t.Helper()
		cctx, cancel := context.WithTimeout(ctx, 120*time.Second)
		defer cancel()
		args = append([]string{"--headless=new", "--disable-gpu", "--hide-scrollbars", "--user-data-dir=" + filepath.Join(t.TempDir(), "chrome")}, args...)
		b, err := exec.CommandContext(cctx, chrome, args...).Output()
		if err != nil {
			t.Errorf("chrome %v: %v", args, err)
		}
		return b
	}
	sizes := []struct{ w, h int }{{320, 900}, {360, 900}, {390, 900}, {430, 932}, {768, 1024}, {1024, 900}, {1440, 900}, {844, 390}}
	for _, lang := range []string{"de", "en"} {
		base := serve(restricted("user-"+lang+"@uplance.test"), lang)
		for _, s := range sizes {
			name := fmt.Sprintf("pcr-%s-%dx%d", lang, s.w, s.h)
			frame := fmt.Sprintf("%s/__frame?w=%d&h=%d&wait=4000&u=%s", base, s.w, s.h, url.QueryEscape("/mail"))
			win := fmt.Sprintf("--window-size=%d,%d", max(s.w, 520), s.h)
			dom := chromeRun("--virtual-time-budget=10000", win, "--dump-dom", frame)
			m := report.FindSubmatch(dom)
			switch {
			case m == nil:
				t.Errorf("%s: no layout report", name)
			case len(m[1]) > 0:
				t.Errorf("%s: %s", name, m[1])
			}
			chromeRun("--virtual-time-budget=10000", win, "--screenshot="+filepath.Join(out, name+".png"), frame)
		}
	}
	t.Logf("screenshots in %s", out)
}
