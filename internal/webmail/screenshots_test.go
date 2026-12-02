package webmail_test

import (
	"bytes"
	"context"
	"fmt"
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

	"uplancemail/internal/apptest"
	"uplancemail/internal/config"
	"uplancemail/internal/store"
)

// shotScript drives the compose window for the undo-send picture: it runs
// only on pages opened with #shot-undo, writes a message and sends it.
const shotScript = `<script>
(function () {
  if (location.hash !== "#shot-undo") return;
  var wait = function (ms) { return new Promise(function (r) { setTimeout(r, ms); }); };
  var until = async function (f) { for (var i = 0; i < 100; i++) { var v = f(); if (v) return v; await wait(100); } };
  var set = function (el, v) {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(el, v);
    el.dispatchEvent(new Event("input", { bubbles: true }));
  };
  (async function () {
    var to = await until(function () { return document.getElementById("mc-to"); });
    await wait(500);
    to.focus(); set(to, "bob@remote.test");
    to.dispatchEvent(new KeyboardEvent("keydown", { key: ",", bubbles: true }));
    set(document.getElementById("mc-subject"), "Quarterly numbers");
    var ed = document.querySelector(".mc-editor"); ed.focus();
    document.execCommand("insertText", false, "Here they are, see you Monday.");
    await wait(600);
    Array.prototype.find.call(document.querySelectorAll("button"), function (b) { return b.textContent.trim() === "Send"; }).click();
  })();
})();
</script>`

// TestScreenshots is a development aid, skipped unless UM_SHOTS_WEB (a built
// web/dist) and UM_SHOTS_OUT (a directory for PNGs) are set: the
// conversation list and the "Sending… Undo" toast, photographed by headless
// Chrome through a proxy that adds the session cookie.
//
//	UM_SHOTS_WEB=... UM_SHOTS_OUT=... go test ./internal/webmail -run Screenshots -v
func TestScreenshots(t *testing.T) {
	web, out := os.Getenv("UM_SHOTS_WEB"), os.Getenv("UM_SHOTS_OUT")
	if web == "" || out == "" {
		t.Skip("UM_SHOTS_WEB and UM_SHOTS_OUT not set")
	}
	chrome := os.Getenv("UM_SHOTS_CHROME")
	if chrome == "" {
		chrome = `C:\Program Files\Google\Chrome\Application\chrome.exe`
	}
	env := apptest.Start(t, apptest.WithConfig(func(c *config.Config) { c.WebDir = web }))
	env.Domain("example.test")
	u := env.User("alice@example.test", pw)
	env.App.Outbound.Set(&fakeSubmitter{})
	ctx := context.Background()
	st := env.App.Store
	_ = st.SetUserSetting(ctx, u.ID, "web.undoSendSeconds", "30")
	_ = st.SetUserSetting(ctx, u.ID, "web.effects", "off")
	inbox, _ := st.MailboxBySpecialUse(ctx, u.ID, store.SpecialInbox)
	sent, _ := st.MailboxBySpecialUse(ctx, u.ID, store.SpecialSent)

	start := time.Now().Add(-30 * time.Hour)
	n := 0
	put := func(mb *store.Mailbox, id, subject, from, irt, body string, seen bool) {
		n++
		raw := fmt.Sprintf("From: %s\r\nTo: Alice Weber <alice@example.test>\r\nSubject: %s\r\nMessage-ID: <%s@x.test>\r\n", from, subject, id)
		if irt != "" {
			raw += fmt.Sprintf("In-Reply-To: <%s@x.test>\r\nReferences: <%s@x.test>\r\n", irt, irt)
		}
		raw += "\r\n" + body + "\r\n"
		var fl store.Flags
		if seen {
			fl = store.FlagSeen
		}
		if _, err := st.AppendRaw(ctx, store.AppendParams{MailboxID: mb.ID, Flags: fl, InternalDate: start.Add(time.Duration(n) * time.Hour)}, strings.NewReader(raw)); err != nil {
			t.Fatal(err)
		}
	}
	put(inbox, "t1", "Offsite in Lisbon", "Jonas Becker <jonas@acme.test>", "", "Flights are booked for the 12th, hotel options below.", true)
	put(inbox, "n1", "Your invoice for November", "Billing <billing@cloud.test>", "", "Invoice INV-2026-11 is ready.", true)
	put(inbox, "t2", "Re: Offsite in Lisbon", "Sara Lind <sara@acme.test>", "t1", "Option two looks great, close to the venue.", true)
	put(sent, "t3", "Re: Offsite in Lisbon", "Alice Weber <alice@example.test>", "t2", "Agreed, let's take option two.", true)
	put(inbox, "d1", "Design review", "Mia Chen <mia@studio.test>", "", "New mockups are in the shared folder.", true)
	put(inbox, "t4", "Re: Offsite in Lisbon", "Jonas Becker <jonas@acme.test>", "t3", "Booked! Sending the confirmation tonight.", false)
	put(inbox, "d2", "Re: Design review", "Tom Ruiz <tom@studio.test>", "d1", "Left a few comments on the onboarding screens.", false)
	put(inbox, "w1", "Weekly digest", "News <digest@news.test>", "", "Five stories you missed this week.", false)
	put(inbox, "d3", "Re: Design review", "Mia Chen <mia@studio.test>", "d2", "Thanks Tom, updated version attached.", false)

	c := env.Login("alice@example.test", pw)
	var cookie string
	base, _ := url.Parse(env.URL)
	for _, ck := range c.HTTP.Jar.Cookies(base) {
		cookie = ck.Name + "=" + ck.Value
	}
	proxy := &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(base)
		pr.Out.Host = pr.In.Host
		pr.Out.Header.Set("Cookie", cookie)
		pr.Out.Header.Del("Accept-Encoding")
	}}
	proxy.ModifyResponse = func(r *http.Response) error {
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "text/html") {
			return nil
		}
		b, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil {
			return err
		}
		b = bytes.Replace(b, []byte("</body>"), []byte(shotScript+"</body>"), 1)
		r.Body = io.NopCloser(bytes.NewReader(b))
		r.ContentLength = int64(len(b))
		r.Header.Set("Content-Length", strconv.Itoa(len(b)))
		r.Header.Del("Content-Security-Policy")
		return nil
	}
	// A live event stream would keep headless Chrome waiting for the page to settle.
	mux := http.NewServeMux()
	mux.HandleFunc("/api/events", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.Handle("/", proxy)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []struct{ name, path, dim string }{
		{"conversations", "/mail/inbox", "1440,900"},
		{"undo-toast", "/mail/inbox?compose=1#shot-undo", "1440,900"},
		{"conversations-narrow", "/mail/inbox", "600,900"},
	} {
		png := filepath.Join(out, p.name+".png")
		cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		cmd := exec.CommandContext(cctx, chrome, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--virtual-time-budget=9000",
			"--window-size="+p.dim, "--screenshot="+png, srv.URL+p.path)
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: %v %s", p.name, err, b)
		}
		cancel()
	}
	t.Logf("screenshots in %s", out)
}
