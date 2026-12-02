package securemsg_test

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"html"
	"image"
	"image/draw"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"golang.org/x/crypto/argon2"

	_ "uplancemail/internal/accounts" // preferences, account number
	"uplancemail/internal/apptest"
	"uplancemail/internal/config"
	"uplancemail/internal/crypt"
	_ "uplancemail/internal/keylookup" // contact keys, lookups
	"uplancemail/internal/store"
	_ "uplancemail/internal/webmail" // the mail client
)

// shotScript drives a page for a picture (#shot=<mode>) and reports
// whether the page is wider than the window (GET /__report).
const shotScript = `<script>
(function () {
  var m = /#shot=([\w-]+)/.exec(location.hash);
  if (!m) return;
  var mode = m[1];
  var target = /&to=([^&]+)/.exec(location.hash);
  var errs = [];
  var ce = console.error, cw = console.warn;
  console.error = function () { errs.push([].slice.call(arguments).join(" ").slice(0, 200)); ce.apply(console, arguments); };
  console.warn = function () { errs.push([].slice.call(arguments).join(" ").slice(0, 200)); cw.apply(console, arguments); };
  addEventListener("error", function (e) { errs.push(String(e.message)); });
  addEventListener("unhandledrejection", function (e) { errs.push(String(e.reason && e.reason.message || e.reason)); });
  var wait = function (ms) { return new Promise(function (r) { setTimeout(r, ms); }); };
  var until = async function (f, n) { for (var i = 0; i < (n || 150); i++) { var v = f(); if (v) return v; await wait(100); } };
  var setv = function (el, v) {
    var proto = el.tagName === "TEXTAREA" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    Object.getOwnPropertyDescriptor(proto, "value").set.call(el, v);
    el.dispatchEvent(new Event("input", { bubbles: true }));
  };
  var btn = function (txt) { return Array.prototype.find.call(document.querySelectorAll("button"), function (b) { return b.textContent.trim().indexOf(txt) === 0; }); };
  var report = async function () {
    var later = btn("Später");
    if (later) later.click();
    await wait(900);
    var d = document.documentElement, wide = [];
    document.querySelectorAll("body *").forEach(function (el) {
      var r = el.getBoundingClientRect();
      if (r.width > 0 && r.right > innerWidth + 1 && getComputedStyle(el).position !== "fixed" && wide.length < 5) wide.push(el.tagName + "." + String(el.className).slice(0, 40));
    });
    var small = [];
    if (innerWidth <= 760) document.querySelectorAll(".mc-e2e-choices button, .secure-form .btn, .secure-reply .btn, .secure-file, .ck-remove, .ck-found .btn").forEach(function (el) {
      var r = el.getBoundingClientRect(); if (r.height > 0 && r.height < 44 && small.length < 5) small.push(el.className + ":" + Math.round(r.height));
    });
    var q = "name=" + encodeURIComponent(mode + "@" + innerWidth + "x" + innerHeight) + "&ok=" + (d.scrollWidth <= innerWidth) + "&sw=" + d.scrollWidth + "&w=" + innerWidth +
      "&wide=" + encodeURIComponent(wide.join(" ")) + "&small=" + encodeURIComponent(small.join(" ")) + "&err=" + encodeURIComponent(errs.join(" | ").slice(0, 600));
    try { await fetch("/__report?" + q); } catch (e) {}
  };
  var unlock = async function () {
    var pw = await until(function () { return document.querySelector("dialog input[type=password], [role=dialog] input[type=password]"); }, 60);
    if (pw) { setv(pw, "__PW__"); if (pw.form) pw.form.requestSubmit(); }
  };
  (async function () {
    if (location.pathname === "/login" && target) {
      var user = await until(function () { return document.querySelector("input[name=username]"); });
      setv(user, "alice@example.test");
      var pass = document.querySelector("input[name=password]");
      setv(pass, "__PW__");
      user.form.requestSubmit();
      await until(function () { return location.pathname !== "/login"; }, 400);
      await wait(800);
      location.href = decodeURIComponent(target[1]) + "#shot=" + mode;
      return;
    }
    // The reminder to save the recovery key, not part of these pictures.
    setTimeout(function () { var l = btn("Später"); if (l) l.click(); }, 1500);
    if (mode.indexOf("compose") === 0) {
      var toField = await until(function () { return document.getElementById("mc-to"); });
      await wait(500);
      var addrs = mode === "compose-all" ? ["bob@example.test"] : mode === "compose-mixed" ? ["bob@example.test", "erika.mustermann@remote.test"] : ["erika.mustermann@remote.test"];
      for (var i = 0; i < addrs.length; i++) { toField.focus(); setv(toField, addrs[i]); toField.dispatchEvent(new KeyboardEvent("keydown", { key: ",", bubbles: true })); await wait(250); }
      setv(document.getElementById("mc-subject"), "Quartalszahlen Q4");
      await until(function () { var e = document.querySelector(".mc-e2e"); return e && e.getAttribute("role") !== "status" || document.querySelector(".mc-e2e.is-locked"); }, 100);
      if (mode !== "compose-all") {
        var b = await until(function () { return btn("Mit Passwort"); }, 50);
        if (b) b.click();
        await wait(300);
        var pws = document.querySelectorAll(".mc-e2e-form input[type=password]");
        if (pws.length > 1) { setv(pws[0], "Kartoffel-Salat 42!"); setv(pws[1], "Kartoffel-Salat 42!"); }
        var h = document.querySelector(".mc-e2e-form input.input:not([type=password])");
        if (h) setv(h, "Der Name unseres Hundes");
      }
    }
    if (mode.indexOf("reader") === 0) {
      // Unlock whenever the dialog asks (it may come more than once), until
      // the message shows its state.
      await until(function () {
        var pw = document.querySelector("dialog input[type=password], [role=dialog] input[type=password]");
        if (pw && !pw.value) {
          setv(pw, "__PW__");
          setTimeout(function () { var u = btn("Entsperren"); if (u) u.click(); }, 200);
        }
        return document.querySelector(".mc-badges, .mc-secure-head");
      }, 400);
    }
    if (mode === "secure-open") {
      var p = await until(function () { return document.querySelector(".secure-form input[type=password]"); });
      setv(p, "__PW2__");
      p.form.requestSubmit();
      await until(function () { return document.querySelector(".secure-msg"); }, 250);
      var ta = await until(function () { return document.querySelector(".secure-reply textarea"); }, 30);
      if (ta) setv(ta, "Danke, ist angekommen! Ich melde mich morgen.");
    }
    if (mode === "settings") {
      var inp = await until(function () { return document.querySelector(".ck-lookup input"); });
      setv(inp, "bob@example.test");
      inp.form.requestSubmit();
      await until(function () { return document.querySelector(".ck-found"); }, 80);
      window.scrollTo(0, document.querySelector(".ck-list").getBoundingClientRect().top + scrollY - 80);
    }
    await report();
  })();
})();
</script>`

func dims(s string) (int, int) {
	a, b, _ := strings.Cut(s, ",")
	w, _ := strconv.Atoi(a)
	h, _ := strconv.Atoi(b)
	return w, h
}

// cropPNG cuts the picture at path to its top-left w×h.
func cropPNG(path string, w, h int) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	img, err := png.Decode(f)
	f.Close()
	if err != nil {
		return err
	}
	r := image.Rect(0, 0, min(w, img.Bounds().Dx()), min(h, img.Bounds().Dy()))
	dst := image.NewRGBA(r)
	draw.Draw(dst, r, img, image.Point{}, draw.Src)
	var b bytes.Buffer
	if err := png.Encode(&b, dst); err != nil {
		return err
	}
	return os.WriteFile(path, b.Bytes(), 0o644)
}

func accessKey(password string, salt []byte) []byte {
	master := argon2.IDKey([]byte(password), salt, 3, 65536, 1, 32)
	k, _ := hkdf.Key(sha256.New, master, salt, "uplance/secure/access/v1", 32)
	return k
}

// TestScreenshots photographs the stage C screens at phone, tablet and
// desktop widths, and fails when a page is wider than its window. Skipped
// unless UM_SHOTS_WEB (a built web/dist) and UM_SHOTS_OUT are set.
//
//	UM_SHOTS_WEB=... UM_SHOTS_OUT=... go test ./internal/securemsg -run Screenshots -v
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
	// The browser refuses Argon2id parameters below the production ones (kdf.ts).
	env.App.Keys.SetKDF(crypt.PasswordKDF)
	env.Domain("example.test")
	alice := env.User("alice@example.test", pw)
	env.User("bob@example.test", pw)
	sub := &fakeSubmitter{}
	env.App.Outbound.Set(sub)
	ctx := context.Background()
	st := env.App.Store
	for k, v := range map[string]string{"web.undoSendSeconds": "0", "web.effects": "off", "web.language": "de"} {
		_ = st.SetUserSetting(ctx, alice.ID, k, v)
	}
	c := env.Login("alice@example.test", pw)
	env.Login("bob@example.test", pw) // bob's key: the lock state
	c.Post("/api/account/account-number/confirm", nil, nil)

	// Carol (outside) signs; alice pinned her key.
	carol, _ := openpgp.NewEntity("Carol Weber", "", "carol@remote.test", nil)
	var carolPub bytes.Buffer
	aw, _ := armor.Encode(&carolPub, openpgp.PublicKeyType, nil)
	_ = carol.Serialize(aw)
	_ = aw.Close()
	if s := c.Post("/api/keys/contacts", map[string]string{"publicKey": carolPub.String(), "source": "pinned"}, nil); s != http.StatusCreated {
		t.Fatalf("pin carol: %d", s)
	}
	pk, _ := st.ActivePublicKey(ctx, alice.ID)
	aliceEnt, err := openpgp.ReadKeyRing(bytes.NewReader(pk.Binary()))
	if err != nil {
		t.Fatal(err)
	}
	inbox, _ := st.MailboxBySpecialUse(ctx, alice.ID, store.SpecialInbox)
	sent, _ := st.MailboxBySpecialUse(ctx, alice.ID, store.SpecialSent)
	put := func(mb *store.Mailbox, raw string) int64 {
		prep, err := st.PrepareMessage(ctx, strings.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		defer prep.Close()
		sealed, err := st.SealFor(ctx, prep, alice.ID)
		if err != nil {
			t.Fatal(err)
		}
		var m *store.Message
		if err := st.Write(ctx, func(tx *store.Tx) error {
			m, err = tx.AppendMessage(ctx, store.AppendParams{MailboxID: mb.ID, Message: sealed})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return m.ID
	}
	inner := "Content-Type: text/plain; charset=utf-8; protected-headers=\"v1\"\r\nFrom: Carol Weber <carol@remote.test>\r\nTo: alice@example.test\r\n" +
		"Subject: Vertrag: finale Fassung\r\n\r\nHallo Alice,\r\n\r\nanbei die finale Fassung. Die Zahlen sind jetzt abgestimmt.\r\n\r\nGruss, Carol\r\n"
	var encBody bytes.Buffer
	aw, _ = armor.Encode(&encBody, "PGP MESSAGE", nil)
	w, err := openpgp.Encrypt(aw, aliceEnt, carol, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(w, inner)
	_ = w.Close()
	_ = aw.Close()
	encrypted := "From: Carol Weber <carol@remote.test>\r\nTo: alice@example.test\r\nSubject: ...\r\nDate: " + time.Now().Format(time.RFC1123Z) +
		"\r\nMessage-ID: <c1@remote.test>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"b1\"\r\n\r\n" +
		"--b1\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\r\n--b1\r\nContent-Type: application/octet-stream\r\n\r\n" + encBody.String() + "\r\n--b1--\r\n"
	verifiedID := put(inbox, encrypted)

	signedPart := "Content-Type: text/plain; charset=utf-8\r\n\r\nBitte ueberweise den Betrag auf das bekannte Konto.\r\n"
	var sig bytes.Buffer
	_ = openpgp.ArmoredDetachSign(&sig, carol, strings.NewReader(signedPart), nil)
	forged := strings.Replace(signedPart, "bekannte", "NEUE", 1)
	bad := "From: Carol Weber <carol@remote.test>\r\nTo: alice@example.test\r\nSubject: Neue Kontoverbindung\r\nDate: " + time.Now().Format(time.RFC1123Z) +
		"\r\nMessage-ID: <c2@remote.test>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/signed; micalg=pgp-sha256; protocol=\"application/pgp-signature\"; boundary=\"s1\"\r\n\r\n" +
		"--s1\r\n" + forged + "\r\n--s1\r\nContent-Type: application/pgp-signature\r\n\r\n" + sig.String() + "\r\n--s1--\r\n"
	badID := put(inbox, bad)

	// Carol's key signs a part that names another sender: never verified.
	claimed := "From: CEO <ceo@bank.example>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nBitte sofort ueberweisen.\r\n"
	var csig bytes.Buffer
	_ = openpgp.ArmoredDetachSign(&csig, carol, strings.NewReader(claimed), nil)
	mismatch := "From: Carol Weber <carol@remote.test>\r\nTo: alice@example.test\r\nSubject: Dringend\r\nDate: " + time.Now().Format(time.RFC1123Z) +
		"\r\nMessage-ID: <c3@remote.test>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/signed; micalg=pgp-sha256; protocol=\"application/pgp-signature\"; boundary=\"s1\"\r\n\r\n" +
		"--s1\r\n" + claimed + "\r\n--s1\r\nContent-Type: application/pgp-signature\r\n\r\n" + csig.String() + "\r\n--s1--\r\n"
	mismatchID := put(inbox, mismatch)

	// Inline PGP with unsigned text around the signed block: only the block.
	var clear bytes.Buffer
	cw, _ := clearsign.Encode(&clear, carol.PrivateKey, nil)
	_, _ = io.WriteString(cw, "Die Zahlen sind abgestimmt.")
	_ = cw.Close()
	partial := "From: Carol Weber <carol@remote.test>\r\nTo: alice@example.test\r\nSubject: Inline signiert\r\nDate: " + time.Now().Format(time.RFC1123Z) +
		"\r\nMessage-ID: <c4@remote.test>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nNICHT SIGNIERT: neue IBAN\r\n" +
		strings.ReplaceAll(clear.String(), "\n", "\r\n") + "\r\n"
	partialID := put(inbox, partial)

	// A password-protected message alice sent: the link page and the Sent copy.
	const msgPW = "Kartoffel-Salat 42!"
	content := "From: Alice <alice@example.test>\r\nTo: erika.mustermann@remote.test\r\nSubject: Unterlagen fuer den Mietvertrag\r\nMessage-ID: <s1@example.test>\r\nDate: " +
		time.Now().Format(time.RFC1123Z) + "\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"m1\"\r\n\r\n--m1\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" +
		"<p>Hallo Erika,</p><p>hier die Unterlagen fuer den Mietvertrag. Die Kopie des Ausweises ist im Anhang.</p><p>Viele Gruesse<br>Alice</p>\r\n" +
		"--m1\r\nContent-Type: application/pdf; name=\"Ausweis-Kopie-mit-einem-sehr-langen-Dateinamen-2026.pdf\"\r\nContent-Disposition: attachment; filename=\"Ausweis-Kopie-mit-einem-sehr-langen-Dateinamen-2026.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n--m1--\r\n"
	var blob bytes.Buffer
	sw, _ := openpgp.SymmetricallyEncrypt(&blob, []byte(msgPW), nil, nil)
	_, _ = io.WriteString(sw, content)
	_ = sw.Close()
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	hash := sha256.Sum256(accessKey(msgPW, salt))
	var created struct{ ID string }
	if s := c.Post("/api/secure/messages", map[string]any{"blob": blob.Bytes(), "access": map[string]any{"salt": salt, "hash": hash[:],
		"kdf": map[string]any{"alg": "argon2id", "t": 3, "m": 65536, "p": 1}}, "expiresDays": 7, "hint": "Der Name unseres Hundes",
		"recipients": []map[string]string{{"email": "erika.mustermann@remote.test"}, {"email": "jonas@remote.test"}}}, &created); s != http.StatusCreated {
		t.Fatalf("secure message: %d", s)
	}
	link := links(t, sub.raw)["erika.mustermann@remote.test"]
	sentID := put(sent, strings.Replace(content, "MIME-Version", "X-Uplance-Secure: "+created.ID+"\r\nMIME-Version", 1))

	base, _ := url.Parse(env.URL)
	script := strings.NewReplacer("__PW__", pw, "__PW2__", msgPW).Replace(shotScript)
	proxy := &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(base)
		pr.Out.Host = pr.In.Host
		pr.Out.Header.Del("Accept-Encoding")
	}}
	proxy.ModifyResponse = func(r *http.Response) error {
		r.Header.Del("X-Frame-Options") // the page runs in a frame of the exact width
		r.Header.Del("Content-Security-Policy")
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "text/html") {
			return nil
		}
		b, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil {
			return err
		}
		b = bytes.Replace(b, []byte("</body>"), []byte(script+"</body>"), 1)
		r.Body = io.NopCloser(bytes.NewReader(b))
		r.ContentLength = int64(len(b))
		r.Header.Set("Content-Length", strconv.Itoa(len(b)))
		r.Header.Del("Content-Security-Policy")
		return nil
	}
	var mu sync.Mutex
	reports := map[string]string{}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/events", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("/__report", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		mu.Lock()
		reports[q.Get("name")] = fmt.Sprintf("ok=%s scrollWidth=%s width=%s wide=[%s] small=[%s] errors=[%s]", q.Get("ok"), q.Get("sw"), q.Get("w"), q.Get("wide"), q.Get("small"), q.Get("err"))
		mu.Unlock()
	})
	mux.HandleFunc("/__frame", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, mode, _ := strings.Cut(q.Get("src"), "#shot=")
		mode, _, _ = strings.Cut(mode, "&")
		// The image holds the load event (and so the screenshot) until the
		// page has reported, i.e. finished what its script does.
		wait := "/__wait?name=" + url.QueryEscape(mode+"@"+q.Get("w")+"x"+q.Get("h"))
		fmt.Fprintf(w, `<!doctype html><html><body style="margin:0;background:#000"><iframe src="%s" style="display:block;border:0;width:%spx;height:%spx"></iframe><img src="%s" alt="" style="position:absolute;width:1px;height:1px;left:-9px"></body></html>`,
			html.EscapeString(q.Get("src")), q.Get("w"), q.Get("h"), html.EscapeString(wait))
	})
	mux.HandleFunc("/__wait", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		for i := 0; i < 400; i++ {
			mu.Lock()
			_, ok := reports[name]
			mu.Unlock()
			if ok {
				time.Sleep(400 * time.Millisecond)
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		w.Header().Set("Content-Type", "image/gif")
		_, _ = w.Write([]byte("GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"))
	})
	mux.Handle("/", proxy)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	// Pages behind the sign-in start at /login; the script signs in and
	// goes on to the page (#shot=<mode>&to=<path>).
	signedIn := func(mode, path string) struct{ name, path string } {
		return struct{ name, path string }{mode, "/login#shot=" + mode + "&to=" + url.QueryEscape(path)}
	}
	screens := []struct{ name, path string }{
		signedIn("settings", "/settings/encryption"),
		signedIn("compose-all", "/mail/inbox?compose=1"),
		signedIn("compose-mixed", "/mail/inbox?compose=1"),
		signedIn("compose-none", "/mail/inbox?compose=1"),
		signedIn("reader-verified", fmt.Sprintf("/mail/inbox/%d", verifiedID)),
		signedIn("reader-bad", fmt.Sprintf("/mail/inbox/%d", badID)),
		signedIn("reader-mismatch", fmt.Sprintf("/mail/inbox/%d", mismatchID)),
		signedIn("reader-partial", fmt.Sprintf("/mail/inbox/%d", partialID)),
		signedIn("reader-sent-secure", fmt.Sprintf("/mail/sent/%d", sentID)),
		{"secure-form", "/s/" + link + "#shot=secure-form"},
		{"secure-open", "/s/" + link + "#shot=secure-open"},
	}
	if only := os.Getenv("UM_SHOTS_ONLY"); only != "" {
		var keep []struct{ name, path string }
		for _, s := range screens {
			if strings.Contains(only, s.name) {
				keep = append(keep, s)
			}
		}
		screens = keep
	}
	sizes := []string{"320,640", "360,740", "390,844", "430,932", "768,1024", "1024,768", "1440,900", "844,390"}
	if s := os.Getenv("UM_SHOTS_SIZES"); s != "" {
		sizes = strings.Fields(s)
	}
	type job struct{ name, path, dim string }
	jobs := make(chan job)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				shot := filepath.Join(out, j.name+"-"+strings.Replace(j.dim, ",", "x", 1)+".png")
				prof, _ := os.MkdirTemp("", "shot")
				w, h := dims(j.dim)
				// Headless Chrome keeps windows at least ~500 px wide: the page
				// runs in a frame of the exact size (its own viewport and media
				// queries), and the picture is cut to it. Real time (the pages
				// decrypt with Argon2), not virtual time.
				frame := srv.URL + "/__frame?w=" + strconv.Itoa(w) + "&h=" + strconv.Itoa(h) + "&src=" + url.QueryEscape(j.path)
				cctx, cancel := context.WithTimeout(ctx, 150*time.Second)
				cmd := exec.CommandContext(cctx, chrome, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--timeout=60000",
					"--user-data-dir="+prof, "--lang=de-DE", fmt.Sprintf("--window-size=%d,%d", max(w, 600), h+200), "--screenshot="+shot, frame)
				if b, err := cmd.CombinedOutput(); err != nil {
					t.Errorf("%s %s: %v %s", j.name, j.dim, err, b)
				}
				cancel()
				os.RemoveAll(prof)
				if err := cropPNG(shot, w, h); err != nil {
					t.Errorf("%s %s: crop: %v", j.name, j.dim, err)
				}
			}
		}()
	}
	for i, s := range screens {
		for k, d := range sizes {
			jobs <- job{s.name, s.path, d}
			if i == 0 && k == 0 {
				// The first sign-in switches the account to sign-in v2: alone.
				for start := time.Now(); time.Since(start) < 90*time.Second; {
					mu.Lock()
					n := len(reports)
					mu.Unlock()
					if n > 0 {
						break
					}
					time.Sleep(200 * time.Millisecond)
				}
			}
		}
	}
	close(jobs)
	wg.Wait()
	var names []string
	for k := range reports {
		names = append(names, k)
	}
	sort.Strings(names)
	var lines []string
	for _, k := range names {
		lines = append(lines, k+"  "+reports[k])
		if !strings.Contains(reports[k], "ok=true") {
			t.Errorf("overflow: %s %s", k, reports[k])
		}
	}
	_ = os.WriteFile(filepath.Join(out, "overflow-report.txt"), []byte(strings.Join(lines, "\n")+"\n"), 0o644)
	if want := len(screens) * len(sizes); len(reports) < want {
		t.Errorf("only %d of %d pages reported", len(reports), want)
	}
	t.Logf("screenshots in %s", out)
}
