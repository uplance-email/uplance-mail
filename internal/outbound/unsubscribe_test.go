package outbound

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/auth"
	"uplancemail/internal/submit"
)

func TestUnsubscribeToken(t *testing.T) {
	k := deriveUnsubKeys([]byte("secret one"))
	tok := k.token(42, "Reader@Remote.Test")
	uid, h, ok := k.parse(tok)
	if !ok || uid != 42 || string(h) != string(k.rcptHash(42, "reader@remote.test")) {
		t.Fatalf("parse = %d %x %v", uid, h, ok)
	}
	if strings.Contains(strings.ToLower(tok), "reader") || len(tok) != 66 {
		t.Fatalf("token %q", tok)
	}
	// The account id is not readable from the token (sealed), and the
	// recipient hash differs per sender: lists and links of two senders
	// cannot be matched.
	raw, _ := base64.RawURLEncoding.DecodeString(tok)
	if bytes.Contains(raw, binary.BigEndian.AppendUint64(nil, 42)) {
		t.Fatal("token shows the account id")
	}
	if bytes.Equal(k.rcptHash(42, "a@b.test"), k.rcptHash(43, "a@b.test")) {
		t.Fatal("recipient hash is the same for two senders")
	}
	other := k.token(43, "Reader@Remote.Test")
	ro, _ := base64.RawURLEncoding.DecodeString(other)
	if bytes.Equal(raw[17:33], ro[17:33]) {
		t.Fatal("tokens of two senders share the recipient hash")
	}
	// Any change, another key, other lengths and versions are refused.
	b := []byte(tok)
	for i := range b {
		c := append([]byte(nil), b...)
		if c[i] == 'A' {
			c[i] = 'B'
		} else {
			c[i] = 'A'
		}
		if _, _, ok := k.parse(string(c)); ok {
			t.Fatalf("tampered token accepted (position %d)", i)
		}
	}
	if _, _, ok := deriveUnsubKeys([]byte("secret two")).parse(tok); ok {
		t.Fatal("token valid under another key")
	}
	for _, bad := range []string{"", "abc", tok + "A", tok[:65], "!" + tok[1:]} {
		if _, _, ok := k.parse(bad); ok {
			t.Fatalf("parse(%q) accepted", bad)
		}
	}
	if k.token(42, "a@b.test") == k.token(43, "a@b.test") {
		t.Fatal("the token does not depend on the account")
	}
}

// The link from a pool message: GET shows a confirmation page and changes
// nothing; the one-click POST (also cross-origin, no session) puts the
// recipient on the sender's list as a hash; the next submission to it is
// skipped and the sender is told.
func TestOneClickUnsubscribe(t *testing.T) {
	p := poolSetup(t)
	ctx := context.Background()
	p.setPool(p.alice.ID, "bulk")
	rec, err := p.submit(submit.Submission{Kind: submit.KindUser, UserID: p.alice.ID, MailFrom: "letter@news.example",
		Rcpts: []string{"reader@remote.test"}, Source: "test"}, newsMsg("letter@news.example", "reader@remote.test"))
	if err != nil {
		t.Fatal(err)
	}
	p.waitRcpt(rec.ID, "reader@remote.test", func(s rcptState) bool { return s.status == "delivered" })
	link := strings.Trim(headerValue(string(p.mx.received()[0].data), "List-Unsubscribe"), "<>")
	u, err := url.Parse(link)
	if err != nil || !strings.HasPrefix(u.Path, "/u/") {
		t.Fatalf("link %q", link)
	}
	path := p.env.URL + u.Path
	count := func() int {
		var n int
		p.st.Reader().QueryRow(`SELECT count(*) FROM outbound_suppressions WHERE user_id = ?`, p.alice.ID).Scan(&n)
		return n
	}

	req, _ := http.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Accept-Language", "en-US,en;q=0.8")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	page := string(body)
	if res.StatusCode != 200 || !strings.Contains(page, `<form method="post" action="`+u.Path+`">`) || !strings.Contains(page, "Unsubscribe") ||
		strings.Contains(page, "<script") || strings.Contains(page, "http://") || strings.Contains(page, "https://") {
		t.Fatalf("confirm page %d:\n%s", res.StatusCode, page)
	}
	if csp := res.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self'") {
		t.Errorf("CSP %q", csp)
	}
	// Its own icon, so the browser does not ask for /favicon.ico (a 404).
	if !strings.Contains(page, `<link rel="icon" href="/favicon.svg"`) {
		t.Error("confirm page has no icon link")
	}
	if count() != 0 {
		t.Fatal("GET changed state")
	}
	// German by default.
	res, _ = http.Get(path)
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(body), "Abmelden") || !strings.Contains(string(body), `lang="de"`) {
		t.Errorf("German page:\n%s", body)
	}

	// RFC 8058: the provider posts from its servers; a browser-based client
	// may post across origins. Neither has a session or a CSRF token.
	req, _ = http.NewRequest(http.MethodPost, path, strings.NewReader("List-Unsubscribe=One-Click"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://webmail.elsewhere.example")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 || count() != 1 {
		t.Fatalf("one-click POST: %d, %d entries", res.StatusCode, count())
	}
	// Stored as the keyed hash only, and a second click changes nothing.
	k := p.q.unsubKeys(ctx)
	var source string
	if err := p.st.Reader().QueryRow(`SELECT source FROM outbound_suppressions WHERE user_id = ? AND rcpt_hash = ?`, p.alice.ID,
		k.rcptHash(p.alice.ID, "READER@remote.test")).Scan(&source); err != nil || source != "unsubscribe" {
		t.Fatalf("suppression row: %q %v", source, err)
	}
	if res, err := http.Post(path, "application/x-www-form-urlencoded", strings.NewReader("List-Unsubscribe=One-Click")); err != nil {
		t.Fatal(err)
	} else if res.Body.Close(); res.StatusCode != 200 || count() != 1 {
		t.Fatalf("second POST: HTTP %d, %d entries", res.StatusCode, count())
	}
	// Counted once: the second click added nothing.
	var unsubscribed int
	p.st.Reader().QueryRow(`SELECT COALESCE(sum(n), 0) FROM outbound_daily WHERE metric = 'unsubscribed'`).Scan(&unsubscribed)
	if unsubscribed != 1 {
		t.Fatalf("unsubscribed counter %d", unsubscribed)
	}
	// The route never makes other unsafe cross-origin requests pass.
	req, _ = http.NewRequest(http.MethodPost, p.env.URL+"/api/auth/logout", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	if res, err := http.DefaultClient.Do(req); err != nil {
		t.Fatal(err)
	} else if res.Body.Close(); res.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin protection elsewhere: HTTP %d", res.StatusCode)
	}
	// A broken or foreign token is refused and stores nothing.
	for _, bad := range []string{"/u/xyz", "/u/" + deriveUnsubKeys([]byte("other")).token(p.alice.ID, "x@remote.test")} {
		res, err := http.Post(p.env.URL+bad, "application/x-www-form-urlencoded", strings.NewReader("List-Unsubscribe=One-Click"))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 404 {
			t.Fatalf("%s: HTTP %d", bad, res.StatusCode)
		}
	}
	if count() != 1 {
		t.Fatal("a bad token stored something")
	}

	// The next pool mail skips the recipient and says so.
	sub := p.env.App.Bus.Subscribe(p.alice.ID, 16)
	defer sub.Close()
	rec, err = p.submit(submit.Submission{Kind: submit.KindUser, UserID: p.alice.ID, MailFrom: "letter@news.example",
		Rcpts: []string{"Reader@remote.test", "other@remote.test"}, Source: "test"}, newsMsg("letter@news.example", "list@news.example"))
	if err != nil || rec.Skipped != 1 {
		t.Fatalf("skip: %+v %v", rec, err)
	}
	var queued int
	p.st.Reader().QueryRow(`SELECT count(*) FROM outbound_rcpts WHERE message_id = ?`, rec.ID).Scan(&queued)
	if queued != 1 {
		t.Fatalf("%d recipients queued", queued)
	}
	waitEvent(t, sub, EventSuppressed)
	// Only suppressed recipients: refused as a recipient error.
	_, err = p.submit(submit.Submission{Kind: submit.KindUser, UserID: p.alice.ID, MailFrom: "letter@news.example",
		Rcpts: []string{"reader@remote.test"}, Source: "test"}, newsMsg("letter@news.example", "reader@remote.test"))
	var re *submit.RecipientError
	if !errors.As(err, &re) || !strings.Contains(re.Reason, "unsubscribed") {
		t.Fatalf("all suppressed: %v", err)
	}
	// The list is the sender's and holds for its bulk mail only: personal
	// mail (from the main address or the pool's domain) is not affected ...
	if rec, err := p.userSubmit("alice@example.test", []string{"reader@remote.test"}, simpleMsg("alice@example.test", "reader@remote.test", "x")); err != nil || rec.Skipped != 0 {
		t.Fatalf("main address mail: %+v %v", rec, err)
	}
	if rec, err := p.submit(submit.Submission{Kind: submit.KindUser, UserID: p.alice.ID, MailFrom: "letter@news.example",
		Rcpts: []string{"reader@remote.test"}, Source: "test"}, personalMsg("letter@news.example", "reader@remote.test")); err != nil || rec.Skipped != 0 {
		t.Fatalf("personal mail from the pool's domain: %+v %v", rec, err)
	}
	// ... but the newsletter sent from outside the pool (the main address)
	// still skips those who unsubscribed.
	_, err = p.submit(submit.Submission{Kind: submit.KindUser, UserID: p.alice.ID, MailFrom: "alice@example.test",
		Rcpts: []string{"reader@remote.test"}, Source: "test"}, newsMsg("alice@example.test", "reader@remote.test"))
	if !errors.As(err, &re) || !strings.Contains(re.Reason, "unsubscribed") {
		t.Fatalf("bulk mail outside the pool: %v", err)
	}
	if n, b, err := SuppressionCount(ctx, p.st, p.alice.ID); err != nil || n != 1 || b != 0 {
		t.Fatalf("SuppressionCount = %d %d %v", n, b, err)
	}
}

// Invalid tokens and page views have global caps of their own: a flood of
// either does not refuse valid one-click unsubscribes.
func TestUnsubscribeLimitsSeparate(t *testing.T) {
	p := poolSetup(t)
	ctx := context.Background()
	oldBad, oldBadGlobal, oldView := unsubBadLimit, unsubBadGlobalLimit, unsubViewLimit
	t.Cleanup(func() { unsubBadLimit, unsubBadGlobalLimit, unsubViewLimit = oldBad, oldBadGlobal, oldView })
	unsubBadLimit = auth.Limit{Max: 100, Window: time.Minute}
	unsubBadGlobalLimit = auth.Limit{Max: 3, Window: time.Minute}
	unsubViewLimit = auth.Limit{Max: 3, Window: time.Minute}

	k := p.q.unsubKeys(ctx)
	valid := func(i int) string { return p.env.URL + "/u/" + k.token(p.alice.ID, fmt.Sprintf("r%d@remote.test", i)) }
	post := func(u string) int {
		res, err := http.Post(u, "application/x-www-form-urlencoded", strings.NewReader("List-Unsubscribe=One-Click"))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	get := func(u string) int {
		res, err := http.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	for i := range 4 {
		want := http.StatusNotFound
		if i == 3 {
			want = http.StatusTooManyRequests
		}
		if st := post(p.env.URL + "/u/bad" + fmt.Sprint(i)); st != want {
			t.Fatalf("bad token %d: HTTP %d", i, st)
		}
	}
	if st := post(valid(1)); st != http.StatusOK {
		t.Fatalf("valid POST after bad tokens: HTTP %d", st)
	}
	for i := range 4 {
		want := http.StatusOK
		if i == 3 {
			want = http.StatusTooManyRequests
		}
		if st := get(valid(10 + i)); st != want {
			t.Fatalf("view %d: HTTP %d", i, st)
		}
	}
	if st := post(valid(2)); st != http.StatusOK {
		t.Fatalf("valid POST after views: HTTP %d", st)
	}
	var n int
	p.st.Reader().QueryRow(`SELECT count(*) FROM outbound_suppressions WHERE user_id = ?`, p.alice.ID).Scan(&n)
	if n != 2 {
		t.Fatalf("%d suppressions", n)
	}
}
