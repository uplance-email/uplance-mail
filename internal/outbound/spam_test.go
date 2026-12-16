package outbound

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"

	"uplancemail/internal/apptest"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/inbound"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// ---------------------------------------------------------------- fakes

// blDNS answers domain block list queries from a map; delay simulates a
// hanging resolver.
type blDNS struct {
	mu    sync.Mutex
	hosts map[string][]string
	delay time.Duration
	asked []string
}

func (r *blDNS) LookupHost(ctx context.Context, host string) ([]string, error) {
	r.mu.Lock()
	r.asked = append(r.asked, host)
	d := r.delay
	a, ok := r.hosts[host]
	r.mu.Unlock()
	if d > 0 {
		select {
		case <-time.After(d):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if !ok {
		return nil, notFound(host)
	}
	return a, nil
}
func (r *blDNS) LookupTXT(context.Context, string) ([]string, error) { return nil, errors.New("x") }
func (r *blDNS) LookupMX(context.Context, string) ([]*net.MX, error) { return nil, errors.New("x") }
func (r *blDNS) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return nil, errors.New("x")
}
func (r *blDNS) LookupAddr(context.Context, string) ([]string, error) { return nil, errors.New("x") }

var _ inbound.Resolver = (*blDNS)(nil)

// spamSet installs settings directly (no admin round trip).
func (h *harness) spamSet(f func(s *SpamSettings)) {
	s := *h.q.spam.settings(context.Background())
	f(&s)
	if errs := s.normalize(); errs != nil {
		h.t.Fatalf("settings: %v", errs)
	}
	h.q.spam.setSettings(&s)
}

func (h *harness) hold(id int64) string {
	var s string
	h.st.Reader().QueryRow(`SELECT hold FROM outbound_messages WHERE id = ?`, id).Scan(&s)
	return s
}

// ---------------------------------------------------------------- messages

func htmlMsg(fromName, from, to, subject, html string) string {
	return "From: " + fromName + " <" + from + ">\r\nTo: " + to + "\r\nSubject: " + subject +
		"\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" + html + "\r\n"
}

// holdMsg scores brand impersonation + credential wording with a link (8).
func holdMsg(from string) string {
	return htmlMsg("PayPal Service", from, "x@remote.test", "Account notice",
		`<p>Please verify your account today.</p><p><a href="https://secure-login.example/">Open</a></p>`)
}

// rejectMsg adds more wording and a deceptive link text (13.5+).
func rejectMsg(from string) string {
	return htmlMsg("PayPal Security", from, "x@remote.test", "Your account has been suspended",
		`<p>Unusual sign-in activity. Please verify your account and enter your password.</p>`+
			`<a href="http://evil.example/login">https://www.paypal.com/signin</a>`)
}

func attachMsg(from, filename, ctype string, data []byte) string {
	return "From: Alice <" + from + ">\r\nTo: x@remote.test\r\nSubject: files\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=b1\r\n\r\n--b1\r\nContent-Type: text/plain\r\n\r\nSee attached.\r\n" +
		"--b1\r\nContent-Type: " + ctype + "\r\nContent-Disposition: attachment; filename=\"" + filename + "\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(data) + "\r\n--b1--\r\n"
}

func zipWith(t *testing.T, name string, encrypted bool) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	fh := &zip.FileHeader{Name: name, Method: zip.Store}
	if encrypted {
		fh.Flags |= 0x1
	}
	w, err := zw.CreateHeader(fh)
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("MZ payload"))
	zw.Close()
	return buf.Bytes()
}

func reasonSet(res *scanResult) map[string]bool {
	m := map[string]bool{}
	for _, r := range res.Reasons {
		k := r.Reason
		if i := strings.IndexByte(k, ':'); i > 0 && (strings.HasPrefix(k, "bulk=") || strings.HasPrefix(k, "uribl=")) {
			k = k[:i]
		}
		m[k] = true
	}
	return m
}

// ---------------------------------------------------------------- heuristics

func TestSpamHeuristics(t *testing.T) {
	g := newSpamGuard(nil, nil, nil)
	set := defaultSpamSettings(nil)
	set.normalize()
	old := &store.User{CreatedAt: time.Now().Add(-30 * 24 * time.Hour)}
	fresh := &store.User{CreatedAt: time.Now().Add(-time.Hour)}
	scan := func(raw string, in scanInput) *scanResult {
		t.Helper()
		in.Meta = mailmsg.ParseMeta(strings.NewReader(raw))
		in.Size = int64(len(raw))
		in.Open = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(raw)), nil }
		if in.Kind == "" {
			in.Kind = submit.KindUser
		}
		if in.User == nil {
			in.User = old
		}
		if in.Rcpts == 0 {
			in.Rcpts = 1
		}
		in.Now = time.Now()
		return g.scan(context.Background(), set, in)
	}

	cases := []struct {
		name    string
		raw     string
		in      scanInput
		want    []string
		verdict string
	}{
		{"normal", simpleMsg("alice@example.test", "x@remote.test", "lunch?"), scanInput{}, nil, verdictAllow},
		{"normal with link", htmlMsg("Alice", "alice@example.test", "x@remote.test", "docs",
			`<p>Docs are at <a href="https://docs.example.org/x">https://docs.example.org/x</a></p><p>plain text too</p>`), scanInput{}, nil, verdictAllow},
		{"phishing wording + brand", holdMsg("alice@example.test"), scanInput{},
			[]string{"from=brand-impersonation", "phish=credential-wording", "phish=brand-and-credential-wording"}, verdictHold},
		{"phishing + mismatched link", rejectMsg("alice@example.test"), scanInput{},
			[]string{"url=text-mismatch", "phish=credential-wording", "from=brand-impersonation"}, verdictReject},
		{"brand on own domain", htmlMsg("PayPal", "service@paypal.com", "x@remote.test", "hi", "<p>hello</p>"), scanInput{}, nil, verdictAllow},
		{"wording without link", simpleMsg("alice@example.test", "x@remote.test", "Please verify your account"), scanInput{},
			[]string{"phish=credential-wording-no-link"}, verdictAllow},
		{"many recipients", simpleMsg("alice@example.test", "x@remote.test", "hi"), scanInput{Rcpts: 60}, []string{"bulk=many-recipients"}, verdictAllow},
		{"new account bulk links", htmlMsg("Alice", "alice@example.test", "x@remote.test", "offer",
			`<a href="https://shop.example/">shop</a>`), scanInput{User: fresh, Rcpts: 20}, []string{"account=new-bulk-links"}, verdictAllow},
		{"executable", attachMsg("alice@example.test", "invoice.exe", "application/octet-stream", []byte("MZ")), scanInput{},
			[]string{"attach=executable"}, verdictAllow},
		{"macro", attachMsg("alice@example.test", "invoice.docm", "application/octet-stream", []byte("x")), scanInput{},
			[]string{"attach=macro"}, verdictAllow},
		{"zip with executable", attachMsg("alice@example.test", "invoice.zip", "application/zip", zipWith(t, "dir/invoice.pdf.scr", false)),
			scanInput{}, []string{"attach=archive-executable"}, verdictHold},
		{"encrypted zip", attachMsg("alice@example.test", "data.zip", "application/zip", zipWith(t, "report.pdf", true)), scanInput{},
			[]string{"attach=encrypted-archive"}, verdictAllow},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := scan(c.raw, c.in)
			got := reasonSet(res)
			for _, w := range c.want {
				if !got[w] {
					t.Errorf("missing %s in %+v", w, res.Reasons)
				}
			}
			if c.want == nil && res.Score > 1 {
				t.Errorf("clean message scored %.1f: %+v", res.Score, res.Reasons)
			}
			if res.Verdict != c.verdict {
				t.Errorf("verdict %s (score %.1f, %+v), want %s", res.Verdict, res.Score, res.Reasons, c.verdict)
			}
		})
	}

	t.Run("campaign", func(t *testing.T) {
		body := strings.Repeat("Limited offer on premium watches, best prices guaranteed. ", 4)
		raw := simpleMsg("alice@example.test", "x@remote.test", "offer")
		raw = strings.Replace(raw, "Hello there.\nSecond line.", body, 1)
		res := scan(raw, scanInput{Rcpts: 30, HashCounts: func(string) (int, int) { return 80, 0 }})
		if !reasonSet(res)["bulk=campaign-same-body"] {
			t.Errorf("same-user campaign not detected: %+v", res.Reasons)
		}
		res = scan(raw, scanInput{HashCounts: func(string) (int, int) { return 0, 5 }})
		if !reasonSet(res)["bulk=campaign-many-users"] || res.Verdict != verdictHold {
			t.Errorf("cross-user campaign: %s %+v", res.Verdict, res.Reasons)
		}
		short := scan(simpleMsg("alice@example.test", "x@remote.test", "ok"), scanInput{HashCounts: func(string) (int, int) { return 1000, 1000 }})
		if short.Hash != "" || short.Score != 0 {
			t.Errorf("short bodies must not be fingerprinted: %+v", short.Reasons)
		}
	})

	t.Run("domain block lists", func(t *testing.T) {
		dns := &blDNS{hosts: map[string][]string{
			"bad.example.dbl.spamhaus.org.":     {"127.0.1.2"},
			"refused.example.multi.surbl.org.":  {"127.0.0.1"},       // SURBL: query blocked, not a listing
			"refused.example.dbl.spamhaus.org.": {"127.255.255.254"}, // Spamhaus: public resolver
		}}
		g.setResolver(dns)
		defer g.setResolver(nil)
		raw := htmlMsg("Alice", "alice@example.test", "x@remote.test", "links",
			`<a href="https://www.bad.example/x">a</a> <a href="https://refused.example/">b</a> https://sub.bad.example/y`)
		res := scan(raw, scanInput{})
		n := 0
		for _, r := range res.Reasons {
			if strings.HasPrefix(r.Reason, "uribl=") {
				n++
				if r.Reason != "uribl=dbl.spamhaus.org:bad.example" {
					t.Errorf("unexpected hit %s", r.Reason)
				}
			}
		}
		if n != 1 || res.Verdict != verdictHold {
			t.Errorf("want exactly one DBL hit and hold: %s %+v", res.Verdict, res.Reasons)
		}
	})
}

// ---------------------------------------------------------------- flows

func TestSpamNormalMailUnchanged(t *testing.T) {
	h := setup(t, nil)
	raw := htmlMsg("Alice", "alice@example.test", "carol@remote.test", "notes",
		`<p>Minutes are at <a href="https://wiki.example.org/m">https://wiki.example.org/m</a>.</p>`)
	rec, err := h.userSubmit("alice@example.test", []string{"carol@remote.test"}, raw)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "delivery", func() bool { return len(h.mx.received()) == 1 })
	got := string(h.mx.received()[0].data)
	if !strings.HasSuffix(strings.ReplaceAll(got, "\r\n", "\n"), strings.ReplaceAll(strings.SplitN(raw, "\r\n\r\n", 2)[1], "\r\n", "\n")) {
		t.Errorf("body changed:\n%s", got)
	}
	if strings.Contains(got, "X-Spam") {
		t.Errorf("spam headers added:\n%s", got)
	}
	if n := h.count(`SELECT count(*) FROM outbound_spam`); n != 0 || h.hold(rec.ID) != "" {
		t.Errorf("clean mail recorded as spam: %d rows, hold %q", n, h.hold(rec.ID))
	}
	// Local-only mail is not scanned at all.
	if _, err := h.userSubmit("alice@example.test", []string{"bob@example.test"}, rejectMsg("alice@example.test")); err != nil {
		t.Errorf("local mail must not be scanned: %v", err)
	}
}

func TestSpamHoldApproveReject(t *testing.T) {
	h := setup(t, nil)
	root := h.env.Admin("root@example.test", pw)
	sub := h.env.App.Bus.Subscribe(root.ID, 16)
	defer sub.Close()
	h.spamSet(func(s *SpamSettings) { s.BlockLimit = 0 })

	rec, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, holdMsg("alice@example.test"))
	if err != nil {
		t.Fatalf("held message must be accepted: %v", err)
	}
	if h.hold(rec.ID) != "held" {
		t.Fatalf("hold = %q", h.hold(rec.ID))
	}
	select {
	case ev := <-sub.C:
		if ev.Type != EventHeld {
			t.Errorf("event %s", ev.Type)
		}
		if d, _ := ev.Data.(map[string]any); d["subject"] != nil || d["rcpts"] != 1 {
			t.Errorf("held event data %v", ev.Data)
		}
	case <-time.After(5 * time.Second):
		t.Error("no held event for the admin")
	}
	time.Sleep(300 * time.Millisecond) // several runner passes
	if len(h.mx.received()) != 0 {
		t.Fatal("held message was delivered")
	}

	admin := h.env.Login("root@example.test", pw)
	var page struct{ Items []SpamEntryDTO }
	if s := admin.Get("/api/admin/outbound/spam/held", &page); s != 200 || len(page.Items) != 1 || page.Items[0].QueueID != rec.ID {
		t.Fatalf("held list: %d %+v", s, page)
	}
	// By default a moderator sees traffic data and the automated result
	// only (secrecy of telecommunications): no subject, no text, no
	// recipient addresses.
	var det HeldDetailDTO
	if s := admin.Get(fmt.Sprintf("/api/admin/outbound/spam/held/%d", rec.ID), &det); s != 200 || det.Status != "held" ||
		len(det.Entry.Reasons) == 0 || det.Entry.Subject != "" || det.ContentAllowed || !det.AwaitingSender ||
		len(det.Domains) != 1 || det.Domains[0].Domain != "remote.test" || det.Domains[0].Count != 1 || det.Size == 0 {
		t.Fatalf("detail: %d %+v", s, det)
	}
	var raw map[string]any
	admin.Get(fmt.Sprintf("/api/admin/outbound/spam/held/%d", rec.ID), &raw)
	if b, _ := json.Marshal(raw); strings.Contains(string(b), "verify your account") || strings.Contains(string(b), "Account notice") ||
		strings.Contains(string(b), "x@remote.test") {
		t.Errorf("default detail shows content: %s", b)
	}
	var apiErr apptest.APIError
	if s := admin.Do("GET", fmt.Sprintf("/api/admin/outbound/spam/held/%d/content", rec.ID), nil, nil, &apiErr); s != 403 || apiErr.Error.Code != "consent_required" {
		t.Errorf("content without consent: %d %+v", s, apiErr)
	}
	var queued map[string]any
	if admin.Get(fmt.Sprintf("/api/admin/outbound/queue/%d", rec.ID), &queued); strings.Contains(fmt.Sprint(queued), "ubject") {
		t.Errorf("queue detail shows a subject: %v", queued)
	}
	// The subject is not stored with the spam entry at all; the queued
	// plaintext is not in the full-text index.
	if n := h.count(`SELECT count(*) FROM outbound_spam WHERE message_id = ? AND subject <> ''`, rec.ID); n != 0 {
		t.Errorf("held entry with subject: %d", n)
	}
	// The sender was asked (in the app and the mailbox) and sees their own message.
	if n := h.count(`SELECT count(*) FROM notices_items WHERE user_id = ? AND kind = 'held' AND ref = ?`, h.alice.ID, fmt.Sprintf("queue:%d", rec.ID)); n != 1 {
		t.Errorf("held notice: %d", n)
	}
	alice := h.env.Login("alice@example.test", pw)
	var mine struct{ Items []MyHeldDTO }
	if s := alice.Get("/api/outbound/held", &mine); s != 200 || len(mine.Items) != 1 || mine.Items[0].Subject != "Account notice" ||
		mine.Items[0].Consent != "asked" || mine.Items[0].ConsentUntil == nil {
		t.Errorf("own held list: %d %+v", s, mine)
	}
	var bobsView struct{ Items []MyHeldDTO }
	if h.env.Login("bob@example.test", pw).Get("/api/outbound/held", &bobsView); len(bobsView.Items) != 0 {
		t.Errorf("someone else's held mail listed: %+v", bobsView)
	}
	if n := h.count(`SELECT count(*) FROM blobs b JOIN outbound_messages m ON m.blob_id = b.id WHERE m.id = ? AND b.fts = 0`, rec.ID); n != 1 {
		t.Errorf("queued blob was indexed")
	}
	var q struct{ Items []MessageDTO }
	if s := admin.Get("/api/admin/outbound/queue?status=held", &q); s != 200 || len(q.Items) != 1 || q.Items[0].Status != "held" {
		t.Errorf("queue held filter: %d %+v", s, q)
	}
	if s := admin.Post(fmt.Sprintf("/api/admin/outbound/spam/held/%d/approve", rec.ID), nil, nil); s != 204 {
		t.Fatalf("approve: %d", s)
	}
	waitFor(t, "approved delivery", func() bool { return len(h.mx.received()) == 1 })
	// Decided and delivered: the subject is gone from the queue and the log.
	waitFor(t, "subject cleared", func() bool {
		return h.count(`SELECT count(*) FROM outbound_messages WHERE id = ? AND subject = '' AND done_at > 0`, rec.ID) == 1
	})
	if n := h.count(`SELECT count(*) FROM outbound_spam WHERE message_id = ? AND subject <> ''`, rec.ID); n != 0 {
		t.Errorf("approved entry kept its subject")
	}
	if s := admin.Post(fmt.Sprintf("/api/admin/outbound/spam/held/%d/approve", rec.ID), nil, nil); s != 409 {
		t.Errorf("second approve: %d", s)
	}

	// Reject with a DSN to the sender: not while the sender may still
	// answer; with their consent the moderator sees the content (audited).
	rec2, err := h.userSubmit("alice@example.test", []string{"y@remote.test"}, holdMsg("alice@example.test"))
	if err != nil || h.hold(rec2.ID) != "held" {
		t.Fatalf("second hold: %v %q", err, h.hold(rec2.ID))
	}
	if s := admin.Do("POST", fmt.Sprintf("/api/admin/outbound/spam/held/%d/reject", rec2.ID), map[string]any{"dsn": true}, nil, &apiErr); s != 409 ||
		apiErr.Error.Code != "awaiting_sender" {
		t.Fatalf("reject while the sender may answer: %d %+v", s, apiErr)
	}
	if s := h.env.Login("bob@example.test", pw).Post(fmt.Sprintf("/api/outbound/held/%d/consent", rec2.ID), nil, nil); s != 404 {
		t.Errorf("consent by someone else: %d", s)
	}
	if s := alice.Post(fmt.Sprintf("/api/outbound/held/%d/consent", rec2.ID), nil, nil); s != 204 {
		t.Fatalf("consent: %d", s)
	}
	var content HeldContentDTO
	if s := admin.Get(fmt.Sprintf("/api/admin/outbound/spam/held/%d/content", rec2.ID), &content); s != 200 ||
		!strings.Contains(content.Text, "verify your account") || len(content.Recipients) != 1 || content.Recipients[0].Rcpt != "y@remote.test" {
		t.Fatalf("content with consent: %d %+v", s, content)
	}
	for _, hd := range content.Headers {
		if !contentHeaders[strings.ToLower(hd.Name)] {
			t.Errorf("review shows header %s", hd.Name)
		}
	}
	if n := h.count(`SELECT count(*) FROM audit_log WHERE action = 'outbound.held_content_view' AND user_id = ? AND target = ?`,
		root.ID, fmt.Sprint(rec2.ID)); n != 1 {
		t.Errorf("content access audit: %d", n)
	}
	if s := admin.Post(fmt.Sprintf("/api/admin/outbound/spam/held/%d/reject", rec2.ID), map[string]any{"dsn": true, "note": "Phishing für ein Bankkonto."}, nil); s != 204 {
		t.Fatalf("reject: %d", s)
	}
	if n := h.count(`SELECT count(*) FROM notices_items WHERE user_id = ? AND kind = 'held_rejected' AND body LIKE '%Phishing für ein Bankkonto.%'
		AND body LIKE '%Mit deiner Zustimmung%' AND body LIKE '%Art. 17%' AND body NOT LIKE '%Account notice%'`, h.alice.ID); n != 1 {
		t.Errorf("statement of reasons for the rejection: %d", n)
	}
	if n := h.count(`SELECT count(*) FROM outbound_messages m JOIN outbound_spam s ON s.message_id = m.id
		WHERE m.id = ? AND (m.subject <> '' OR s.subject <> '')`, rec2.ID); n != 0 {
		t.Errorf("rejected message kept its subject")
	}
	if st := h.rcpt(rec2.ID, "y@remote.test"); st.status != "failed" || st.lastStatus != "5.7.1" {
		t.Errorf("rejected rcpt: %+v", st)
	}
	// Alice signed in, so her mailbox is sealed now: the DSN is checked in
	// the queue rather than by its subject.
	waitFor(t, "spam DSN", func() bool {
		return h.count(`SELECT count(*) FROM outbound_rcpts r JOIN outbound_messages m ON m.id = r.message_id
			WHERE m.source = 'dsn' AND r.rcpt = 'alice@example.test' AND r.status = 'delivered'`) == 1
	})
	time.Sleep(200 * time.Millisecond)
	if len(h.mx.received()) != 1 {
		t.Error("rejected message was delivered")
	}
	var log struct{ Items []SpamEntryDTO }
	if s := admin.Get("/api/admin/outbound/spam/log", &log); s != 200 || len(log.Items) != 2 || log.Items[0].Decision != "rejected" || log.Items[1].Decision != "approved" {
		t.Errorf("log: %d %+v", s, log)
	}
	if n := h.count(`SELECT count(*) FROM audit_log WHERE action IN ('outbound.spam_held', 'outbound.spam_approve', 'outbound.spam_reject')`); n != 4 {
		t.Errorf("audit entries: %d", n)
	}
}

func TestSpamRejectAndAutoSuspend(t *testing.T) {
	h := setup(t, nil)
	root := h.env.Admin("root@example.test", pw)
	sub := h.env.App.Bus.Subscribe(root.ID, 16)
	defer sub.Close()

	_, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, rejectMsg("alice@example.test"))
	var se *SpamError
	if !errors.As(err, &se) || se.Suspended || !strings.Contains(se.Message, "phishing") {
		t.Fatalf("reject: %v", err)
	}
	var he *httpapi.Error
	if !errors.As(err, &he) || he.Status != 422 || he.Code != "message_rejected" {
		t.Errorf("HTTP mapping: %+v", he)
	}
	if n := h.count(`SELECT count(*) FROM outbound_messages WHERE user_id = ?`, h.alice.ID); n != 0 {
		t.Errorf("rejected message was queued: %d", n)
	}
	if n := h.count(`SELECT count(*) FROM outbound_spam WHERE verdict = 'reject' AND subject <> ''`); n != 0 {
		t.Errorf("rejects stored with their subject: %d", n)
	}
	// Two more blocks (a hold counts too) reach the limit of 3.
	h.userSubmit("alice@example.test", []string{"x@remote.test"}, rejectMsg("alice@example.test"))
	if _, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, holdMsg("alice@example.test")); err != nil {
		t.Fatalf("third (held): %v", err)
	}
	deadline := time.After(5 * time.Second)
	for got := false; !got; {
		select {
		case ev := <-sub.C:
			got = ev.Type == EventSuspended
		case <-deadline:
			t.Fatal("no suspension event")
		}
	}
	_, err = h.userSubmit("alice@example.test", []string{"x@remote.test"}, simpleMsg("alice@example.test", "x@remote.test", "hi"))
	if n := h.count(`SELECT count(*) FROM notices_items WHERE user_id = ? AND kind = 'sending_suspended' AND body LIKE '%automatisch verhängt%'
		AND body LIKE '%#missbrauch%'`, h.alice.ID); n != 1 {
		t.Errorf("statement of reasons for the suspension: %d", n)
	}
	if !errors.As(err, &se) || !se.Suspended || !errors.As(err, &he) || he.Status != 403 {
		t.Fatalf("suspended user may still send: %v", err)
	}
	// Login still works; an admin lifts the suspension.
	h.env.Login("alice@example.test", pw)
	admin := h.env.Login("root@example.test", pw)
	var sus struct{ Items []SuspensionDTO }
	if s := admin.Get("/api/admin/outbound/spam/suspensions", &sus); s != 200 || len(sus.Items) != 1 || sus.Items[0].Email != "alice@example.test" {
		t.Fatalf("suspensions: %d %+v", s, sus)
	}
	if s := admin.Delete(fmt.Sprintf("/api/admin/outbound/spam/suspensions/%d", h.alice.ID)); s != 204 {
		t.Fatalf("unsuspend: %d", s)
	}
	if n := h.count(`SELECT count(*) FROM notices_items WHERE user_id = ? AND kind = 'restored'`, h.alice.ID); n != 1 {
		t.Errorf("restored notices = %d, want 1", n)
	}
	if _, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, simpleMsg("alice@example.test", "x@remote.test", "hi")); err != nil {
		t.Errorf("after unsuspend: %v", err)
	}
	// Old blocks do not count after an unblock: one new block does not suspend again.
	h.userSubmit("alice@example.test", []string{"x@remote.test"}, rejectMsg("alice@example.test"))
	if _, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, simpleMsg("alice@example.test", "x@remote.test", "hi")); err != nil {
		t.Errorf("re-suspended by old blocks: %v", err)
	}
	if n := h.count(`SELECT count(*) FROM audit_log WHERE action IN ('outbound.suspended', 'outbound.unsuspend')`); n != 2 {
		t.Errorf("audit: %d", n)
	}
}

func TestSpamSubmissionSMTP554(t *testing.T) {
	h := setup(t, nil)
	c, err := smtp.DialStartTLS(h.env.App.Addr("submission"), h.env.TLSClientConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Auth(sasl.NewPlainClient("", "alice@example.test", pw)); err != nil {
		t.Fatal(err)
	}
	err = c.SendMail("alice@example.test", []string{"x@remote.test"}, strings.NewReader(rejectMsg("alice@example.test")))
	var se *smtp.SMTPError
	if !errors.As(err, &se) || se.Code != 554 || se.EnhancedCode != (smtp.EnhancedCode{5, 7, 1}) || !strings.Contains(se.Message, "spam") {
		t.Fatalf("want 554 5.7.1: %v", err)
	}
}

func TestSpamVirus(t *testing.T) {
	h := setup(t, nil)
	h.spamSet(func(s *SpamSettings) { s.ClamdAddr = "127.0.0.1:3310"; s.BlockLimit = 0 })
	var verdict string
	var scanErr error
	h.q.spam.setClamd(func(ctx context.Context, addr string, r io.Reader) (string, error) {
		io.Copy(io.Discard, r)
		return verdict, scanErr
	})
	verdict = "Eicar-Test-Signature"
	_, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, attachMsg("alice@example.test", "a.txt", "text/plain", []byte("eicar")))
	var se *SpamError
	if !errors.As(err, &se) || !strings.Contains(se.Message, "Eicar-Test-Signature") {
		t.Fatalf("virus: %v", err)
	}
	// Scanner error: accepted by default.
	verdict, scanErr = "", errors.New("clamd down")
	if _, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, simpleMsg("alice@example.test", "x@remote.test", "a")); err != nil {
		t.Errorf("scanner error must accept by default: %v", err)
	}
	h.spamSet(func(s *SpamSettings) { s.VirusOnError = VirusErrorTempFail })
	if _, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, simpleMsg("alice@example.test", "x@remote.test", "b")); !errors.Is(err, submit.ErrUnavailable) {
		t.Errorf("tempfail on scanner error: %v", err)
	}
	h.spamSet(func(s *SpamSettings) { s.VirusOnError = VirusErrorHold })
	rec, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, simpleMsg("alice@example.test", "x@remote.test", "c"))
	if err != nil || h.hold(rec.ID) != "held" {
		t.Errorf("hold on scanner error: %v %q", err, h.hold(rec.ID))
	}
}

func TestSpamForwardsScannedInBackground(t *testing.T) {
	h := setup(t, nil)
	fwd := func(raw string) int64 {
		var rec submit.Receipt
		err := h.st.Write(context.Background(), func(tx *store.Tx) error {
			var err error
			rec, err = h.q.SubmitTx(context.Background(), tx, submit.Submission{Kind: submit.KindForward, MailFrom: "someone@sender.test",
				Rcpts: []string{"fwd@remote.test"}, Message: h.prepare(raw), ForwardedFor: "alice@example.test",
				OriginAuth: submit.SenderAuth{SPF: "pass"}})
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		h.q.Wake()
		return rec.ID
	}
	clean := fwd(simpleMsg("someone@sender.test", "alice@example.test", "fyi"))
	waitFor(t, "clean forward delivered", func() bool { return len(h.mx.received()) == 1 })
	if h.hold(clean) != "" {
		t.Errorf("clean forward hold %q", h.hold(clean))
	}
	bad := fwd(rejectMsg("someone@sender.test"))
	h.waitRcpt(bad, "fwd@remote.test", func(s rcptState) bool { return s.status == "failed" })
	held := fwd(holdMsg("someone@sender.test"))
	waitFor(t, "forward held", func() bool { return h.hold(held) == "held" })
	time.Sleep(200 * time.Millisecond)
	if len(h.mx.received()) != 1 {
		t.Errorf("spam forward delivered: %d", len(h.mx.received()))
	}
	// Forwards never suspend the forwarding user.
	if n := h.count(`SELECT count(*) FROM outbound_spam_suspensions`); n != 0 {
		t.Errorf("forward blocks suspended someone: %d", n)
	}
}

func TestSpamScanTimeouts(t *testing.T) {
	h := setup(t, nil)
	h.q.spam.setResolver(&blDNS{delay: time.Minute})
	h.q.spam.setClamd(func(ctx context.Context, _ string, r io.Reader) (string, error) {
		<-ctx.Done() // a hanging clamd
		return "", ctx.Err()
	})
	h.spamSet(func(s *SpamSettings) { s.ScanTimeoutMs = 600; s.ClamdAddr = "127.0.0.1:3310" })
	start := time.Now()
	raw := htmlMsg("Alice", "alice@example.test", "x@remote.test", "slow", `<a href="https://a.example/">a</a> <a href="https://b.example/">b</a>`)
	if _, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, raw); err != nil {
		t.Fatalf("submit with hanging scanners: %v", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("scan blocked the submission for %v", d)
	}
}

func TestSpamSettingsAPI(t *testing.T) {
	h := setup(t, nil)
	h.env.Admin("root@example.test", pw)
	admin := h.env.Login("root@example.test", pw)
	var s SpamSettings
	if st := admin.Get("/api/admin/outbound/spam/settings", &s); st != 200 || !s.Enabled || s.HoldScore != 6 || len(s.DomainLists) != 3 {
		t.Fatalf("get: %d %+v", st, s)
	}
	if st := admin.Put("/api/admin/outbound/spam/settings", map[string]any{"holdScore": 20, "rejectScore": 10}, nil); st != 422 {
		t.Errorf("invalid thresholds: %d", st)
	}
	if st := admin.Put("/api/admin/outbound/spam/settings", map[string]any{"enabled": false, "holdScore": 7}, &s); st != 200 || s.Enabled || s.HoldScore != 7 || s.RejectScore != 12 {
		t.Fatalf("put: %d %+v", st, s)
	}
	if s.HeldMaxDays != defaultHeldMaxDays {
		t.Fatalf("heldMaxDays default: %d", s.HeldMaxDays)
	}
	for _, bad := range []int{-1, maxHeldDays + 1} {
		if st := admin.Put("/api/admin/outbound/spam/settings", map[string]any{"heldMaxDays": bad}, nil); st != 422 {
			t.Errorf("heldMaxDays %d: %d", bad, st)
		}
	}
	if st := admin.Put("/api/admin/outbound/spam/settings", map[string]any{"heldMaxDays": 30}, &s); st != 200 || s.HeldMaxDays != 30 || s.HoldScore != 7 {
		t.Fatalf("put heldMaxDays: %d %+v", st, s)
	}
	if st := admin.Get("/api/admin/outbound/spam/settings", &s); st != 200 || s.HeldMaxDays != 30 {
		t.Fatalf("heldMaxDays not stored: %d %d", st, s.HeldMaxDays)
	}
	if _, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, rejectMsg("alice@example.test")); err != nil {
		t.Errorf("disabled scan still refuses: %v", err)
	}
	user := h.env.Login("alice@example.test", pw)
	if st := user.Get("/api/admin/outbound/spam/settings", nil); st != 403 {
		t.Errorf("settings as user: %d", st)
	}
}
