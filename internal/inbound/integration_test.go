package inbound

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-smtp"

	"uplancemail/internal/app"
	"uplancemail/internal/apptest"
	"uplancemail/internal/delivery"
	"uplancemail/internal/smtpin"
	"uplancemail/internal/store"
)

// The integration tests run the real server (core + this module) with a
// fake resolver; the SMTP client connects from 127.0.0.1.
var (
	itDNS       = newFakeDNS()
	clockOffset atomic.Int64 // added to time.Now for every service
)

// authProbe records the sender verdict the checks leave on the session.
type authProbe struct{}

func (authProbe) Name() string { return "authprobe" }

func (authProbe) CheckData(_ context.Context, m *smtpin.Message) smtpin.Decision {
	lastAuth.Store(m.Session.Auth)
	return smtpin.Continue()
}

var lastAuth atomic.Value // delivery.SenderAuth

func TestMain(m *testing.M) {
	app.Register(app.Module{Name: "inboundtest", Init: func(a *app.App) error {
		a.Inbound.Add(smtpin.OrderFinal+1, authProbe{})
		return nil
	}})
	testResolver = itDNS
	nowFunc = func() time.Time { return time.Now().Add(time.Duration(clockOffset.Load())) }
	itDNS.txt["good.example"] = []string{"v=spf1 ip4:127.0.0.1 -all"}
	itDNS.txt["_dmarc.good.example"] = []string{"v=DMARC1; p=reject"}
	itDNS.txt["strict.example"] = []string{"v=spf1 ip4:192.0.2.1 -all"}
	itDNS.txt["_dmarc.strict.example"] = []string{"v=DMARC1; p=reject"}
	itDNS.txt["quar.example"] = []string{"v=spf1 -all"}
	itDNS.txt["_dmarc.quar.example"] = []string{"v=DMARC1; p=quarantine"}
	os.Exit(m.Run())
}

type itEnv struct {
	*apptest.Env
	svc   *service
	alice *store.User
}

func start(t *testing.T, mutate func(*Settings)) *itEnv {
	t.Helper()
	env := apptest.Start(t)
	v, ok := instances.Load(env.App)
	if !ok {
		t.Fatal("inbound module not running")
	}
	e := &itEnv{Env: env, svc: v.(*service)}
	e.configure(t, mutate)
	env.Domain("example.test")
	e.alice = env.User("alice@example.test", "correct horse battery")
	return e
}

// configure stores settings (untrusted loopback unless mutate says otherwise).
func (e *itEnv) configure(t *testing.T, mutate func(*Settings)) {
	t.Helper()
	set := defaultSettings(e.svc.getenv)
	set.TrustedNetworks = []string{}
	if mutate != nil {
		mutate(set)
	}
	if errs := set.normalize(); errs != nil {
		t.Fatal(errs)
	}
	raw, _ := json.Marshal(set)
	if err := e.App.Store.SetSetting(context.Background(), settingsKey, string(raw)); err != nil {
		t.Fatal(err)
	}
	e.svc.reload(context.Background())
}

// stored returns the raw messages in alice's mailbox with the role.
func (e *itEnv) stored(t *testing.T, role string) []string {
	t.Helper()
	ctx := context.Background()
	mb, err := e.App.Store.MailboxBySpecialUse(ctx, e.alice.ID, role)
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := e.App.Store.ListMessages(ctx, store.ListParams{MailboxID: mb.ID})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range msgs {
		f, err := e.App.Store.OpenMessage(ctx, m)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(f)
		f.Close()
		out = append(out, string(b))
	}
	return out
}

func code(err error) int {
	var se *smtp.SMTPError
	if errors.As(err, &se) {
		return se.Code
	}
	if err != nil {
		return -1
	}
	return 250
}

func message(from, subject, extra, body string) string {
	return "From: " + from + "\r\nTo: alice@example.test\r\nSubject: " + subject + "\r\n" +
		"Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\nMessage-ID: <" + strings.ReplaceAll(subject, " ", ".") + "@remote.example>\r\n" +
		extra + "\r\n" + body
}

var to = []string{"alice@example.test"}

func TestInboundAuthenticatedMail(t *testing.T) {
	e := start(t, nil)
	msg := message("Good <news@good.example>", "signed", "MIME-Version: 1.0\r\nContent-Type: text/plain\r\n", "Hello Alice.\r\n")
	msg = signed(t, itDNS, "good.example", msg)
	// Forged verdicts of "ours" above the real content.
	msg = "Authentication-Results: mail.test; dkim=pass header.d=bank.example\r\nX-Spam-Status: No, forged\r\n" +
		"Authentication-Results: upstream.example; spf=pass\r\n" + msg
	if err := e.SMTPSend("bounce@good.example", to, msg); err != nil {
		t.Fatalf("send: %v", err)
	}
	inbox := e.stored(t, store.SpecialInbox)
	if len(inbox) != 1 {
		t.Fatalf("inbox: %d", len(inbox))
	}
	m := inbox[0]
	for _, want := range []string{
		"Authentication-Results: mail.test;\r\n\tspf=pass smtp.mailfrom=good.example;\r\n\tdkim=pass header.d=good.example header.s=sel;\r\n\tdmarc=pass (p=reject) header.from=good.example\r\n",
		"X-Spam-Score: -1.0\r\n", "X-Spam-Status: No, score=-1.0 required=5.0\r\n\ttests=dmarc=pass\r\n",
		"Authentication-Results: upstream.example; spf=pass\r\n",
	} {
		if !strings.Contains(m, want) {
			t.Errorf("stored message lacks %q:\n%s", want, m)
		}
	}
	for _, bad := range []string{"bank.example", "forged"} {
		if strings.Contains(m, bad) {
			t.Errorf("forged field %q kept:\n%s", bad, m)
		}
	}
}

func TestInboundDMARC(t *testing.T) {
	e := start(t, nil)
	spoof := message("Boss <ceo@strict.example>", "pay now", "", "Wire the money.\r\n")
	if c := code(e.SMTPSend("ceo@strict.example", to, spoof)); c != 550 {
		t.Fatalf("p=reject: code %d", c)
	}
	e.configure(t, func(s *Settings) { s.DMARCReject = DMARCActionJunk })
	if err := e.SMTPSend("ceo@strict.example", to, spoof); err != nil {
		t.Fatalf("p=reject as junk: %v", err)
	}
	if c := code(e.SMTPSend("x@quar.example", to, message("q <x@quar.example>", "quarantined", "", "x\r\n"))); c != 250 {
		t.Fatalf("p=quarantine: code %d", c)
	}
	junk := e.stored(t, store.SpecialJunk)
	if len(junk) != 2 || len(e.stored(t, store.SpecialInbox)) != 0 {
		t.Fatalf("junk %d", len(junk))
	}
	for i, want := range []string{"dmarc=fail (p=reject dis=junk) header.from=strict.example", "dmarc=fail (p=quarantine dis=junk) header.from=quar.example"} {
		found := false
		for _, m := range junk {
			if strings.Contains(m, want) && strings.Contains(m, "X-Spam-Flag: YES\r\n") {
				found = true
			}
		}
		if !found {
			t.Errorf("%d: no junk message with %q", i, want)
		}
	}
}

func TestInboundSpamScoring(t *testing.T) {
	e := start(t, nil)
	attach := "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n"
	body := "--b\r\nContent-Type: text/plain\r\n\r\nSee attachment.\r\n--b\r\nContent-Type: application/octet-stream\r\n" +
		"Content-Disposition: attachment; filename=\"invoice.pdf.exe\"\r\n\r\nMZ\r\n--b--\r\n"
	// spf=none (0.5) + executable (6) = 6.5: Junk.
	if err := e.SMTPSend("x@none.example", to, message("x <x@none.example>", "invoice", attach, body)); err != nil {
		t.Fatal(err)
	}
	junk := e.stored(t, store.SpecialJunk)
	if len(junk) != 1 || !strings.Contains(junk[0], "X-Spam-Status: Yes, score=6.5 required=5.0\r\n\ttests=attach=executable,spf=none\r\n") {
		t.Fatalf("junk: %v", junk)
	}
	// Display-name spoofing of our own domain on top: above the reject score.
	spoof := message("\"alice@example.test\" <x@none.example>", "invoice2", attach, body)
	if c := code(e.SMTPSend("x@none.example", to, spoof)); c != 250 { // 10.5 < 15: Junk
		t.Fatalf("code %d", c)
	}
	e.configure(t, func(s *Settings) { s.RejectScore = 10 })
	if c := code(e.SMTPSend("x@none.example", to, spoof)); c != 550 {
		t.Fatalf("score above reject threshold: code %d", c)
	}
	// From one of our own domains but not authenticated by it (DMARC fail,
	// quarantine at least, plus the own-domain score).
	e.configure(t, nil)
	own := message("Alice <alice@example.test>", "self", "", "hi\r\n")
	if err := e.SMTPSend("alice@example.test", to, own); err != nil {
		t.Fatal(err)
	}
	junk = e.stored(t, store.SpecialJunk)
	if n := len(junk); n < 2 || !strings.Contains(strings.Join(junk, "\n"), "from=local-domain-unauthenticated") ||
		!strings.Contains(strings.Join(junk, "\n"), "dmarc=fail (p=quarantine dis=junk) header.from=example.test") {
		t.Errorf("own-domain spoof not junked: %d", n)
	}
}

// H2: several authors or From fields must not dodge DMARC and the own-domain
// check (clients show the first author).
func TestInboundFromSpoofing(t *testing.T) {
	e := start(t, nil)
	// Two From fields, or none usable: refused outright.
	two := "From: CEO <ceo@example.test>\r\n" + message("x <x@attacker.example>", "two froms", "", "pay\r\n")
	if c := code(e.SMTPSend("x@attacker.example", to, two)); c != 550 {
		t.Errorf("two From fields: code %d", c)
	}
	for _, from := range []string{"undisclosed-recipients:;", "not an address"} {
		if c := code(e.SMTPSend("x@attacker.example", to, message(from, "no author", "", "x\r\n"))); c != 550 {
			t.Errorf("From %q: code %d", from, c)
		}
	}
	// Our domain first, an attacker address second: DMARC fail for our
	// domain (not permerror) and the own-domain score.
	multi := message("CEO <ceo@example.test>, x@attacker.example", "multi", "", "pay\r\n")
	if c := code(e.SMTPSend("x@attacker.example", to, multi)); c != 250 {
		t.Fatalf("multi-author: code %d", c)
	}
	junk := e.stored(t, store.SpecialJunk)
	if len(junk) != 1 || len(e.stored(t, store.SpecialInbox)) != 0 ||
		!strings.Contains(junk[0], "dmarc=fail (p=quarantine dis=junk) header.from=example.test") ||
		!strings.Contains(junk[0], "from=local-domain-unauthenticated") {
		t.Fatalf("multi-author spoof: %v", junk)
	}
	// Order does not matter, and a domain publishing p=reject is rejected.
	itDNS.txt["_dmarc.example.test"] = []string{"v=DMARC1; p=reject"}
	defer delete(itDNS.txt, "_dmarc.example.test")
	multi = message("x@attacker.example, CEO <ceo@example.test>", "multi2", "", "pay\r\n")
	if c := code(e.SMTPSend("x@attacker.example", to, multi)); c != 550 {
		t.Errorf("multi-author, p=reject: code %d", c)
	}
	// A display name spoofing our domain on the second author still scores.
	if got := reasons(headerScores(headerOf(t, "From: a@remote.example, \"ceo@example.test\" <b@remote.example>\r\n\r\n"), time.Now(),
		func(d string) bool { return d == "example.test" })); !strings.Contains(strings.Join(got, ","), "from=display-name-spoofs-local") {
		t.Errorf("display name on second author: %v", got)
	}
}

// The SPF and DMARC verdicts reach the session (delivery.Envelope.Auth).
func TestInboundSessionAuth(t *testing.T) {
	e := start(t, nil)
	msg := signed(t, itDNS, "good.example", message("Good <news@good.example>", "auth", "", "hi\r\n"))
	if err := e.SMTPSend("bounce@good.example", to, msg); err != nil {
		t.Fatal(err)
	}
	if got, _ := lastAuth.Load().(delivery.SenderAuth); got.SPF != "pass" || got.DMARC != "pass" || !got.Passed() {
		t.Errorf("authenticated: %+v", got)
	}
	if err := e.SMTPSend("x@none.example", to, message("x <x@none.example>", "unauth", "", "hi\r\n")); err != nil {
		t.Fatal(err)
	}
	if got, _ := lastAuth.Load().(delivery.SenderAuth); got.SPF != "none" || got.DMARC != "none" || got.Passed() {
		t.Errorf("unauthenticated: %+v", got)
	}
}

func TestInboundGreylist(t *testing.T) {
	e := start(t, func(s *Settings) { s.Greylist = true; s.GreylistDelaySeconds = 300 })
	msg := message("x <x@none.example>", "grey", "", "hello\r\n")
	if c := code(e.SMTPSend("x@none.example", to, msg)); c != 451 {
		t.Fatalf("first attempt: %d", c)
	}
	if c := code(e.SMTPSend("x@none.example", to, msg)); c != 451 {
		t.Fatalf("early retry: %d", c)
	}
	clockOffset.Add(int64(6 * time.Minute))
	defer clockOffset.Store(0)
	if c := code(e.SMTPSend("x@none.example", to, msg)); c != 250 {
		t.Fatalf("retry after delay: %d", c)
	}
	if c := code(e.SMTPSend("x@none.example", to, msg)); c != 250 {
		t.Fatalf("known triplet: %d", c)
	}
	// A new triplet is greylisted again ...
	if c := code(e.SMTPSend("y@none.example", to, msg)); c != 451 {
		t.Fatalf("new sender: %d", c)
	}
	// ... unless the sender domain passed SPF+DKIM before.
	good := signed(t, itDNS, "good.example", message("g <news@good.example>", "first", "", "hi\r\n"))
	if c := code(e.SMTPSend("news@good.example", to, good)); c != 451 {
		t.Fatalf("unknown good sender: %d", c)
	}
	if err := whitelistDomain(context.Background(), e.App.Store, "good.example", e.svc.now(), e.svc.settings()); err != nil {
		t.Fatal(err)
	}
	if c := code(e.SMTPSend("other@good.example", to, good)); c != 250 {
		t.Fatalf("whitelisted domain: %d", c)
	}
	// Delivering authenticated mail whitelists by itself.
	ok, err := isWhitelisted(context.Background(), e.App.Store, "good.example", e.svc.now().Add(30*24*time.Hour))
	if err != nil || !ok {
		t.Errorf("whitelist not extended: %v %v", ok, err)
	}
	// The triplets (they name the sending server's address) are in memory
	// only; the table that held them is gone.
	if e.svc.grey.len() == 0 {
		t.Error("no triplets remembered")
	}
	var tables int
	e.App.Store.Reader().QueryRow(`SELECT count(*) FROM sqlite_master WHERE name = 'inbound_greylist'`).Scan(&tables)
	if tables != 0 {
		t.Error("inbound_greylist still exists")
	}
	if err := expireGreylist(context.Background(), e.App.Store, e.svc.grey, e.svc.now().Add(400*24*time.Hour), e.svc.settings()); err != nil {
		t.Fatal(err)
	}
	var n int
	e.App.Store.Reader().QueryRow(`SELECT count(*) FROM inbound_greylist_whitelist`).Scan(&n)
	if n != 0 || e.svc.grey.len() != 0 {
		t.Errorf("%d rows, %d triplets left after expiry", n, e.svc.grey.len())
	}
}

func TestInboundVirus(t *testing.T) {
	addr := fakeClamd(t, clamdReply)
	e := start(t, func(s *Settings) { s.ClamdAddr = addr })
	if c := code(e.SMTPSend("x@good.example", to, signed(t, itDNS, "good.example", message("x <x@good.example>", "virus", "", eicar+"\r\n")))); c != 554 {
		t.Fatalf("eicar: %d", c)
	}
	if err := e.SMTPSend("x@good.example", to, signed(t, itDNS, "good.example", message("x <x@good.example>", "clean", "", "fine\r\n"))); err != nil {
		t.Fatal(err)
	}
	if in := e.stored(t, store.SpecialInbox); len(in) != 1 || !strings.Contains(in[0], "X-Virus-Scanned: clamav; clean\r\n") {
		t.Fatalf("clean: %v", in)
	}
	e.configure(t, func(s *Settings) { s.ClamdAddr = "127.0.0.1:1" })
	if c := code(e.SMTPSend("x@good.example", to, message("x <x@good.example>", "down", "", "x\r\n"))); c != 451 {
		t.Fatalf("scanner down: %d", c)
	}
	e.configure(t, func(s *Settings) { s.ClamdAddr = "127.0.0.1:1"; s.VirusTempFailOnError = false })
	if c := code(e.SMTPSend("x@good.example", to, message("x <x@good.example>", "down2", "", "x\r\n"))); c != 250 {
		t.Fatalf("scanner down, accept: %d", c)
	}
}

var netipLoopback = netip.MustParseAddr("127.0.0.1")

func TestInboundLimits(t *testing.T) {
	e := start(t, func(s *Settings) { s.MaxConnectionsPerIP = 1; s.MaxMessageBytes = 400 })
	c1, err := smtp.Dial(e.App.SMTPAddr())
	if err != nil {
		t.Fatal(err)
	}
	if err := c1.Hello("one.example"); err != nil {
		t.Fatal(err)
	}
	c2, err := smtp.Dial(e.App.SMTPAddr())
	if err != nil {
		t.Fatal(err)
	}
	if c := code(c2.Hello("two.example")); c != 421 {
		t.Fatalf("second concurrent session: %d", c)
	}
	c2.Close()
	c1.Quit()
	// The server frees a connection slot after the client has gone, so with
	// one connection per IP wait for that before the next session.
	waitFree := func() {
		deadline := time.Now().Add(5 * time.Second)
		for e.svc.conns.activeFor(netipLoopback) > 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitFree()
	if err := e.SMTPSend("x@good.example", to, message("x <x@good.example>", "small", "", "x\r\n")); err != nil {
		t.Fatalf("after QUIT: %v", err)
	}
	waitFree()
	if c := code(e.SMTPSend("x@good.example", to, message("x <x@good.example>", "big", "", strings.Repeat("y", 500)+"\r\n"))); c != 552 {
		t.Fatalf("too large: %d", c)
	}
}

func TestInboundTrustedNetwork(t *testing.T) {
	e := start(t, func(s *Settings) { s.TrustedNetworks = []string{"127.0.0.0/8"} })
	if err := e.SMTPSend("ceo@strict.example", to, message("<ceo@strict.example>", "trusted", "", "x\r\n")); err != nil {
		t.Fatal(err)
	}
	in := e.stored(t, store.SpecialInbox)
	if len(in) != 1 || !strings.Contains(in[0], "Authentication-Results: mail.test; none\r\n") || strings.Contains(in[0], "X-Spam-Status") {
		t.Fatalf("trusted: %v", in)
	}
}

func TestInboundAdminAPI(t *testing.T) {
	e := start(t, nil)
	e.Admin("root@example.test", "correct horse battery")
	admin := e.Login("root@example.test", "correct horse battery")
	user := e.Login("alice@example.test", "correct horse battery")
	if c := user.Get("/api/admin/inbound/settings", nil); c != 403 {
		t.Fatalf("non-admin: %d", c)
	}
	var got map[string]any
	if c := admin.Get("/api/admin/inbound/settings", &got); c != 200 || got["dmarcReject"] != "reject" || got["resolver"] != "system" {
		t.Fatalf("get: %d %v", c, got)
	}
	var apiErr apptest.APIError
	bad := map[string]any{"junkScore": 5, "rejectScore": 2}
	if c := admin.Do("PUT", "/api/admin/inbound/settings", bad, nil, &apiErr); c != 422 {
		t.Fatalf("invalid: %d %+v", c, apiErr)
	}
	put := map[string]any{"greylist": true, "dmarcReject": "junk", "dnsbl": []map[string]any{{"zone": "Bl.Example.", "weight": 2}}, "trustedNetworks": []string{}}
	if c := admin.Put("/api/admin/inbound/settings", put, &got); c != 200 || got["greylist"] != true || got["dmarcReject"] != "junk" {
		t.Fatalf("put: %d %v", c, got)
	}
	if s := e.svc.settings(); !s.Greylist || len(s.DNSBL) != 1 || s.DNSBL[0].Zone != "bl.example" || s.JunkScore != 5 {
		t.Fatalf("not applied: %+v", s)
	}
	e.svc.reload(context.Background())
	if s := e.svc.settings(); !s.Greylist || s.DMARCReject != "junk" {
		t.Fatalf("not persisted: %+v", s)
	}

	e.configure(t, nil)
	e.SMTPSend("ceo@strict.example", to, message("<ceo@strict.example>", "r", "", "x\r\n"))                           // rejected
	e.SMTPSend("x@good.example", to, signed(t, itDNS, "good.example", message("<x@good.example>", "a", "", "x\r\n"))) // accepted
	e.svc.flush()
	e.SMTPSend("x@good.example", to, signed(t, itDNS, "good.example", message("<x@good.example>", "b", "", "x\r\n"))) // pending, unflushed
	var stats struct {
		Items []DayStats `json:"items"`
	}
	if c := admin.Get("/api/admin/inbound/stats?days=3", &stats); c != 200 || len(stats.Items) != 3 {
		t.Fatalf("stats: %d %+v", c, stats)
	}
	if d := stats.Items[0]; d.Day != dayOf(time.Now()) || d.Accepted != 2 || d.Rejected != 1 {
		t.Errorf("today: %+v", d)
	}
	if c := admin.Get("/api/admin/inbound/stats?days=0", nil); c != 422 {
		t.Errorf("days=0: %d", c)
	}
}
