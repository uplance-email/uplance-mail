package rules

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-smtp"

	"uplancemail/internal/app"
	"uplancemail/internal/apptest"
	"uplancemail/internal/delivery"
	"uplancemail/internal/rules/srs"
	"uplancemail/internal/smtpin"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// fakeOutbound records submissions (with their bytes) instead of queueing.
type fakeOutbound struct {
	mu   sync.Mutex
	subs []sent
	fail error
}

type sent struct {
	submit.Submission
	Raw string
}

func (f *fakeOutbound) Submit(context.Context, submit.Submission) (submit.Receipt, error) {
	return submit.Receipt{}, errors.New("not used")
}

func (f *fakeOutbound) SubmitTx(ctx context.Context, tx *store.Tx, sub submit.Submission) (submit.Receipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return submit.Receipt{}, f.fail
	}
	if len(sub.Rcpts) == 0 {
		return submit.Receipt{}, submit.ErrNoRecipients
	}
	r, err := sub.Message.Open()
	if err != nil {
		return submit.Receipt{}, err
	}
	b, _ := io.ReadAll(r)
	r.Close()
	sub.Message = nil
	f.subs = append(f.subs, sent{sub, string(b)})
	return submit.Receipt{ID: int64(len(f.subs))}, nil
}

func (f *fakeOutbound) take() []sent {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.subs
	f.subs = nil
	return s
}

var outs sync.Map // *app.App -> *fakeOutbound

// fakeSPF stands in for the inbound checks: senders on spoofed.example fail
// SPF, everyone else passes.
type fakeSPF struct{}

func (fakeSPF) Name() string { return "fakespf" }

func (fakeSPF) CheckMail(_ context.Context, s *smtpin.Session) smtpin.Decision {
	s.Auth.SPF = "pass"
	if strings.HasSuffix(strings.ToLower(s.MailFrom), "@spoofed.example") {
		s.Auth.SPF = "fail"
	}
	return smtpin.Continue()
}

func TestMain(m *testing.M) {
	app.Register(app.Module{Name: "rulestest", Init: func(a *app.App) error {
		f := &fakeOutbound{}
		outs.Store(a, f)
		a.Outbound.Set(f)
		a.Inbound.Add(smtpin.OrderSPF, fakeSPF{})
		return nil
	}})
	os.Exit(m.Run())
}

type env struct {
	*apptest.Env
	st    *store.Store
	out   *fakeOutbound
	eng   *engine
	alice *store.User
}

func start(t *testing.T) *env {
	t.Helper()
	e := apptest.Start(t)
	o, _ := outs.Load(e.App)
	g, _ := instances.Load(e.App)
	e.Domain("example.test")
	alice := e.User("alice@example.test", "correct horse battery")
	return &env{Env: e, st: e.App.Store, out: o.(*fakeOutbound), eng: g.(*engine), alice: alice}
}

func (e *env) mailbox(t *testing.T, name string) []*store.Message {
	t.Helper()
	ctx := context.Background()
	var mb *store.Mailbox
	var err error
	switch name {
	case store.SpecialInbox, store.SpecialJunk:
		mb, err = e.st.MailboxBySpecialUse(ctx, e.alice.ID, name)
	default:
		mb, err = e.st.MailboxByName(ctx, e.alice.ID, name)
	}
	if errors.Is(err, store.ErrNotFound) {
		return nil
	} else if err != nil {
		t.Fatal(err)
	}
	msgs, err := e.st.ListMessages(ctx, store.ListParams{MailboxID: mb.ID})
	if err != nil {
		t.Fatal(err)
	}
	return msgs
}

func msg(from, subject, extra string) string {
	return "From: " + from + "\r\nTo: alice@example.test\r\nSubject: " + subject + "\r\nDate: " + time.Now().Format(time.RFC1123Z) +
		"\r\nMessage-ID: <" + strings.ReplaceAll(subject, " ", ".") + "." + time.Now().Format("150405.000000") + "@remote.example>\r\n" + extra + "\r\nBody of " + subject + ".\r\n"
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

func saveFilter(t *testing.T, st *store.Store, f *store.Filter) {
	t.Helper()
	f.Enabled = true
	if f.Name == "" {
		f.Name = "f"
	}
	if err := st.SaveFilter(context.Background(), f); err != nil {
		t.Fatal(err)
	}
}

var to = []string{"alice@example.test"}

const pad = "padding padding padding padding padding padding padding padding" + crlf

const crlf = "\r\n"

func TestFilters(t *testing.T) {
	e := start(t)
	saveFilter(t, e.st, &store.Filter{UserID: e.alice.ID, MatchAll: true,
		Conditions: []store.FilterCondition{{Field: "from", Op: "ends_with", Value: "@shop.example"}},
		Actions:    []store.FilterAction{{Type: "move", Value: "Shopping/Receipts"}, {Type: "mark_read"}, {Type: "keyword", Value: "shop"}}, Stop: true})
	saveFilter(t, e.st, &store.Filter{UserID: e.alice.ID, // never reached for shop mail (stop above)
		Conditions: []store.FilterCondition{{Field: "subject", Op: "contains", Value: "receipt"}},
		Actions:    []store.FilterAction{{Type: "discard"}}})
	saveFilter(t, e.st, &store.Filter{UserID: e.alice.ID,
		Conditions: []store.FilterCondition{{Field: "header", Header: "X-Priority", Op: "is", Value: "1"}, {Field: "subject", Op: "starts_with", Value: "urgent"}},
		Actions:    []store.FilterAction{{Type: "flag"}}})
	saveFilter(t, e.st, &store.Filter{UserID: e.alice.ID,
		Conditions: []store.FilterCondition{{Field: "size", Op: "gt", Value: "100K"}},
		Actions:    []store.FilterAction{{Type: "junk"}}})
	disabled := &store.Filter{UserID: e.alice.ID, Conditions: []store.FilterCondition{{Field: "body", Op: "contains", Value: "body"}},
		Actions: []store.FilterAction{{Type: "discard"}}}
	saveFilter(t, e.st, disabled)
	disabled.Enabled = false
	if err := e.st.SaveFilter(context.Background(), disabled); err != nil {
		t.Fatal(err)
	}

	for _, m := range []struct{ from, subject, extra string }{
		{"shop@shop.example", "Your receipt", ""},
		{"bob@remote.example", "a receipt from bob", ""},
		{"boss@remote.example", "Status", "X-Priority: 1\r\n"},
		{"big@remote.example", "large", ""},
		{"carol@remote.example", "plain", ""},
	} {
		raw := msg(m.from, m.subject, m.extra)
		if m.subject == "large" {
			raw += strings.Repeat(pad, 2000)
		}
		if err := e.SMTPSend(m.from, to, raw); err != nil {
			t.Fatalf("%s: %v", m.subject, err)
		}
	}
	shop := e.mailbox(t, "Shopping/Receipts")
	if len(shop) != 1 || shop[0].Flags&store.FlagSeen == 0 || len(shop[0].Keywords) != 1 || shop[0].Keywords[0] != "shop" {
		t.Errorf("shop: %+v", shop)
	}
	inbox := e.mailbox(t, store.SpecialInbox)
	subjects := map[string]*store.Message{}
	for _, m := range inbox {
		subjects[m.Subject] = m
	}
	if _, ok := subjects["a receipt from bob"]; ok || len(inbox) != 2 {
		t.Errorf("discard failed: %v", subjects)
	}
	if m := subjects["Status"]; m == nil || m.Flags&store.FlagFlagged == 0 {
		t.Errorf("flag: %+v", m)
	}
	if junk := e.mailbox(t, store.SpecialJunk); len(junk) != 1 || junk[0].Subject != "large" {
		t.Errorf("junk: %+v", junk)
	}
	if subs := e.out.take(); len(subs) != 0 {
		t.Errorf("unexpected submissions: %+v", subs)
	}
}

func TestForwarding(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	if err := e.st.SetForwarding(ctx, e.alice.ID, true, true, []string{"alice@gmail.example", "unverified@other.example"}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetForwardTargetVerified(ctx, e.alice.ID, "alice@gmail.example", true); err != nil {
		t.Fatal(err)
	}
	if err := e.SMTPSend("bob@remote.example", to, msg("bob@remote.example", "fwd1", "")); err != nil {
		t.Fatal(err)
	}
	subs := e.out.take()
	if len(subs) != 1 || subs[0].Kind != submit.KindForward || len(subs[0].Rcpts) != 1 || subs[0].Rcpts[0] != "alice@gmail.example" ||
		subs[0].ForwardedFor != "alice@example.test" || subs[0].UserID != e.alice.ID ||
		subs[0].BillTo != e.alice.ID || subs[0].OriginAuth.SPF != "pass" {
		t.Fatalf("forward: %+v", subs)
	}
	srsFrom := subs[0].MailFrom
	if !strings.HasPrefix(srsFrom, "SRS0=") || !strings.HasSuffix(srsFrom, "=remote.example=bob@example.test") {
		t.Fatalf("envelope sender not SRS-rewritten: %q", srsFrom)
	}
	if !strings.Contains(subs[0].Raw, "Subject: fwd1") {
		t.Errorf("forwarded bytes: %q", subs[0].Raw[:200])
	}
	if n := len(e.mailbox(t, store.SpecialInbox)); n != 1 {
		t.Errorf("keep copy: inbox %d", n)
	}

	// A bounce to the SRS address goes back to the original sender.
	bounce := "From: MAILER-DAEMON@gmail.example\r\nTo: " + srsFrom + "\r\nSubject: Undeliverable\r\n\r\nsorry\r\n"
	if err := e.SMTPSend("", []string{srsFrom}, bounce); err != nil {
		t.Fatalf("bounce to SRS address: %v", err)
	}
	subs = e.out.take()
	if len(subs) != 1 || subs[0].Rcpts[0] != "bob@remote.example" || subs[0].MailFrom != "" || subs[0].Kind != submit.KindForward {
		t.Fatalf("bounce routing: %+v", subs)
	}
	// Forged or foreign SRS addresses are unknown users.
	forged := strings.Replace(srsFrom, "=bob@", "=mallory@", 1)
	if c := code(e.SMTPSend("", []string{forged}, bounce)); c != 550 {
		t.Errorf("forged SRS: %d", c)
	}
	other := srs.New([]byte("someone else"))
	alien, _ := other.Forward("x@remote.example", "example.test")
	if c := code(e.SMTPSend("", []string{alien}, bounce)); c != 550 {
		t.Errorf("foreign SRS: %d", c)
	}

	// Forward-only: no local copy; the null sender stays null.
	if err := e.st.SetForwarding(ctx, e.alice.ID, true, false, []string{"alice@gmail.example"}); err != nil {
		t.Fatal(err)
	}
	if err := e.SMTPSend("", to, msg("daemon@remote.example", "fwd2", "")); err != nil {
		t.Fatal(err)
	}
	subs = e.out.take()
	if len(subs) != 1 || subs[0].MailFrom != "" {
		t.Fatalf("forward-only: %+v", subs)
	}
	if n := len(e.mailbox(t, store.SpecialInbox)); n != 1 {
		t.Errorf("forward-only filed a copy: inbox %d", n)
	}
	// Outbound refusing: forward-only mail is deferred, never lost.
	e.out.mu.Lock()
	e.out.fail = submit.ErrUnavailable
	e.out.mu.Unlock()
	if c := code(e.SMTPSend("bob@remote.example", to, msg("bob@remote.example", "fwd3", ""))); c != 451 {
		t.Errorf("forward-only with outbound down: %d", c)
	}
	e.out.mu.Lock()
	e.out.fail = nil
	e.out.mu.Unlock()

	// Filter forward: only to verified targets.
	if err := e.st.SetForwarding(ctx, e.alice.ID, false, true, []string{"alice@gmail.example", "unverified@other.example"}); err != nil {
		t.Fatal(err)
	}
	saveFilter(t, e.st, &store.Filter{UserID: e.alice.ID, Conditions: []store.FilterCondition{{Field: "subject", Op: "contains", Value: "fw"}},
		Actions: []store.FilterAction{{Type: "forward", Value: "unverified@other.example"}, {Type: "forward", Value: "alice@gmail.example"}}})
	if err := e.SMTPSend("bob@remote.example", to, msg("bob@remote.example", "fw filter", "")); err != nil {
		t.Fatal(err)
	}
	subs = e.out.take()
	if len(subs) != 1 || len(subs[0].Rcpts) != 1 || subs[0].Rcpts[0] != "alice@gmail.example" ||
		subs[0].BillTo != e.alice.ID || subs[0].OriginAuth.SPF != "pass" {
		t.Fatalf("filter forward: %+v", subs)
	}
}

func TestForwardLoopsAndJunk(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	e.st.SetForwarding(ctx, e.alice.ID, true, true, []string{"alice@gmail.example"})
	e.st.SetForwardTargetVerified(ctx, e.alice.ID, "alice@gmail.example", true)

	// The same bytes arriving again for the same user (e.g. bounced around
	// between local forwards) are not forwarded twice.
	prep, err := e.st.PrepareMessage(ctx, strings.NewReader(msg("bob@remote.example", "loop", "")))
	if err != nil {
		t.Fatal(err)
	}
	defer prep.Close()
	route := delivery.UserRoute("alice@example.test", e.alice.ID)
	for i := 0; i < 2; i++ {
		if _, err := e.App.Delivery.Deliver(ctx, delivery.Envelope{MailFrom: "bob@remote.example", Routes: []*delivery.Route{route}, Source: "smtp"}, prep); err != nil {
			t.Fatal(err)
		}
	}
	if subs := e.out.take(); len(subs) != 1 {
		t.Errorf("loop by hash: %d forwards", len(subs))
	}
	// Mail that passed this server three times is circling.
	hops := "Received: from a by mail.test (Uplance Mail); x\r\nReceived: from b by mail.test (Uplance Mail); x\r\n"
	if err := e.SMTPSend("bob@remote.example", to, hops+msg("bob@remote.example", "hops", "")); err != nil {
		t.Fatal(err)
	}
	if subs := e.out.take(); len(subs) != 0 {
		t.Errorf("loop by hops: %d forwards", len(subs))
	}
	// Junk is neither forwarded nor auto-replied to, nor moved by filters.
	e.st.SetVacation(ctx, &store.Vacation{UserID: e.alice.ID, Enabled: true, Subject: "Away", BodyText: "away", IntervalDays: 7})
	saveFilter(t, e.st, &store.Filter{UserID: e.alice.ID, Conditions: []store.FilterCondition{{Field: "subject", Op: "contains", Value: "spam"}},
		Actions: []store.FilterAction{{Type: "move", Value: "Elsewhere"}, {Type: "flag"}}})
	p2, _ := e.st.PrepareMessage(ctx, strings.NewReader(msg("bob@remote.example", "spam", "")))
	defer p2.Close()
	plan, err := e.eng.Plan(ctx, delivery.RuleInput{User: e.alice, Rcpt: "alice@example.test", MailFrom: "bob@remote.example", Message: p2, Junk: true})
	if err != nil || plan == nil || plan.After != nil || plan.Mailbox != "" || plan.Flags != store.FlagFlagged {
		t.Fatalf("junk plan: %+v %v", plan, err)
	}
}

func TestVacation(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	vac := &store.Vacation{UserID: e.alice.ID, Enabled: true, Subject: "Out of office", BodyText: "Back on Monday.", IntervalDays: 3}
	if err := e.st.SetVacation(ctx, vac); err != nil {
		t.Fatal(err)
	}
	send := func(from, subject, extra string) {
		t.Helper()
		if err := e.SMTPSend(from, to, msg(from, subject, extra)); err != nil {
			t.Fatal(err)
		}
	}
	send("bob@remote.example", "hello", "")
	subs := e.out.take()
	if len(subs) != 1 || subs[0].Kind != submit.KindSystem || subs[0].MailFrom != "" || subs[0].Rcpts[0] != "bob@remote.example" ||
		subs[0].BillTo != e.alice.ID || subs[0].OriginAuth.SPF != "pass" {
		t.Fatalf("reply: %+v", subs)
	}
	for _, want := range []string{"Subject: Out of office", "Auto-Submitted: auto-replied", "From: <alice@example.test>", "In-Reply-To: <hello.", "Back on Monday."} {
		if !strings.Contains(subs[0].Raw, want) {
			t.Errorf("reply lacks %q:\n%s", want, subs[0].Raw)
		}
	}
	// Once per sender per interval, even after the text was edited.
	vac.BodyText = "Back on Tuesday."
	if err := e.st.SetVacation(ctx, vac); err != nil {
		t.Fatal(err)
	}
	send("bob@remote.example", "again", "")
	send("BOB@remote.example", "again2", "")
	if subs := e.out.take(); len(subs) != 0 {
		t.Errorf("second reply within interval: %d", len(subs))
	}
	// Never to lists, bulk, robots or auto-replies.
	send("news@lists.example", "list", "List-Id: <news.lists.example>\r\n")
	send("promo@shop.example", "bulk", "Precedence: bulk\r\n")
	send("noreply@shop.example", "robot", "")
	send("carol@remote.example", "ooo", "Auto-Submitted: auto-replied\r\n")
	if subs := e.out.take(); len(subs) != 0 {
		t.Errorf("replied to automated mail: %+v", subs)
	}
	// Never to unauthenticated senders, nor when the envelope sender is not
	// the header author (a forged MAIL FROM aiming the reply at a victim).
	send("victim@spoofed.example", "forged", "")
	if err := e.SMTPSend("erin@remote.example", to, msg("mallory@elsewhere.example", "misaligned", "")); err != nil {
		t.Fatal(err)
	}
	if subs := e.out.take(); len(subs) != 0 {
		t.Errorf("replied to unauthenticated/misaligned sender: %+v", subs)
	}
	// Daily cap per user.
	for i := 0; i < maxVacationRepliesPerDay; i++ {
		if err := e.st.RecordRateEvent(ctx, fmt.Sprintf("rules:vacation:%d", e.alice.ID)); err != nil {
			t.Fatal(err)
		}
	}
	send("frank@remote.example", "capped", "")
	if subs := e.out.take(); len(subs) != 0 {
		t.Errorf("reply above the daily cap: %d", len(subs))
	}
	// After the interval: replies again.
	e.eng.skew.Store(int64(4 * 24 * time.Hour))
	send("bob@remote.example", "next week", "")
	if subs := e.out.take(); len(subs) != 1 {
		t.Errorf("after interval: %d replies", len(subs))
	}
	// Outside the date range: no reply.
	vac.StartsAt = time.Now().Add(30 * 24 * time.Hour)
	if err := e.st.SetVacation(ctx, vac); err != nil {
		t.Fatal(err)
	}
	send("dave@remote.example", "too early", "")
	if subs := e.out.take(); len(subs) != 0 {
		t.Errorf("reply before start date: %d", len(subs))
	}
}

func TestSRSSecretPersisted(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	c1, err := e.eng.codec(ctx)
	if err != nil {
		t.Fatal(err)
	}
	v, ok, err := e.st.GetSetting(ctx, settingSRSSecret)
	if err != nil || !ok || len(v) != 64 {
		t.Fatalf("secret setting: %q %v %v", v, ok, err)
	}
	addr, _ := c1.Forward("bob@remote.example", "example.test")
	if orig, err := srs.New([]byte(v)).Reverse(addr); err != nil || orig != "bob@remote.example" {
		t.Errorf("codec does not use the stored secret: %v", err)
	}
}

// M2: SRS addresses take only bounces, one recipient, a few per hour.
func TestSRSGuard(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	c, err := e.eng.codec(ctx)
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := c.Forward("victim@remote.example", "example.test")
	bounce := "From: MAILER-DAEMON@gmail.example\r\nTo: " + addr + "\r\nSubject: Undeliverable\r\n\r\nsorry\r\n"
	if c := code(e.SMTPSend("spammer@remote.example", []string{addr}, bounce)); c != 550 {
		t.Errorf("non-bounce to SRS address: %d", c)
	}
	if c := code(e.SMTPSend("", []string{addr, "alice@example.test"}, bounce)); c != 550 {
		t.Errorf("SRS address plus another recipient: %d", c)
	}
	if c := code(e.SMTPSend("", []string{"alice@example.test", addr}, bounce)); c != 550 {
		t.Errorf("another recipient plus SRS address: %d", c)
	}
	e.out.take()
	accepted := 0
	for i := 0; i < 10; i++ {
		if e.SMTPSend("", []string{addr}, bounce) == nil {
			accepted++
		}
	}
	// One RCPT was already counted by the two-recipient attempt above.
	if accepted != srsAddrLimit.Max-1 || len(e.out.take()) != accepted {
		t.Errorf("per-address limit: %d accepted", accepted)
	}
	// Per client IP.
	other, _ := c.Forward("someone@remote.example", "example.test")
	for i := 0; i < srsIPLimit.Max; i++ {
		_ = e.App.Auth.Hit(ctx, "rules:srsip:127.0.0.1") // in memory: no IP address on disk
	}
	if c := code(e.SMTPSend("", []string{other}, bounce)); c != 550 {
		t.Errorf("per-IP limit: %d", c)
	}
}
