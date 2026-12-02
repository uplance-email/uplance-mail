package inbound

import (
	"bufio"
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-message/textproto"

	"uplancemail/internal/events"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
)

func hdr(fields ...string) textproto.Header {
	var h textproto.Header
	for i := len(fields) - 2; i >= 0; i -= 2 {
		h.Add(fields[i], fields[i+1])
	}
	return h
}

func TestTokenizer(t *testing.T) {
	h := hdr(
		"Received", "from mail.uplance.test ([192.0.2.1])\r\n\tby mx.local.test (uplancemail) with ESMTPS id x; Tue",
		"Received", "from relay.sender.example.com (relay [198.51.100.7]) by gw.sender.example.com; Tue",
		"From", "Cheap Pills <deals@shop.example.co.uk>",
		"Subject", "WIN $1000 now!! Order 12345",
		"X-Mailer", "PHPMailer 6.1",
		"Message-Id", "<abc@bulk.example.net>",
		"Content-Type", "text/html; charset=UTF-8",
	)
	long := strings.Repeat("x", 40)
	b := &mailmsg.Body{
		HTML: `<p>Hello Friend, visit <a href="https://www.promo.example.com/x?id=1">here</a> or http://203.0.113.9/p ` +
			`tracking ab12cd34 code 987654 ` + long + ` mail me: boss@corp.example.org</p>`,
		Attachments: []mailmsg.Part{{Filename: "Invoice.ZIP", ContentType: "application/zip"}},
	}
	toks := tokenize(h, b, "mx.local.test")
	for _, want := range []string{
		"subj:win", "subj:now", "subj:order", "subj:num:5", "subj:punct",
		"from:shop.example.co.uk", "fromorg:example.co.uk", "fromname:cheap", "fromname:pills",
		"mailer:phpmailer", "ct:text/html", "charset:utf-8", "msgid:example.net",
		"rcvd:example.com", "hops:1", "html:only",
		"url:promo.example.com", "urlorg:example.com", "url:ip", "url:http",
		"hello", "friend", "visit", "tracking", "ab#cd#", "num:6", "skip:x:40", "email:example.org",
		"attach:.zip", "attachct:application/zip",
	} {
		if !slices.Contains(toks, want) {
			t.Errorf("missing token %q in %v", want, toks)
		}
	}
	for _, bad := range []string{"rcvd:uplance.test", "hops:2", "or", "me", "http", "www"} {
		if slices.Contains(toks, bad) {
			t.Errorf("unexpected token %q", bad)
		}
	}
	// Caps: a huge body yields at most maxTokens distinct tokens.
	var sb strings.Builder
	for i := 0; i < 20000; i++ {
		fmt.Fprintf(&sb, "w%sq ", strings.Repeat("abcdefghij"[i%10:i%10+1], 1+i%20)+string(rune('a'+i%26))+string(rune('a'+(i/26)%26))+string(rune('a'+(i/676)%26)))
	}
	if n := len(tokenize(textproto.Header{}, &mailmsg.Body{Text: sb.String()}, "")); n > maxTokens {
		t.Errorf("%d tokens, cap %d", n, maxTokens)
	}
	// Deterministic, so unlearning hits the same rows.
	if !slices.Equal(toks, tokenize(h, b, "mx.local.test")) {
		t.Error("tokenize is not deterministic")
	}
}

func TestBayesPointsAndClasses(t *testing.T) {
	for _, c := range []struct {
		p, w, want float64
		class      string
	}{
		{1, 1, 6, "spam"}, {0.9, 1, 3, "spam"}, {0.8, 1, 0, "spam"}, {0.5, 1, 0, "unsure"},
		{0.2, 1, 0, "ham"}, {0.1, 1, -1.5, "ham"}, {0, 1, -3, "ham"}, {1, 0.5, 3, "spam"}, {1, 0, 0, "spam"},
	} {
		if got := bayesPoints(c.p, c.w); got != c.want {
			t.Errorf("bayesPoints(%v, %v) = %v, want %v", c.p, c.w, got, c.want)
		}
		if got := bayesClass(c.p); got != c.class {
			t.Errorf("bayesClass(%v) = %s", c.p, got)
		}
	}
	if p, ok := parseBayesHeader("0.9731 (spam, user, 12 clues, +4.4)"); !ok || p != 0.9731 {
		t.Errorf("parse: %v %v", p, ok)
	}
	if _, ok := parseBayesHeader("untrained (spam=1 ham=2)"); ok {
		t.Error("untrained parsed as a probability")
	}
}

// startBayes is an integration env whose learner has finished bootstrapping.
func startBayes(t *testing.T, mutate func(*Settings)) *itEnv {
	t.Helper()
	e := start(t, mutate)
	select {
	case <-e.svc.learner.booted:
	case <-time.After(10 * time.Second):
		t.Fatal("bootstrap did not finish")
	}
	return e
}

func (e *itEnv) setBayes(t *testing.T, f func(*BayesSettings)) {
	t.Helper()
	b := defaultBayesSettings()
	f(b)
	if errs := b.normalize(); errs != nil {
		t.Fatal(errs)
	}
	e.svc.bayes.cur.Store(b)
}

func (e *itEnv) counts(t *testing.T, userID int64) modelCounts {
	t.Helper()
	c, err := e.svc.bayes.counts(context.Background(), e.App.Store.Reader(), userID)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// waitCounts polls until the model has the counts (training is async).
func (e *itEnv) waitCounts(t *testing.T, userID int64, want modelCounts) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		got := e.counts(t, userID)
		if got == want && e.svc.learner.pending.Load() == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("model %d: %+v, want %+v", userID, got, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (e *itEnv) appendTo(t *testing.T, role, raw string, keywords ...string) *store.Message {
	t.Helper()
	ctx := context.Background()
	mb, err := e.App.Store.MailboxBySpecialUse(ctx, e.alice.ID, role)
	if err != nil {
		t.Fatal(err)
	}
	p, err := e.App.Store.PrepareMessage(ctx, strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close() // the staged plaintext in the spool
	m, err := e.App.Store.AppendMessage(ctx, store.AppendParams{MailboxID: mb.ID, Message: p, Keywords: keywords})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func spamText(i int) string {
	return message("Prize <win@lottery.example>", fmt.Sprintf("You won the lottery jackpot %c", 'a'+i%26),
		"", "Claim your free casino bonus prize now, viagra pills cheap, unsubscribe here.\r\n")
}

func hamText(i int) string {
	return message("Colleague <bob@work.example>", fmt.Sprintf("Meeting notes for the project review %c", 'a'+i%26),
		"", "Hi Alice, attached are the minutes from our quarterly planning meeting. See you tomorrow.\r\n")
}

func (e *itEnv) trainRaw(t *testing.T, raw string, spam bool) trainOutcome {
	t.Helper()
	role := store.SpecialInbox
	if spam {
		role = store.SpecialJunk
	}
	m := e.appendTo(t, role, raw)
	out, err := e.svc.learner.trainMessage(context.Background(), m, spam, trainSourceWebmail)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestBayesTrainUnlearnClassify(t *testing.T) {
	e := startBayes(t, nil)
	e.setBayes(t, func(b *BayesSettings) { b.MinSpam, b.MinHam = 5, 5 })
	ctx := context.Background()
	u := e.alice.ID

	m := e.appendTo(t, store.SpecialInbox, spamText(0))
	l := e.svc.learner
	if out, _ := l.trainMessage(ctx, m, true, trainSourceWebmail); out != trainLearned {
		t.Fatalf("first: %v", out)
	}
	if out, _ := l.trainMessage(ctx, m, true, trainSourceMove); out != trainUnchanged {
		t.Fatalf("repeat: %v", out)
	}
	if c := e.counts(t, u); c != (modelCounts{1, 0}) {
		t.Fatalf("user %+v", c)
	}
	if c := e.counts(t, globalModel); c != (modelCounts{1, 0}) {
		t.Fatalf("global %+v", c)
	}
	// Reversal unlearns: the token rows move from spam to ham.
	if out, _ := l.trainMessage(ctx, m, false, trainSourceMove); out != trainReversed {
		t.Fatalf("reverse: %v", out)
	}
	if c := e.counts(t, u); c != (modelCounts{0, 1}) {
		t.Fatalf("user after reversal %+v", c)
	}
	var spamSum, hamSum int64
	e.App.Store.Reader().QueryRow(`SELECT sum(spam), sum(ham) FROM inbound_bayes_tokens WHERE user_id = ?`, u).Scan(&spamSum, &hamSum)
	if spamSum != 0 || hamSum == 0 {
		t.Fatalf("token sums spam=%d ham=%d", spamSum, hamSum)
	}

	// Not ready below the minimum: neutral, no score.
	h, body := parseRaw(t, spamText(1))
	set := e.svc.bayes.settings()
	r, err := e.svc.bayes.classify(ctx, u, hashTokens(tokenize(h, body, e.svc.hostname)), set)
	if err != nil || r.Ready {
		t.Fatalf("classify untrained: %+v %v", r, err)
	}

	for i := 0; i < 6; i++ {
		e.trainRaw(t, spamText(i+2), true)
		e.trainRaw(t, hamText(i), false)
	}
	r, err = e.svc.bayes.classify(ctx, u, hashTokens(tokenize(h, body, e.svc.hostname)), set)
	if err != nil || !r.Ready || r.Model != "user" || r.Prob < bayesSpamCutoff {
		t.Fatalf("spam classified as %+v %v", r, err)
	}
	h2, body2 := parseRaw(t, hamText(20))
	r, err = e.svc.bayes.classify(ctx, u, hashTokens(tokenize(h2, body2, e.svc.hostname)), set)
	if err != nil || !r.Ready || r.Prob > bayesHamCutoff {
		t.Fatalf("ham classified as %+v %v", r, err)
	}
	// Another user without a model falls back to the global one.
	r, _ = e.svc.bayes.classify(ctx, 999999, hashTokens(tokenize(h, body, e.svc.hostname)), set)
	if !r.Ready || r.Model != "global" {
		t.Fatalf("fallback %+v", r)
	}
	start := time.Now()
	for i := 0; i < 50; i++ {
		e.svc.bayes.classify(ctx, u, hashTokens(tokenize(h, body, e.svc.hostname)), set)
	}
	t.Logf("classification: %v per message", time.Since(start)/50)

	// Through SMTP: header and score.
	if err := e.SMTPSend("win@lottery.example", to, spamText(30)); err != nil {
		t.Fatal(err)
	}
	junk := e.stored(t, store.SpecialJunk)
	found := false
	for _, raw := range junk {
		if strings.Contains(raw, "X-Spam-Bayes: ") && strings.Contains(raw, "(spam, user,") && strings.Contains(raw, "bayes=spam") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no junk message with a Bayes verdict:\n%s", strings.Join(junk, "\n----\n"))
	}

	// Reset per user.
	if err := e.svc.bayes.reset(ctx, u, false); err != nil {
		t.Fatal(err)
	}
	if c := e.counts(t, u); c != (modelCounts{}) {
		t.Fatalf("after reset %+v", c)
	}
	if c := e.counts(t, globalModel); c.Spam == 0 {
		t.Fatal("user reset cleared the global model")
	}
}

func parseRaw(t *testing.T, raw string) (textproto.Header, *mailmsg.Body) {
	t.Helper()
	h, err := textproto.ReadHeader(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	b, err := mailmsg.ParseBody(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return h, b
}

func TestBayesDisabledAddsNothing(t *testing.T) {
	e := startBayes(t, nil)
	e.setBayes(t, func(b *BayesSettings) { b.Enabled = false })
	if err := e.SMTPSend("bob@remote.example", to, hamText(0)); err != nil {
		t.Fatal(err)
	}
	for _, raw := range e.stored(t, store.SpecialInbox) {
		if strings.Contains(raw, "X-Spam-Bayes") {
			t.Fatal("X-Spam-Bayes added while disabled")
		}
	}
}

func TestBayesMovesTrainAndFilterJunkDoesNot(t *testing.T) {
	e := startBayes(t, nil)
	ctx := context.Background()
	st := e.App.Store
	// Filed into Junk by the filter (executable attachment = +6): no training.
	msg := message("x <x@remote.example>", "invoice", "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n",
		"--b\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n--b\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"a.exe\"\r\n\r\nMZ\r\n--b--\r\n")
	if err := e.SMTPSend("x@remote.example", to, msg); err != nil {
		t.Fatal(err)
	}
	if n := len(e.stored(t, store.SpecialJunk)); n != 1 {
		t.Fatalf("junk %d", n)
	}
	time.Sleep(100 * time.Millisecond)
	e.waitCounts(t, e.alice.ID, modelCounts{})

	inbox, _ := st.MailboxBySpecialUse(ctx, e.alice.ID, store.SpecialInbox)
	junk, _ := st.MailboxBySpecialUse(ctx, e.alice.ID, store.SpecialJunk)
	trash, _ := st.MailboxBySpecialUse(ctx, e.alice.ID, store.SpecialTrash)
	m := e.appendTo(t, store.SpecialInbox, spamText(0))
	// INBOX -> Junk: spam.
	if _, err := st.MoveMessages(ctx, inbox.ID, store.UIDSel{UIDs: []uint32{m.UID}}, junk.ID); err != nil {
		t.Fatal(err)
	}
	e.waitCounts(t, e.alice.ID, modelCounts{1, 0})
	// Junk -> INBOX: reversal.
	moved, _ := st.ListMessages(ctx, store.ListParams{MailboxID: junk.ID})
	var uids []uint32
	for _, x := range moved {
		uids = append(uids, x.UID)
	}
	if _, err := st.MoveMessages(ctx, junk.ID, store.UIDSel{UIDs: uids}, inbox.ID); err != nil {
		t.Fatal(err)
	}
	// The filter-filed one went along: the user says it is not spam.
	e.waitCounts(t, e.alice.ID, modelCounts{0, 2})
	e.waitCounts(t, globalModel, modelCounts{0, 2})
	// INBOX -> Trash: no signal.
	if _, err := st.MoveMessages(ctx, inbox.ID, store.UIDSel{All: true}, trash.ID); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	e.waitCounts(t, e.alice.ID, modelCounts{0, 2})

	// Learning off: moves are ignored.
	e.setBayes(t, func(b *BayesSettings) { b.Learn = false })
	m = e.appendTo(t, store.SpecialInbox, spamText(1))
	if _, err := st.CopyMessages(ctx, inbox.ID, store.UIDSel{UIDs: []uint32{m.UID}}, junk.ID); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	e.waitCounts(t, e.alice.ID, modelCounts{0, 2})
}

func TestBayesBootstrapBounded(t *testing.T) {
	e := startBayes(t, nil)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		e.appendTo(t, store.SpecialJunk, spamText(i))
		e.appendTo(t, store.SpecialInbox, hamText(i))
	}
	// The filter's own filing is skipped unless the user confirmed it.
	filed := "X-Spam-Flag: YES\r\n" + spamText(10)
	e.appendTo(t, store.SpecialJunk, filed)
	e.appendTo(t, store.SpecialJunk, "X-Spam-Flag: YES\r\n"+spamText(11), "$Junk")
	// Marked junk but sitting in INBOX: not ham.
	e.appendTo(t, store.SpecialInbox, hamText(12), "$Junk")

	l := e.svc.learner
	l.perClass, l.maxTotal = 3, 100
	n, err := l.bootstrap(ctx)
	if err != nil || n != 6 {
		t.Fatalf("bootstrap: %d %v", n, err)
	}
	if c := e.counts(t, e.alice.ID); c != (modelCounts{3, 3}) {
		t.Fatalf("bounded per class: %+v", c)
	}
	// Newest first: the confirmed filter-filed one is in, the unconfirmed one not.
	var classes []int
	rows, _ := e.App.Store.Reader().Query(`SELECT class FROM inbound_bayes_trained WHERE user_id = ? AND source = 'bootstrap'`, e.alice.ID)
	for rows.Next() {
		var c int
		rows.Scan(&c)
		classes = append(classes, c)
	}
	rows.Close()
	if len(classes) != 6 {
		t.Fatalf("trained rows %v", classes)
	}

	if err := e.svc.bayes.reset(ctx, 0, true); err != nil {
		t.Fatal(err)
	}
	l.perClass, l.maxTotal = 100, 4
	if n, _ := l.bootstrap(ctx); n != 4 {
		t.Fatalf("total bound: %d", n)
	}
	l.perClass, l.maxTotal = 100, 100
	e.svc.bayes.reset(ctx, 0, true)
	if n, _ := l.bootstrap(ctx); n != 11 { // 5 + confirmed spam, 5 ham
		t.Fatalf("unbounded: %d", n)
	}
}

func TestBayesFeedbackEventAndAccuracy(t *testing.T) {
	e := startBayes(t, nil)
	ctx := context.Background()
	// Delivered with a confident ham verdict, then the user says spam.
	m := e.appendTo(t, store.SpecialJunk, "X-Spam-Bayes: 0.0100 (ham, user, 9 clues, -2.9)\r\n"+spamText(0))
	e.App.Bus.Publish(eventsFeedback(e.alice.ID, true, m.ID))
	e.waitCounts(t, e.alice.ID, modelCounts{1, 0})
	st, err := e.svc.bayesStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Accuracy.FalseNegatives != 1 || st.Accuracy.LearnedSpam != 1 || st.Global.Spam != 1 || st.Global.Tokens == 0 {
		t.Fatalf("status %+v", st)
	}
	if len(st.Users) != 1 || st.Users[0].Email != "alice@example.test" || st.Users[0].Ready {
		t.Fatalf("users %+v", st.Users)
	}
	// The admin API answers.
	e.Admin("root@example.test", "correct horse battery")
	c := e.Login("root@example.test", "correct horse battery")
	var got BayesStatus
	if code := c.Get("/api/admin/inbound/bayes", &got); code != 200 || got.Global.Spam != 1 {
		t.Fatalf("GET bayes: %d %+v", code, got)
	}
	var set BayesSettings
	if code := c.Put("/api/admin/inbound/bayes/settings", map[string]any{"enabled": true, "learn": true, "weight": 9, "minSpam": 1, "minHam": 1}, nil); code != 422 && code != 400 {
		t.Fatalf("invalid weight accepted: %d", code)
	}
	if code := c.Put("/api/admin/inbound/bayes/settings", map[string]any{"enabled": true, "learn": true, "weight": 2, "minSpam": 1, "minHam": 1}, &set); code != 200 || set.Weight != 2 {
		t.Fatalf("PUT settings: %d %+v", code, set)
	}
	if e.svc.bayes.settings().Weight != 2 {
		t.Fatal("settings not applied")
	}
	if code := c.Post("/api/admin/inbound/bayes/reset", map[string]any{"scope": "global"}, &got); code != 200 || got.Global.Spam != 0 || len(got.Users) != 1 {
		t.Fatalf("reset global: %d %+v", code, got)
	}
	if code := c.Post("/api/admin/inbound/bayes/reset", map[string]any{"scope": "user", "userId": e.alice.ID}, &got); code != 200 || len(got.Users) != 0 {
		t.Fatalf("reset user: %d %+v", code, got)
	}
}

// eventsFeedback is what webmail publishes for "Mark as spam" / "Not spam".
func eventsFeedback(userID int64, spam bool, ids ...int64) events.Event {
	return events.Event{Type: eventSpamFeedback, UserID: userID, Data: map[string]any{"spam": spam, "ids": ids}}
}
