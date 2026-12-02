package inbound

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"uplancemail/internal/smtpin"
)

func seq(from, to int64) []int64 {
	var out []int64
	for i := from; i <= to; i++ {
		out = append(out, i)
	}
	return out
}

func (e *itEnv) trainBlob(t *testing.T, blob int64, hashes []int64, spam bool) trainOutcome {
	t.Helper()
	out, err := e.svc.bayes.train(context.Background(), e.alice.ID, blob, hashes, spam, true, trainSourceWebmail)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// M6: one account's trainings reach the global model only up to the daily
// cap, and a reversal unlearns from it only what was learned there.
func TestBayesGlobalDailyCap(t *testing.T) {
	e := startBayes(t, nil)
	b := e.svc.bayes
	b.globalDailyCap = 3
	u := e.alice.ID
	g0, u0 := e.counts(t, globalModel), e.counts(t, u)
	add := func(c modelCounts, s, h int64) modelCounts { return modelCounts{c.Spam + s, c.Ham + h} }

	for blob := int64(9001); blob <= 9005; blob++ {
		e.trainBlob(t, blob, seq(1, 5), true)
	}
	if c := e.counts(t, u); c != add(u0, 5, 0) {
		t.Fatalf("user %+v", c)
	}
	if c := e.counts(t, globalModel); c != add(g0, 3, 0) {
		t.Fatalf("global after cap %+v", c)
	}
	// A message that reached the global model, reversed at the cap: its
	// spam is unlearned there, the ham is not learned.
	if out := e.trainBlob(t, 9001, seq(1, 5), false); out != trainReversed {
		t.Fatalf("reverse: %v", out)
	}
	if c := e.counts(t, globalModel); c != add(g0, 2, 0) {
		t.Fatalf("global after capped reversal %+v", c)
	}
	// A message that never reached it: nothing to unlearn; there is room
	// again (one recent global training fewer), so the ham is learned.
	e.trainBlob(t, 9005, seq(1, 5), false)
	if c := e.counts(t, globalModel); c != add(g0, 2, 1) {
		t.Fatalf("global after uncapped reversal %+v", c)
	}
	if c := e.counts(t, u); c != add(u0, 3, 2) {
		t.Fatalf("user after reversals %+v", c)
	}
	var spam, ham int64
	e.App.Store.Reader().QueryRow(`SELECT sum(spam), sum(ham) FROM inbound_bayes_tokens WHERE user_id = 0 AND token = 1`).Scan(&spam, &ham)
	if spam != 2 || ham != 1 {
		t.Fatalf("global token counts spam=%d ham=%d", spam, ham)
	}
	// A day later the user's share is available again.
	now := time.Now().Add(25 * time.Hour)
	b.now = func() time.Time { return now }
	e.trainBlob(t, 9006, seq(1, 5), true)
	if c := e.counts(t, globalModel); c != add(g0, 3, 1) {
		t.Fatalf("global next day %+v", c)
	}
}

// M7: a model holds at most its cap of token rows; known tokens still
// update, and pruning keeps the row count in step.
func TestBayesTokenCap(t *testing.T) {
	e := startBayes(t, nil)
	b := e.svc.bayes
	b.userTokenCap, b.globalTokenCap = 10, 15
	ctx := context.Background()
	if err := b.reset(ctx, 0, true); err != nil {
		t.Fatal(err)
	}
	u := e.alice.ID
	rows := func(model int64) (n, stored int64) {
		r := e.App.Store.Reader()
		r.QueryRow(`SELECT count(*) FROM inbound_bayes_tokens WHERE user_id = ?`, model).Scan(&n)
		r.QueryRow(`SELECT tokens FROM inbound_bayes_models WHERE user_id = ?`, model).Scan(&stored)
		return n, stored
	}
	e.trainBlob(t, 9101, seq(1, 8), true)
	e.trainBlob(t, 9102, seq(5, 30), true)
	if n, s := rows(u); n != 10 || s != 10 {
		t.Fatalf("user rows %d (stored %d), want 10", n, s)
	}
	if n, s := rows(globalModel); n != 15 || s != 15 {
		t.Fatalf("global rows %d (stored %d), want 15", n, s)
	}
	var spam int64
	e.App.Store.Reader().QueryRow(`SELECT spam FROM inbound_bayes_tokens WHERE user_id = ? AND token = 5`, u).Scan(&spam)
	if spam != 2 {
		t.Fatalf("known token not updated at the cap: spam=%d", spam)
	}
	// Singletons age out; the freed room counts again.
	now := time.Now().AddDate(0, 0, 30)
	b.now = func() time.Time { return now }
	if _, err := b.prune(ctx); err != nil {
		t.Fatal(err)
	}
	if n, s := rows(u); n != 4 || s != 4 {
		t.Fatalf("user rows after prune %d (stored %d), want 4", n, s)
	}
	e.trainBlob(t, 9103, seq(100, 120), true)
	if n, s := rows(u); n != 10 || s != 10 {
		t.Fatalf("user rows after refill %d (stored %d), want 10", n, s)
	}
}

// M8: Bayes points alone never cross the reject score; the rest of the
// score still does.
func TestBayesNotAloneReject(t *testing.T) {
	e := start(t, nil)
	e.configure(t, func(s *Settings) { s.RejectScore = 10 })
	v := &verdictCheck{svc: e.svc}
	run := func(other, bayesPts float64) smtpin.Decision {
		m := &smtpin.Message{Session: &smtpin.Session{ID: "x", RemoteIP: netip.MustParseAddr("203.0.113.5")}}
		m.AddScore(other, "other")
		if bayesPts != 0 {
			m.AddScore(bayesPts, "bayes=spam")
			m.Session.Set(bayesPointsKey{}, bayesPts)
		}
		return v.CheckData(context.Background(), m)
	}
	if d := run(5, 18); d.Action != smtpin.ActionContinue {
		t.Fatalf("bayes pushed 5+18 to a reject: %+v", d)
	}
	if d := run(11, 0); d.Code != 550 {
		t.Fatalf("score 11 without bayes not rejected: %+v", d)
	}
	if d := run(14, -3); d.Code != 550 {
		t.Fatalf("score 14-3 not rejected: %+v", d)
	}
	if d := run(11, -3); d.Action != smtpin.ActionContinue {
		t.Fatalf("ham bayes points no longer lower the score: %+v", d)
	}
}

// Unverifiable (browser-supplied) training changes only the user's model:
// it neither teaches the global model nor unlearns from it, so made-up text
// cannot wear down tokens a verified training put there.
func TestBayesUnsharedTrainingStaysPersonal(t *testing.T) {
	e := startBayes(t, nil)
	b := e.svc.bayes
	ctx := context.Background()
	u := e.alice.ID
	g0, u0 := e.counts(t, globalModel), e.counts(t, u)
	add := func(c modelCounts, s, h int64) modelCounts { return modelCounts{c.Spam + s, c.Ham + h} }
	globalToken := func(tok int64) (spam, ham int64) {
		e.App.Store.Reader().QueryRow(`SELECT spam, ham FROM inbound_bayes_tokens WHERE user_id = 0 AND token = ?`, tok).Scan(&spam, &ham)
		return spam, ham
	}

	// Many unverified trainings: the user's model learns, the global one not.
	for blob := int64(9201); blob <= 9210; blob++ {
		if _, err := b.train(ctx, u, blob, seq(1, 5), true, false, trainSourceBrowser); err != nil {
			t.Fatal(err)
		}
	}
	if c := e.counts(t, u); c != add(u0, 10, 0) {
		t.Fatalf("user %+v", c)
	}
	if c := e.counts(t, globalModel); c != g0 {
		t.Fatalf("global after unverified training %+v", c)
	}

	// A verified training reaches the global model; an unverified reversal
	// with other tokens unlearns only in the user's model.
	e.trainBlob(t, 9301, seq(100, 105), true)
	if c := e.counts(t, globalModel); c != add(g0, 1, 0) {
		t.Fatalf("global after verified training %+v", c)
	}
	if out, err := b.train(ctx, u, 9301, seq(200, 205), false, false, trainSourceBrowser); err != nil || out != trainReversed {
		t.Fatalf("reverse: %v %v", out, err)
	}
	if c := e.counts(t, globalModel); c != add(g0, 1, 0) {
		t.Fatalf("global after unverified reversal %+v", c)
	}
	if s, h := globalToken(100); s != 1 || h != 0 {
		t.Fatalf("global token 100 spam=%d ham=%d", s, h)
	}
	if s, h := globalToken(200); s != 0 || h != 0 {
		t.Fatalf("global token 200 spam=%d ham=%d", s, h)
	}
	if c := e.counts(t, u); c != add(u0, 10, 1) {
		t.Fatalf("user after reversal %+v", c)
	}
}

// A verified training, an unverified reversal and another verified training
// of the same message count it once in the global model: the row remembers
// what the global model still holds after the unverified reversal.
func TestBayesSharedNotCountedTwice(t *testing.T) {
	e := startBayes(t, nil)
	b := e.svc.bayes
	ctx := context.Background()
	u := e.alice.ID
	g0, u0 := e.counts(t, globalModel), e.counts(t, u)
	add := func(c modelCounts, s, h int64) modelCounts { return modelCounts{c.Spam + s, c.Ham + h} }
	globalFlag := func() (g int) {
		e.App.Store.Reader().QueryRow(`SELECT global FROM inbound_bayes_trained WHERE user_id = ? AND blob_id = 9401`, u).Scan(&g)
		return g
	}

	e.trainBlob(t, 9401, seq(1, 5), true) // verified: spam everywhere
	if _, err := b.train(ctx, u, 9401, seq(1, 5), false, false, trainSourceBrowser); err != nil {
		t.Fatal(err)
	}
	if g := globalFlag(); g != globalHoldsOther {
		t.Fatalf("flag after unverified reversal %d", g)
	}
	if c := e.counts(t, globalModel); c != add(g0, 1, 0) {
		t.Fatalf("global after unverified reversal %+v", c)
	}
	// Verified spam again: the user's model reverses, the global one
	// already holds it as spam and is not taught a second time.
	if out := e.trainBlob(t, 9401, seq(1, 5), true); out != trainReversed {
		t.Fatalf("out %v", out)
	}
	if c := e.counts(t, globalModel); c != add(g0, 1, 0) {
		t.Fatalf("global counted twice %+v", c)
	}
	if g := globalFlag(); g != globalHoldsClass {
		t.Fatalf("flag %d", g)
	}
	if c := e.counts(t, u); c != add(u0, 1, 0) {
		t.Fatalf("user %+v", c)
	}

	// Unverified ham, then verified ham: the row already says ham, the
	// global model's spam is replaced by ham.
	if _, err := b.train(ctx, u, 9401, seq(1, 5), false, false, trainSourceBrowser); err != nil {
		t.Fatal(err)
	}
	e.trainBlob(t, 9401, seq(1, 5), false)
	if c := e.counts(t, globalModel); c != add(g0, 0, 1) {
		t.Fatalf("global after verified ham %+v", c)
	}
	if g := globalFlag(); g != globalHoldsClass {
		t.Fatalf("flag %d", g)
	}
	if c := e.counts(t, u); c != add(u0, 0, 1) {
		t.Fatalf("user %+v", c)
	}
}
