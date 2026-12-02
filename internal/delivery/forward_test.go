package delivery_test

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"

	"uplancemail/internal/delivery"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// fakeOut records the forwards Deliver queues.
type fakeOut struct {
	mu   sync.Mutex
	subs []submit.Submission
}

func (f *fakeOut) Submit(ctx context.Context, sub submit.Submission) (submit.Receipt, error) {
	return f.SubmitTx(ctx, nil, sub)
}

func (f *fakeOut) SubmitTx(_ context.Context, _ *store.Tx, sub submit.Submission) (submit.Receipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.subs = append(f.subs, sub)
	return submit.Receipt{}, nil
}

func forwardService(t *testing.T) (*store.Store, *delivery.Service, *fakeOut) {
	t.Helper()
	st, err := store.Open(context.Background(), store.Options{Dir: t.TempDir(), SpoolDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	out := &fakeOut{}
	sw := &submit.Switch{}
	sw.Set(out)
	return st, delivery.New(st, sw, nil), out
}

func prepared(t *testing.T, st *store.Store) *store.Prepared {
	t.Helper()
	p, err := st.PrepareMessage(context.Background(), strings.NewReader(
		"From: x@remote.test\r\nTo: a@shop.test\r\nSubject: hi\r\nMessage-ID: <f1@remote.test>\r\n\r\nbody\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

// Junk is never forwarded: an alias's external targets are skipped (and
// reported), and a forward-only envelope is still accepted, not deferred.
func TestJunkNotForwarded(t *testing.T) {
	st, dl, out := forwardService(t)
	routes := []*delivery.Route{{Rcpt: "a@shop.test", External: []string{"ext@remote.test"}, Kind: store.AddressAlias}}
	res, err := dl.Deliver(context.Background(), delivery.Envelope{MailFrom: "x@remote.test", Routes: routes, Junk: true, Source: "smtp"}, prepared(t, st))
	if err != nil {
		t.Fatalf("junk to a forward-only alias: %v", err)
	}
	if len(out.subs) != 0 || len(res.Forwarded) != 0 {
		t.Fatalf("junk forwarded: %+v", out.subs)
	}
	if !slices.Equal(res.NotForwardedJunk, []string{"ext@remote.test"}) {
		t.Fatalf("NotForwardedJunk = %v", res.NotForwardedJunk)
	}

	// Not junk: forwarded.
	res, err = dl.Deliver(context.Background(), delivery.Envelope{MailFrom: "x@remote.test", Routes: routes, Source: "smtp"}, prepared(t, st))
	if err != nil || len(out.subs) != 1 || !slices.Equal(res.Forwarded, []string{"ext@remote.test"}) {
		t.Fatalf("ham: %v %+v %+v", err, res, out.subs)
	}
}

// Two aliases forwarding to the same outside address (in different case)
// give that address one copy, not two.
func TestForwardTargetsDeduplicated(t *testing.T) {
	st, dl, out := forwardService(t)
	routes := []*delivery.Route{
		{Rcpt: "a@shop.test", External: []string{"ext@remote.test", "other@remote.test"}, Kind: store.AddressAlias},
		{Rcpt: "b@shop.test", External: []string{"EXT@remote.test"}, Kind: store.AddressAlias},
		{Rcpt: "c@shop.test", External: []string{"other@remote.test", "third@remote.test"}, Kind: store.AddressAlias},
	}
	res, err := dl.Deliver(context.Background(), delivery.Envelope{MailFrom: "x@remote.test", Routes: routes, Source: "smtp"}, prepared(t, st))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ext@remote.test", "other@remote.test", "third@remote.test"}
	if !slices.Equal(res.Forwarded, want) {
		t.Fatalf("Forwarded = %v, want %v", res.Forwarded, want)
	}
	var got []string
	for _, s := range out.subs {
		got = append(got, s.Rcpts...)
	}
	if !slices.Equal(got, want) || len(out.subs) != 2 {
		t.Fatalf("submissions %+v", out.subs)
	}
}
