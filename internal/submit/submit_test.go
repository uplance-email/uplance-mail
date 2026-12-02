package submit

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"uplancemail/internal/store"
)

// fake records what reaches the implementation.
type fake struct {
	mu   sync.Mutex
	subs []Submission
	txs  []*store.Tx
	err  error
}

func (f *fake) Submit(_ context.Context, sub Submission) (Receipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.subs = append(f.subs, sub)
	return Receipt{ID: int64(len(f.subs)), Skipped: 1}, f.err
}

func (f *fake) SubmitTx(_ context.Context, tx *store.Tx, sub Submission) (Receipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.subs = append(f.subs, sub)
	f.txs = append(f.txs, tx)
	return Receipt{ID: 100 + int64(len(f.subs)), Undeliverable: 2}, f.err
}

func TestSwitchUnavailable(t *testing.T) {
	var s Switch
	ctx := context.Background()
	if s.Available() {
		t.Fatal("empty switch reports available")
	}
	if r, err := s.Submit(ctx, Submission{Kind: KindUser, Rcpts: []string{"a@b.test"}}); !errors.Is(err, ErrUnavailable) || r != (Receipt{}) {
		t.Fatalf("Submit = %+v, %v", r, err)
	}
	if r, err := s.SubmitTx(ctx, nil, Submission{Kind: KindSystem}); !errors.Is(err, ErrUnavailable) || r != (Receipt{}) {
		t.Fatalf("SubmitTx = %+v, %v", r, err)
	}
}

func TestSwitchSet(t *testing.T) {
	mustPanic := func(name string, f func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Errorf("%s did not panic", name)
			}
		}()
		f()
	}
	var s Switch
	mustPanic("Set(nil)", func() { s.Set(nil) })
	if s.Available() {
		t.Fatal("Set(nil) installed something")
	}
	first := &fake{}
	s.Set(first)
	if !s.Available() {
		t.Fatal("not available after Set")
	}
	second := &fake{}
	mustPanic("second Set", func() { s.Set(second) })
	// The first implementation stays installed.
	if _, err := s.Submit(context.Background(), Submission{}); err != nil || len(first.subs) != 1 || len(second.subs) != 0 {
		t.Fatalf("after second Set: %v, first %d, second %d", err, len(first.subs), len(second.subs))
	}
}

// The switch hands every submission through unchanged, except the client
// address, which never reaches the implementation (privacy).
func TestSwitchForwards(t *testing.T) {
	ctx := context.Background()
	base := Submission{
		Kind: KindForward, UserID: 7, MailFrom: "srs@example.test", Rcpts: []string{"x@remote.test", "y@remote.test"},
		ForwardedFor: "alias@example.test", Source: "alias", OriginAuth: SenderAuth{SPF: "pass"}, BillTo: 9,
	}
	tx := &store.Tx{}
	for _, tc := range []struct {
		name   string
		viaTx  bool
		client string
	}{
		{"submit", false, ""},
		{"submit with client address", false, "192.0.2.1"},
		{"submitTx with client address", true, "2001:db8::1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fake{}
			var s Switch
			s.Set(f)
			sub := base
			sub.ClientIP = tc.client
			var r Receipt
			var err error
			if tc.viaTx {
				r, err = s.SubmitTx(ctx, tx, sub)
			} else {
				r, err = s.Submit(ctx, sub)
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.viaTx && (r != Receipt{ID: 101, Undeliverable: 2} || len(f.txs) != 1 || f.txs[0] != tx) {
				t.Fatalf("SubmitTx receipt %+v, txs %v", r, f.txs)
			}
			if !tc.viaTx && r != (Receipt{ID: 1, Skipped: 1}) {
				t.Fatalf("Submit receipt %+v", r)
			}
			got := f.subs[0]
			if got.ClientIP != "" {
				t.Fatalf("client address reached the implementation: %q", got.ClientIP)
			}
			if got.Kind != base.Kind || got.UserID != base.UserID || got.MailFrom != base.MailFrom ||
				strings.Join(got.Rcpts, ",") != strings.Join(base.Rcpts, ",") || got.ForwardedFor != base.ForwardedFor ||
				got.Source != base.Source || got.OriginAuth != base.OriginAuth || got.BillTo != base.BillTo {
				t.Fatalf("submission changed: %+v", got)
			}
			if sub.ClientIP != tc.client {
				t.Fatal("caller's submission was modified")
			}
		})
	}
}

// Contract errors pass through the switch so callers can tell them apart.
func TestSwitchErrors(t *testing.T) {
	ctx := context.Background()
	for _, want := range []error{
		ErrSenderRefused,
		ErrNoRecipients,
		&LimitError{Limit: "hour", Max: 100, RetryAfter: time.Minute},
		&RecipientError{Rcpt: "nobody@example.test", Reason: "unknown user"},
		errors.New("temporary"),
	} {
		f := &fake{err: want}
		var s Switch
		s.Set(f)
		if _, err := s.Submit(ctx, Submission{}); err != want {
			t.Errorf("Submit: got %v, want %v", err, want)
		}
		if _, err := s.SubmitTx(ctx, nil, Submission{}); err != want {
			t.Errorf("SubmitTx: got %v, want %v", err, want)
		}
	}
	var le *LimitError
	if err := error(&LimitError{Limit: "day", Max: 500}); !errors.As(err, &le) || le.RetryAfter != 0 ||
		err.Error() != "submit: sending limit reached (day, max 500)" {
		t.Fatalf("LimitError: %v", err)
	}
	if err := error(&RecipientError{Rcpt: "a@b.test", Reason: "malformed"}); err.Error() != "submit: recipient a@b.test refused: malformed" {
		t.Fatalf("RecipientError: %v", err)
	}
	for _, e := range []error{ErrUnavailable, ErrSenderRefused, ErrNoRecipients} {
		if !strings.HasPrefix(e.Error(), "submit: ") {
			t.Errorf("%v lacks the package prefix", e)
		}
	}
}

func TestSenderAuthPassed(t *testing.T) {
	for _, tc := range []struct {
		a    SenderAuth
		want bool
	}{
		{SenderAuth{}, false},
		{SenderAuth{SPF: "pass"}, true},
		{SenderAuth{DMARC: "pass"}, true},
		{SenderAuth{SPF: "fail", DMARC: "pass"}, true},
		{SenderAuth{SPF: "softfail"}, false},
		{SenderAuth{SPF: "neutral", DMARC: "none"}, false},
		{SenderAuth{SPF: "temperror", DMARC: "permerror"}, false},
		{SenderAuth{SPF: "PASS"}, false}, // RFC 8601 results are lower case; nothing else counts
	} {
		if got := tc.a.Passed(); got != tc.want {
			t.Errorf("%+v.Passed() = %v, want %v", tc.a, got, tc.want)
		}
	}
}

// Consumers hold the switch from Init while the outbound module installs
// its implementation; run with -race to check the locking.
func TestSwitchConcurrentSet(t *testing.T) {
	var s Switch
	f := &fake{}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				if _, err := s.Submit(context.Background(), Submission{}); err != nil && !errors.Is(err, ErrUnavailable) {
					t.Error(err)
					return
				}
			}
		}()
	}
	s.Set(f)
	wg.Wait()
	if !s.Available() {
		t.Fatal("not available")
	}
}
