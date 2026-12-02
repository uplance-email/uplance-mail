package auth

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"uplancemail/internal/store"
)

func TestHashLimiterFailsFast(t *testing.T) {
	dh := dummyHash() // made before the only slot is taken
	SetHashConcurrency(1)
	t.Cleanup(func() { SetHashConcurrency(0) })
	release, err := acquireHash(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	// The only slot is taken: a waiter gives up with its context.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, _, err := VerifyPasswordContext(ctx, dh, "x"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting verify: %v", err)
	}
	// A full wait queue refuses immediately with ErrBusy (a rate-limit error).
	hl := currentHashLimiter()
	hl.waiting.Store(hl.maxWait)
	start := time.Now()
	_, err = HashPasswordContext(context.Background(), "a long password")
	var rl *RateLimitedError
	if !errors.Is(err, ErrBusy) || !errors.As(err, &rl) || time.Since(start) > time.Second {
		t.Fatalf("saturated hash: %v after %s", err, time.Since(start))
	}
	hl.waiting.Store(0)
	release()
	if _, err := HashPasswordContext(context.Background(), "a long password"); err != nil {
		t.Fatal(err)
	}
}

func TestRateLimitIsAtomic(t *testing.T) {
	svc, _, _ := setup(t)
	svc.opts.PerClientAccount = Limit{3, time.Minute}
	var wg sync.WaitGroup
	var mu sync.Mutex
	evaluated := 0
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _, err := svc.Login(context.Background(), "alice@example.org", "bad", Client{IP: "198.51.100.4"})
			if errors.Is(err, ErrInvalidCredentials) {
				mu.Lock()
				evaluated++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if evaluated != 3 {
		t.Fatalf("%d parallel guesses were evaluated, want exactly 3", evaluated)
	}
	// A refused attempt was not recorded, a correct password from another
	// client works and takes its own attempt back.
	ctx := context.Background()
	if _, _, _, err := svc.Login(ctx, "alice@example.org", "Hello world!", Client{IP: "198.51.100.5"}); err != nil {
		t.Fatal(err)
	}
	if n := svc.mem.count("auth:client:198.51.100.5", time.Hour, time.Now()); n != 0 {
		t.Fatalf("successful login left %d client events", n)
	}
}

func TestAccountBucketCannotLockOutOwner(t *testing.T) {
	svc, st, u := setup(t)
	ctx := context.Background()
	svc.opts.PerAccount = Limit{10, time.Hour} // backoff from the first failure
	now := time.Now()
	svc.now = func() time.Time { return now }

	// The owner's phone logged in before.
	if _, err := svc.AuthenticateProtocol(ctx, "imap", "alice@example.org", "Hello world!", "2001:db8:1:1::5"); err != nil {
		t.Fatal(err)
	}
	plain, _, err := svc.CreateAppPassword(ctx, u.ID, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	// Attackers from several addresses hammer the account.
	for i, ip := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"} {
		_, err := svc.AuthenticateProtocol(ctx, "imap", "alice@example.org", "guess", ip)
		if i == 0 && !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("first guess: %v", err)
		}
		if i > 0 {
			var rl *RateLimitedError
			if !errors.As(err, &rl) || rl.RetryAfter > 5*time.Minute {
				t.Fatalf("guess %d should be delayed briefly: %v", i, err)
			}
		}
	}
	// Known client (same /64, other address) and app passwords are unaffected.
	if _, err := svc.AuthenticateProtocol(ctx, "imap", "alice@example.org", "Hello world!", "2001:db8:1:1::77"); err != nil {
		t.Fatalf("known client locked out: %v", err)
	}
	if _, err := svc.AuthenticateProtocol(ctx, "smtp", "alice@example.org", plain, "192.0.2.99"); err != nil {
		t.Fatalf("app password locked out: %v", err)
	}
	// After the backoff delay a new client may try again.
	now = now.Add(2 * time.Second)
	if _, err := svc.AuthenticateProtocol(ctx, "imap", "alice@example.org", "Hello world!", "192.0.2.100"); err != nil {
		t.Fatalf("after backoff: %v", err)
	}
	_ = st
}

func TestAccountDelay(t *testing.T) {
	l := Limit{200, time.Hour}
	for _, c := range []struct {
		n    int
		want time.Duration
	}{{0, 0}, {19, 0}, {20, time.Second}, {40, 2 * time.Second}, {100, 16 * time.Second}, {200, 5 * time.Minute}, {5000, 5 * time.Minute}} {
		if got := accountDelay(c.n, l); got != c.want {
			t.Errorf("accountDelay(%d) = %s, want %s", c.n, got, c.want)
		}
	}
}

func TestCredentialChangesBumpEpoch(t *testing.T) {
	svc, st, u := setup(t)
	ctx := context.Background()
	epoch := func() int64 {
		e, _, err := st.AuthState(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	c := Client{IP: "192.0.2.1"}
	tokA, sessA, _, err := svc.Login(ctx, "alice@example.org", "Hello world!", c)
	if err != nil {
		t.Fatal(err)
	}
	tokB, _, _, _ := svc.Login(ctx, "alice@example.org", "Hello world!", c)
	plain, ap, _ := svc.CreateAppPassword(ctx, u.ID, "phone")
	e0 := epoch() // the legacy-hash upgrade on login must not have bumped it
	if e0 != u.AuthEpoch {
		t.Fatalf("hash upgrade bumped the epoch: %d -> %d", u.AuthEpoch, e0)
	}

	// Self-service change: epoch moves, the current session stays, app
	// passwords go (whoever knew the old password may have made them).
	if err := svc.SetPassword(ctx, u.ID, "another long password", sessA.ID); err != nil {
		t.Fatal(err)
	}
	if epoch() <= e0 {
		t.Fatal("password change did not bump the epoch")
	}
	if _, _, err := svc.Session(ctx, tokA); err != nil {
		t.Fatalf("current session ended: %v", err)
	}
	if _, _, err := svc.Session(ctx, tokB); !errors.Is(err, ErrNoSession) {
		t.Fatalf("other session survived: %v", err)
	}
	if _, err := svc.AuthenticateProtocol(ctx, "imap", "alice@example.org", plain, "192.0.2.1"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("app password after the self-service change: %v", err)
	}
	if aps, _ := st.ListAppPasswords(ctx, u.ID); len(aps) != 0 {
		t.Fatalf("%d app passwords survived the self-service change", len(aps))
	}

	// Revoking an app password bumps the epoch.
	_, ap, _ = svc.CreateAppPassword(ctx, u.ID, "phone")
	e1 := epoch()
	if err := st.DeleteAppPassword(ctx, u.ID, ap.ID); err != nil {
		t.Fatal(err)
	}
	if epoch() <= e1 {
		t.Fatal("app password delete did not bump the epoch")
	}

	// Recovery reset: all sessions and app passwords go.
	plain2, _, _ := svc.CreateAppPassword(ctx, u.ID, "tablet")
	e2 := epoch()
	if err := svc.ResetPassword(ctx, u.ID, "recovered long password"); err != nil {
		t.Fatal(err)
	}
	if epoch() <= e2 {
		t.Fatal("reset did not bump the epoch")
	}
	if _, _, err := svc.Session(ctx, tokA); !errors.Is(err, ErrNoSession) {
		t.Fatalf("session survived the reset: %v", err)
	}
	if aps, _ := st.ListAppPasswords(ctx, u.ID); len(aps) != 0 {
		t.Fatalf("%d app passwords survived the reset", len(aps))
	}
	if _, err := svc.AuthenticateProtocol(ctx, "imap", "alice@example.org", plain2, "192.0.2.1"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("revoked app password: %v", err)
	}

	// Suspension bumps the epoch, deletes sessions and blocks protocol logins.
	tok, _, _, err := svc.Login(ctx, "alice@example.org", "recovered long password", c)
	if err != nil {
		t.Fatal(err)
	}
	e3 := epoch()
	suspended := store.UserSuspended
	if err := st.UpdateUser(ctx, u.ID, store.UserUpdate{Status: &suspended}); err != nil {
		t.Fatal(err)
	}
	if e, active, _ := st.AuthState(ctx, u.ID); e <= e3 || active {
		t.Fatalf("suspend: epoch %d active %v", e, active)
	}
	active := store.UserActive
	_ = st.UpdateUser(ctx, u.ID, store.UserUpdate{Status: &active})
	if _, _, err := svc.Session(ctx, tok); !errors.Is(err, ErrNoSession) {
		t.Fatalf("session came back after reactivation: %v", err)
	}
	_ = st.UpdateUser(ctx, u.ID, store.UserUpdate{Status: &suspended})
	if _, err := svc.AuthenticateProtocol(ctx, "smtp", "alice@example.org", "recovered long password", "192.0.2.1"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("suspended protocol login: %v", err)
	}
}
