package auth

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// A flood of distinct keys (one per IPv6 /64, cheap endpoints) makes the
// limiter forget buckets. It used to forget any of them, the backoff on an
// account's password included: flooding between rounds of guesses reset it.
func TestFloodKeepsAccountBuckets(t *testing.T) {
	var ml memLimiter
	now := time.Now()
	l := Limit{Max: 5, Window: time.Hour}
	for range 3 {
		ml.take(accountBucket(1), l, now)
		ml.take("auth:mfa:user:1", l, now)
	}
	for i := range memMaxBuckets + 10 {
		ml.take(fmt.Sprint("passkey-begin:2001:db8:", i, "::/64"), l, now.Add(time.Minute))
	}
	if n := ml.count(accountBucket(1), time.Hour, now.Add(time.Minute)); n != 3 {
		t.Errorf("account bucket after the flood: %d events, want 3", n)
	}
	if n := ml.count("auth:mfa:user:1", time.Hour, now.Add(time.Minute)); n != 3 {
		t.Errorf("second-factor bucket after the flood: %d events, want 3", n)
	}
	if len(ml.buckets) > memMaxBuckets {
		t.Errorf("%d buckets after the flood", len(ml.buckets))
	}
}

// Passkey-first sign-in challenges name no account and are capped for the
// whole server: one IPv6 /48 may only start a small share of them.
func TestPasskeyBeginLimitedPer48(t *testing.T) {
	svc, _, _ := setup(t)
	svc.ConfigureWebAuthn(WebAuthnConfig{Hosts: []string{"mail.example.org"}})
	ctx := context.Background()
	var err error
	n := 0
	for i := range 400 {
		if _, _, err = svc.BeginPasskeyLogin(ctx, "mail.example.org", "", Client{IP: fmt.Sprintf("2001:db8:7:%x::1", i)}); err != nil {
			break
		}
		n++
	}
	var rl *RateLimitedError
	if !errors.As(err, &rl) || n != 300 {
		t.Fatalf("%d challenges from one /48, then %v", n, err)
	}
	if _, _, err := svc.BeginPasskeyLogin(ctx, "mail.example.org", "", Client{IP: "2001:db8:8::1"}); err != nil {
		t.Fatalf("another /48: %v", err)
	}
}

// A flood of unknown logins fills the ghost pool and nothing else: the
// backoff of an account survives it (verification audit, finding 1). The
// ghost buckets used to share the last eviction pass with the accounts.
func TestGhostFloodKeepsAccountBackoff(t *testing.T) {
	var ml memLimiter
	now := time.Now()
	l := Limit{Max: 100, Window: time.Hour}
	for range 30 {
		ml.reserve(now, []check{{accountBucket(1), l, false}})
	}
	ml.reserve(now, []check{{"auth:mfa:user:1", Limit{Max: 5, Window: time.Hour}, false}})
	for round := range 3 {
		for i := range memMaxBuckets + 10 {
			ml.reserve(now.Add(time.Minute), []check{{ghostBucket(fmt.Sprint("r", round, "x", i, "@nowhere.test")), l, true}})
		}
		if n := ml.count(accountBucket(1), time.Hour, now.Add(time.Minute)); n != 30 {
			t.Fatalf("round %d: account bucket has %d events, want 30", round, n)
		}
		if n := ml.count("auth:mfa:user:1", time.Hour, now.Add(time.Minute)); n != 1 {
			t.Fatalf("round %d: second-factor bucket has %d events, want 1", round, n)
		}
	}
	if ml.ghosts > memMaxGhosts || len(ml.buckets) > memMaxGhosts+memMaxBuckets {
		t.Errorf("%d ghost buckets, %d in all", ml.ghosts, len(ml.buckets))
	}
}

// While the ghost pool is full of held buckets, a fresh unknown login (in a
// shared bucket) and a fresh account (in its own bucket) are both let in and
// then slow down after the same failures, buckets in use go on as before,
// and a held ghost bucket is never forgotten. The pool used to refuse both
// alike, which locked real accounts out of sign-in from new devices
// (verification audit v3, N6).
func TestFullGhostPoolAnswersAlike(t *testing.T) {
	var ml memLimiter
	now := time.Now()
	l := Limit{Max: 100, Window: time.Hour}
	first := ghostBucket("first@nowhere.test")
	for range 12 {
		ml.reserve(now, []check{{first, l, false}})
	}
	for i := range memMaxGhosts + 10 {
		ml.reserve(now, []check{{ghostBucket(fmt.Sprint(i, "@nowhere.test")), l, true}})
	}
	if ml.ghosts < memMaxGhosts {
		t.Fatalf("ghost pool not full: %d", ml.ghosts)
	}
	probe := func(bucket string) []string {
		var out []string
		at := now.Add(2 * time.Minute)
		for i := range 40 {
			_, err := ml.reserve(at, []check{{bucket, l, true}})
			var rl *RateLimitedError
			if errors.As(err, &rl) {
				out = append(out, fmt.Sprint(i, ":", rl.RetryAfter))
			} else if err != nil {
				t.Fatal(err)
			}
			at = at.Add(1500 * time.Millisecond)
		}
		return out
	}
	g, a := probe(ghostBucket("fresh@nowhere.test")), probe(accountBucket(7))
	if len(a) == 0 {
		t.Fatal("the account never slowed down: the test proves nothing")
	}
	if fmt.Sprint(g) != fmt.Sprint(a) {
		t.Errorf("full ghost pool: unknown login limited at %v, account at %v", g, a)
	}
	at := now.Add(2 * time.Minute)
	if n := ml.count(first, time.Hour, at); n != 12 {
		t.Errorf("held ghost bucket has %d events, want 12", n)
	}
	if _, err := ml.reserve(at, []check{{first, l, true}}); err != nil {
		t.Errorf("a bucket in use: %v", err)
	}
	// Once the window has passed, the holds expire and the pool takes new
	// buckets again.
	later := now.Add(2 * time.Hour)
	ml.mu.Lock()
	ml.ops = memGCEvery
	ml.mu.Unlock()
	if _, err := ml.reserve(later, []check{{ghostBucket("fresh2@nowhere.test"), l, true}}); err != nil {
		t.Errorf("after the window: %v", err)
	}
	if _, ok := ml.buckets[ghostBucket("fresh2@nowhere.test")]; !ok {
		t.Error("after the window: the unknown login has no bucket of its own")
	}
}
