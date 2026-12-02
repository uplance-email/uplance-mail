package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// spelling is the i-th way of writing addr that the account lookup reads as
// the same login: a trailing dot on the domain, full-width letters (IDNA maps
// them to ASCII) and upper case.
func spelling(addr string, i int) string {
	at := len(addr) - len("example.org")
	dom := []rune("example.org")
	for b := 0; b < 6; b++ {
		if (i>>(b+1))&1 == 1 {
			dom[b] = dom[b] - 'a' + 'ａ'
		}
	}
	s := addr[:at] + string(dom)
	if i%2 == 1 {
		s += "."
	}
	if i%3 == 2 {
		s = " " + strings.ToUpper(s[:1]) + s[1:] + " "
	}
	return s
}

// Prelogin answers every spelling of an unknown login the same, as it does
// for an account (the lookup reads them all as one login). Before, the fake
// salt was an HMAC of the login only trimmed and lowercased, so
// "x@example.org" and "x@example.org." gave one salt for an account and two
// for an unknown login (re-audit M1).
func TestPreloginSpellingsAnswerAlike(t *testing.T) {
	svc, _, _ := setup(t)
	ctx := context.Background()
	for _, local := range []string{"alice", "nobody"} {
		base, err := svc.Prelogin(ctx, local+"@example.org", "198.51.100.7", "")
		if err != nil {
			t.Fatal(err)
		}
		for i := 1; i < 40; i++ {
			login := spelling(local+"@example.org", i)
			got, err := svc.Prelogin(ctx, login, "198.51.100.7", "")
			if err != nil {
				t.Fatal(err)
			}
			if string(got.Salt) != string(base.Salt) || got.KDF != base.KDF || got.Version != base.Version {
				t.Fatalf("%s: answer differs from %s@example.org", login, local)
			}
		}
	}
}

// Rotating the spelling of a login (and the client address) gets around
// neither the backoff of an account nor that of an unknown login: both
// answer "slow down" at the same attempts (re-audit M2). The ghost bucket
// used to be keyed by the login only trimmed and lowercased.
func TestGhostBackoffSpellingsAlike(t *testing.T) {
	svc, _, _ := setup(t)
	ctx := context.Background()
	probe := func(local string) []int {
		var limited []int
		for i := 0; i < 30; i++ {
			login := spelling(local+"@example.org", i)
			_, _, _, err := svc.Login(ctx, login, "wrong", Client{IP: fmt.Sprintf("192.0.2.%d", i/5+1)})
			var r *RateLimitedError
			if errors.As(err, &r) {
				limited = append(limited, i)
			} else if !errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("%s: %v", login, err)
			}
		}
		return limited
	}
	e, u := probe("alice"), probe("nobody")
	if len(e) == 0 {
		t.Fatal("the account was never limited: the test proves nothing")
	}
	if fmt.Sprint(e) != fmt.Sprint(u) {
		t.Errorf("429 at %v for the account, at %v for the unknown login", e, u)
	}
}

// A flood of cheap keys evicts the ghost bucket of an unknown login no
// sooner than the bucket of an account (re-audit M2).
func TestFloodKeepsGhostBuckets(t *testing.T) {
	var ml memLimiter
	now := time.Now()
	l := Limit{Max: 5, Window: time.Hour}
	var ghosts []string
	for i := range 50 {
		ghosts = append(ghosts, ghostBucket(fmt.Sprintf("nobody%d@example.org", i)))
	}
	for range 3 {
		ml.take(accountBucket(1), l, now)
		for _, g := range ghosts {
			ml.take(g, l, now)
		}
	}
	for i := range memMaxBuckets + 10 {
		ml.take(fmt.Sprint("passkey-begin:2001:db8:", i, "::/64"), l, now.Add(time.Minute))
	}
	if a := ml.count(accountBucket(1), time.Hour, now.Add(time.Minute)); a != 3 {
		t.Errorf("account bucket after the flood: %d events, want 3", a)
	}
	for _, g := range ghosts {
		if n := ml.count(g, time.Hour, now.Add(time.Minute)); n != 3 {
			t.Fatalf("ghost bucket after the flood: %d events, want 3", n)
		}
	}
}
