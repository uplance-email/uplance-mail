package auth

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

// A ghost pool full of held buckets (100k distinct unknown logins, about one
// IPv6 /48 of clients) used to refuse every real account without a bucket
// for about an hour (verification audit v3, N6). The backoff of a real
// account never depends on the ghost pool.
func TestGhostPoolNeverLocksOutAccounts(t *testing.T) {
	var ml memLimiter
	now := time.Now()
	l := Limit{Max: 200, Window: time.Hour}
	for i := range memMaxGhosts + 10 {
		ml.reserve(now, []check{{ghostBucket(fmt.Sprint("x", i, "@nowhere.test")), l, true}})
	}
	for u := int64(1); u <= 1000; u++ {
		if _, err := ml.reserve(now.Add(10*time.Minute), []check{{accountBucket(u), l, true}}); err != nil {
			t.Fatalf("account %d refused while the ghost pool is full: %v", u, err)
		}
	}
	// New unknown logins still get in, through the shared buckets, which
	// stay few and small.
	for i := range 20_000 {
		if _, err := ml.reserve(now.Add(11*time.Minute), []check{{ghostBucket(fmt.Sprint("y", i, "@nowhere.test")), l, true}}); err != nil {
			t.Fatalf("unknown login %d refused: %v", i, err)
		}
	}
	shared, events := 0, 0
	for k := range ml.buckets {
		if strings.HasPrefix(k, "auth:ghostshared:") {
			shared++
			n := ml.count(k, time.Hour, now.Add(11*time.Minute))
			events += n
			if n > 512 {
				t.Fatalf("shared bucket %s keeps %d events", k, n)
			}
		}
	}
	if shared == 0 || shared > 1024 {
		t.Errorf("%d shared buckets", shared)
	}
	if events < 20_000 {
		t.Errorf("%d events in the shared buckets, want all 20000 (and the 10 over the pool)", events)
	}
}

// Events used to be kept for 48 hours whatever the window: about 9,600 per
// hammered client bucket, all scanned by every check under the global mutex
// (verification audit v3, N7). A bucket keeps only what can still change a
// decision.
func TestEventsPerBucketBounded(t *testing.T) {
	for _, tc := range []struct {
		name    string
		bucket  string
		l       Limit
		backoff bool
		most    int
	}{
		{"backoff", ghostBucket("hammer@nowhere.test"), Limit{Max: 200, Window: time.Hour}, true, 201},
		{"client", "auth:client:192.0.2.1", Limit{Max: 50, Window: 15 * time.Minute}, false, 51},
		{"short window", "auth:client:192.0.2.2", Limit{Max: 5000, Window: time.Minute}, false, 61},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ml memLimiter
			now := time.Now()
			peak := 0
			for t0 := now; t0.Before(now.Add(48 * time.Hour)); t0 = t0.Add(time.Second) {
				ml.reserve(t0, []check{{tc.bucket, tc.l, tc.backoff}})
				peak = max(peak, len(ml.owner))
			}
			if peak > tc.most {
				t.Errorf("%d events kept for one bucket, want at most %d", peak, tc.most)
			}
		})
	}
}

// Trimming never changes a decision: the limiter answers exactly like one
// that keeps every event, for hard limits and for the backoff.
func TestTrimmedLimiterDecidesAlike(t *testing.T) {
	type ev struct{ at time.Time }
	for _, tc := range []struct {
		l       Limit
		backoff bool
	}{
		{Limit{Max: 5, Window: time.Minute}, false},
		{Limit{Max: 50, Window: 15 * time.Minute}, false},
		{Limit{Max: 30, Window: time.Hour}, true},
		{Limit{Max: 200, Window: time.Hour}, true},
	} {
		var ml memLimiter
		var all []ev
		rng := rand.New(rand.NewPCG(1, uint64(tc.l.Max)))
		now := time.Now()
		for i := range 20_000 {
			now = now.Add(time.Duration(rng.IntN(4000)) * time.Millisecond)
			n := 0
			var last time.Time
			for _, e := range all {
				if e.at.After(now.Add(-tc.l.Window)) {
					n++
				}
				if e.at.After(last) {
					last = e.at
				}
			}
			want := true
			if !tc.backoff {
				want = n < tc.l.Max
			} else if d := accountDelay(n, tc.l); d > 0 && last.Add(d).Sub(now) > 0 {
				want = false
			}
			_, err := ml.reserve(now, []check{{"auth:account:1", tc.l, tc.backoff}})
			if got := err == nil; got != want {
				t.Fatalf("%+v backoff=%v, attempt %d: allowed=%v, want %v (%d events in the window)", tc.l, tc.backoff, i, got, want, n)
			}
			if err == nil {
				all = append(all, ev{now})
			} else if rl := (*RateLimitedError)(nil); !errors.As(err, &rl) {
				t.Fatal(err)
			}
		}
	}
}
