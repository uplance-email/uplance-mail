package webmail

import (
	"net/http"
	"strconv"
	"sync"
	"time"

	"uplancemail/internal/httpapi"
)

// rateWindow counts events per key in fixed windows (e.g. 60 uploads per
// user per hour). In memory only: a restart forgets the counts, which is fine
// for abuse protection.
type rateWindow struct {
	limit  int
	window time.Duration

	mu      sync.Mutex
	buckets map[string]*rateBucket
	pruned  time.Time
}

type rateBucket struct {
	count int
	reset time.Time
}

func newRateWindow(limit int, window time.Duration) *rateWindow {
	return &rateWindow{limit: limit, window: window, buckets: map[string]*rateBucket{}}
}

// allow counts one event for key; it answers 0 if allowed, else how long
// until the window resets.
func (rw *rateWindow) allow(key string, now time.Time) time.Duration {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	if now.Sub(rw.pruned) > rw.window {
		for k, b := range rw.buckets {
			if !now.Before(b.reset) {
				delete(rw.buckets, k)
			}
		}
		rw.pruned = now
	}
	b := rw.buckets[key]
	if b == nil || !now.Before(b.reset) {
		b = &rateBucket{reset: now.Add(rw.window)}
		rw.buckets[key] = b
	}
	if b.count >= rw.limit {
		return b.reset.Sub(now)
	}
	b.count++
	return 0
}

func rateLimited(retry time.Duration, what string) error {
	return &httpapi.Error{Status: http.StatusTooManyRequests, Code: "rate_limited",
		Message: "Too many " + what + ", try again in " + strconv.Itoa(int(retry.Minutes())+1) + " min", RetryAfter: retry}
}

// inflight bounds concurrent heavy requests (draft saves, sends): each one
// stages up to MaxMessageBytes on disk and reads attachments, so a user may
// run only a few at once and the server a bounded number in total.
type inflight struct {
	maxUser, maxTotal int

	mu      sync.Mutex
	perUser map[int64]int
	total   int
}

func newInflight(maxUser, maxTotal int) *inflight {
	return &inflight{maxUser: maxUser, maxTotal: maxTotal, perUser: map[int64]int{}}
}

var errBusy = &httpapi.Error{Status: http.StatusTooManyRequests, Code: "busy",
	Message: "Another message is still being saved or sent; try again in a moment", RetryAfter: 2 * time.Second}

// acquire reserves a slot for userID; call the returned release when done.
func (l *inflight) acquire(userID int64) (release func(), err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.perUser[userID] >= l.maxUser || l.total >= l.maxTotal {
		return nil, errBusy
	}
	l.perUser[userID]++
	l.total++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.perUser[userID]--; l.perUser[userID] <= 0 {
				delete(l.perUser, userID)
			}
			l.total--
		})
	}, nil
}

// byteBudget bounds the bytes held in memory server-wide for one purpose
// (decrypted messages queued for spam training). A reservation is given
// back with its release func; one never released (its consumer is not
// running, an event was dropped) counts until ttl has passed, so a lost
// release cannot shrink the budget for good.
type byteBudget struct {
	max int64
	ttl time.Duration

	mu   sync.Mutex
	used int64
	live map[*byteReservation]struct{}
}

type byteReservation struct {
	n  int64
	at time.Time
}

func newByteBudget(max int64, ttl time.Duration) *byteBudget {
	return &byteBudget{max: max, ttl: ttl, live: map[*byteReservation]struct{}{}}
}

// reserve takes n bytes, or answers false when they would exceed the budget.
func (b *byteBudget) reserve(n int64, now time.Time) (release func(), ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for r := range b.live {
		if now.Sub(r.at) >= b.ttl {
			delete(b.live, r)
			b.used -= r.n
		}
	}
	if b.used+n > b.max {
		return nil, false
	}
	r := &byteReservation{n: n, at: now}
	b.live[r] = struct{}{}
	b.used += n
	var once sync.Once
	return func() {
		once.Do(func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			if _, ok := b.live[r]; ok {
				delete(b.live, r)
				b.used -= r.n
			}
		})
	}, true
}

// inUse reports the bytes currently reserved.
func (b *byteBudget) inUse() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}
