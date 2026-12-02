package keylookup

import (
	"sync"
	"time"
)

// rateWindow counts events per key in fixed windows. In memory only.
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

// allow counts one event for key; 0 if allowed, else the time until the
// window resets.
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
