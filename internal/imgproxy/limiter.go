package imgproxy

import (
	"sync"
	"time"
)

// limiter is the per-user token bucket plus a cap on fetches in flight. It
// lives in RAM; full, idle buckets are dropped once a minute.
type limiter struct {
	rate, burst float64
	maxActive   int
	now         func() time.Time

	mu        sync.Mutex
	users     map[int64]*bucket
	lastPrune time.Time
}

type bucket struct {
	tokens float64
	at     time.Time
	active int
}

func newLimiter(rate float64, burst, maxActive int) *limiter {
	return &limiter{rate: rate, burst: float64(burst), maxActive: maxActive, now: time.Now, users: map[int64]*bucket{}}
}

// bucketLocked returns uid's bucket refilled up to now.
func (l *limiter) bucketLocked(uid int64, now time.Time) *bucket {
	b := l.users[uid]
	if b == nil {
		b = &bucket{tokens: l.burst, at: now}
		l.users[uid] = b
	}
	b.tokens = min(l.burst, b.tokens+now.Sub(b.at).Seconds()*l.rate)
	b.at = now
	return b
}

// allow takes one token from uid's bucket.
func (l *limiter) allow(uid int64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if now.Sub(l.lastPrune) >= time.Minute {
		l.lastPrune = now
		for id, b := range l.users {
			if b.active == 0 && b.tokens+now.Sub(b.at).Seconds()*l.rate >= l.burst {
				delete(l.users, id)
			}
		}
	}
	b := l.bucketLocked(uid, now)
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// acquire counts one fetch in flight for uid; false when uid has maxActive.
func (l *limiter) acquire(uid int64) (release func(), ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.bucketLocked(uid, l.now())
	if b.active >= l.maxActive {
		return nil, false
	}
	b.active++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			b.active--
			l.mu.Unlock()
		})
	}, true
}
