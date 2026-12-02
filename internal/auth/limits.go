package auth

import (
	"hash/fnv"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Rate limits and lockouts live in memory only. Their keys name client
// addresses, login names and account numbers, which must never reach the
// disk; losing them on a restart only gives a guesser a fresh window, which
// the per-client limits and the password hashing cost keep cheap to accept.
//
// memLimiter is a set of buckets of timestamped events. Each bucket keeps
// only what can still change a decision: events within the longest window a
// check on it named (memHorizon while none did, for Hit), and at most as many
// as its limit can count (keep: Max+1, or where the backoff stops growing).
// countLocked is O(keep). The number of buckets is capped so that floods of
// distinct keys cannot exhaust memory:
//
//   - A bucket whose limit is still in force is never forgotten (hold): one
//     of an account or an unknown login (perAccount) while it has an event
//     within its window, any other while it is locked (Max reached). A flood
//     must not reset the backoff of an account.
//   - The ghost buckets (unknown logins) are a pool of their own, capped at
//     memMaxGhosts, so a flood of unknown logins fills that pool and nothing
//     else; it is swept first. The others are capped at memMaxBuckets;
//     buckets of real accounts are few (a handful per account) and always
//     get one: their backoff never depends on how full the ghost pool is.
//   - While the ghost pool is full of held buckets, an unknown login without
//     a bucket of its own falls back to one of memSharedGhosts shared buckets
//     (picked by its keyed ghost name, so by the canonical login). Its events
//     carry a tag from the same name and only its own tag counts, so it backs
//     off after the same failures as an account. A shared bucket keeps its
//     newest memSharedKeep events; once it had to forget one still within a
//     check's window (saturated: a flood of other unknown logins), a login's
//     own count is no longer known, so every login in it backs off as if it
//     had reached the longest delay, from the newest event it may have lost
//     (countLocked). Forgetting must never let an unknown login back off
//     less than an account with the same failures (an existence oracle);
//     the price is that, during such a flood, unknown logins mapped to that
//     bucket wait the longest delay. Real accounts never share a bucket.
//   - Any other pool full of held buckets takes no new one: the attempt is
//     refused with RateLimitedError.
type memLimiter struct {
	mu      sync.Mutex
	buckets map[string]*memBucket
	hold    map[string]time.Time // bucket -> kept at least until then
	owner   map[int64]string     // event id -> bucket, for release
	seq     int64
	ops     int
	ghosts  int  // buckets in the ghost pool
	stuck   bool // the last sweep left a pool full: wait for the next one
}

type memBucket struct {
	evs    []memEvent    // oldest first
	window time.Duration // longest window a check named; 0 = memHorizon
	keep   int           // events kept at most; 0 = memMaxKeep
	// lost is the newest event (UnixNano) dropped by the keep cap while
	// still within the window: counts per tag newer than it are incomplete.
	lost int64
}

type memEvent struct {
	id  int64
	at  int64  // UnixNano
	tag uint32 // shared ghost buckets: whose event (0 elsewhere)
}

const (
	memHorizon    = 48 * time.Hour
	memMaxBuckets = 200_000 // every bucket but the ghost ones
	memMaxGhosts  = 100_000 // ghost buckets (unknown logins)
	memGCEvery    = 4096    // operations between two sweeps

	// memMaxKeep caps the events of a bucket no check has named a limit
	// for (Hit only; Allow names the window, not Max).
	memMaxKeep = 4096
	// memSharedGhosts shared buckets take the unknown logins while the
	// ghost pool is full, each keeping its newest memSharedKeep events.
	memSharedGhosts = 1024
	memSharedKeep   = 512
	sharedPrefix    = "auth:ghostshared:"

	// memFullRetry is the Retry-After of an attempt refused because its
	// pool is full of held buckets: within the range of accountDelay.
	memFullRetry = time.Minute
)

func (ml *memLimiter) init() {
	if ml.buckets == nil {
		ml.buckets = make(map[string]*memBucket)
		ml.hold = make(map[string]time.Time)
		ml.owner = make(map[int64]string)
	}
}

func isGhost(k string) bool { return strings.HasPrefix(k, "auth:ghost:") }

// sharedGhost is the shared bucket and the tag of ghost bucket k. k is
// already a keyed hash of the canonical login (ghostBucket).
func sharedGhost(k string) (string, uint32) {
	h := fnv.New64a()
	h.Write([]byte(k))
	v := h.Sum64()
	return sharedPrefix + strconv.FormatUint(v%memSharedGhosts, 10), uint32(v>>32) | 1
}

// keepFor is how many events of a bucket a check with limit l needs: Max+1
// for a hard limit; for a backoff, one more than the count from which
// accountDelay no longer grows.
func keepFor(l Limit, backoff bool) int {
	if !backoff {
		return max(l.Max, 0) + 1
	}
	soft := max(l.Max/10, 1)
	final := accountDelay(soft*21, l)
	n := soft
	for accountDelay(n, l) < final {
		n += soft
	}
	return n + 1
}

// overLocked reports whether a pool has no room left.
func (ml *memLimiter) overLocked() bool {
	return ml.ghosts >= memMaxGhosts || len(ml.buckets)-ml.ghosts >= memMaxBuckets
}

// countLocked returns the events of bucket newer than since and the newest
// one; tag != 0 counts only the events with that tag. O(keep). saturated
// reports that, with tag != 0, events newer than since were forgotten, so
// the tag's count may be short; last then includes the newest forgotten one.
func (ml *memLimiter) countLocked(bucket string, since time.Time, tag uint32) (n int, last time.Time, saturated bool) {
	b := ml.buckets[bucket]
	if b == nil {
		return 0, last, false
	}
	cut := since.UnixNano()
	var newest int64
	found := false
	for _, e := range b.evs {
		if tag != 0 && e.tag != tag {
			continue
		}
		if e.at > cut {
			n++
		}
		if !found || e.at > newest {
			newest, found = e.at, true
		}
	}
	if tag != 0 && b.lost > cut {
		saturated = true
		if !found || b.lost > newest {
			newest, found = b.lost, true
		}
	}
	if found {
		last = time.Unix(0, newest)
	}
	return n, last, saturated
}

// note records that a check with window w needing k events uses b.
func (b *memBucket) note(w time.Duration, k int) {
	b.window = max(b.window, w)
	b.keep = max(b.keep, k)
}

func (ml *memLimiter) addLocked(bucket string, at time.Time, tag uint32) int64 {
	ml.seq++
	b := ml.buckets[bucket]
	if b == nil {
		b = &memBucket{}
		ml.buckets[bucket] = b
		if isGhost(bucket) {
			ml.ghosts++
		}
	}
	b.evs = append(b.evs, memEvent{ml.seq, at.UnixNano(), tag})
	ml.owner[ml.seq] = bucket
	ml.trimLocked(b, bucket, at)
	return ml.seq
}

// trimLocked drops the events of b that can no longer change a decision:
// older than its window, and beyond its keep.
func (ml *memLimiter) trimLocked(b *memBucket, bucket string, now time.Time) {
	w := b.window
	if w <= 0 || w > memHorizon {
		w = memHorizon
	}
	keep := b.keep
	switch {
	case strings.HasPrefix(bucket, sharedPrefix):
		keep = memSharedKeep
	case keep <= 0:
		keep = memMaxKeep
	}
	cut := now.Add(-w).UnixNano()
	i := 0
	for i < len(b.evs) && (b.evs[i].at <= cut || len(b.evs)-i > keep) {
		if at := b.evs[i].at; at > cut && at > b.lost {
			b.lost = at
		}
		delete(ml.owner, b.evs[i].id)
		i++
	}
	if i > 0 {
		b.evs = append(b.evs[:0:0], b.evs[i:]...)
	}
}

// holdLocked keeps bucket at least until t.
func (ml *memLimiter) holdLocked(bucket string, t time.Time) {
	if t.After(ml.hold[bucket]) {
		ml.hold[bucket] = t
	}
}

// dropLocked forgets bucket with its events.
func (ml *memLimiter) dropLocked(bucket string) {
	b, ok := ml.buckets[bucket]
	if !ok {
		return
	}
	for _, e := range b.evs {
		delete(ml.owner, e.id)
	}
	delete(ml.buckets, bucket)
	delete(ml.hold, bucket)
	if isGhost(bucket) {
		ml.ghosts--
	}
}

// gcLocked drops events past their bucket's window and expired holds, then
// whole buckets that are not held while a pool is too full, the ghost pool
// first. A sweep that leaves a pool full (everything in it held) is not
// repeated before the next regular one.
func (ml *memLimiter) gcLocked(now time.Time) {
	ml.ops++
	if ml.ops < memGCEvery && (ml.stuck || !ml.overLocked()) {
		return
	}
	ml.ops = 0
	for k, b := range ml.buckets {
		if h, ok := ml.hold[k]; ok && !h.After(now) {
			delete(ml.hold, k)
		}
		ml.trimLocked(b, k, now)
		if len(b.evs) == 0 {
			ml.dropLocked(k)
		}
	}
	ml.evictLocked(now, true, memMaxGhosts)
	ml.evictLocked(now, false, memMaxBuckets)
	ml.stuck = ml.overLocked()
}

// evictLocked forgets buckets that are not held from the ghost pool (ghost)
// or from the other one, the quietest first, until that pool is down to
// three quarters of max. In the other pool the buckets of accounts go last:
// there are few of them, and they are not held only once nothing in them
// counts any more.
func (ml *memLimiter) evictLocked(now time.Time, ghost bool, max int) {
	size := func() int {
		if ghost {
			return ml.ghosts
		}
		return len(ml.buckets) - ml.ghosts
	}
	for _, idle := range []time.Duration{time.Hour, 15 * time.Minute, 0, -1} {
		if size() <= max*3/4 {
			return
		}
		for k, b := range ml.buckets {
			if isGhost(k) != ghost {
				continue
			}
			if _, held := ml.hold[k]; held {
				continue
			}
			if idle >= 0 && perAccount(k) && !ghost {
				continue
			}
			if idle <= 0 || len(b.evs) == 0 || b.evs[len(b.evs)-1].at <= now.Add(-idle).UnixNano() {
				ml.dropLocked(k)
				if idle <= 0 && size() <= max/2 {
					return
				}
			}
		}
	}
}

// perAccount reports whether bucket k limits attempts on one account. The
// ghost buckets (unknown logins, own or shared) count as accounts: they are
// held as long.
func perAccount(k string) bool {
	for _, p := range []string{"auth:account:", "auth:ghost:", sharedPrefix, "auth:mfa:user:", "auth:mfa:userday:", "auth:reauth:", "accounts:password:"} {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

// reserve checks every bucket and, if all allow another attempt, records one
// event in each (atomically, before the attempt is evaluated, so parallel
// guesses cannot overshoot a limit). The ids take the attempt back (release).
func (ml *memLimiter) reserve(now time.Time, checks []check) ([]int64, error) {
	n := len(checks)
	for i := range n {
		if shared, l, ok := onionShared(checks[i].bucket, checks[i].l); ok {
			if len(checks) == n {
				checks = append(make([]check, 0, 2*n), checks...) // never the caller's array
			}
			checks = append(checks, check{shared, l, checks[i].backoff})
		}
	}
	ml.mu.Lock()
	defer ml.mu.Unlock()
	ml.init()
	ml.gcLocked(now)
	type target struct {
		bucket string
		tag    uint32
	}
	targets := make([]target, len(checks))
	for i, c := range checks {
		t := target{bucket: c.bucket}
		if _, ok := ml.buckets[c.bucket]; !ok {
			// A new bucket needs room in its pool. An unknown login finds
			// it in a shared bucket while the ghost pool is full; an
			// account (perAccount) always gets one.
			switch {
			case isGhost(c.bucket):
				if ml.ghosts >= memMaxGhosts {
					t.bucket, t.tag = sharedGhost(c.bucket)
				}
			case !perAccount(c.bucket):
				if len(ml.buckets)-ml.ghosts >= memMaxBuckets {
					return nil, &RateLimitedError{RetryAfter: memFullRetry}
				}
			}
		}
		targets[i] = t
		n, last, saturated := ml.countLocked(t.bucket, now.Add(-c.l.Window), t.tag)
		if saturated {
			// The own count is unknown: assume the most that matters.
			n = max(n, keepFor(c.l, c.backoff))
		}
		if !c.backoff {
			if n >= c.l.Max {
				return nil, &RateLimitedError{RetryAfter: c.l.Window}
			}
			continue
		}
		if d := accountDelay(n, c.l); d > 0 {
			if wait := last.Add(d).Sub(now); wait > 0 {
				return nil, &RateLimitedError{RetryAfter: wait}
			}
		}
	}
	ids := make([]int64, 0, len(checks))
	for i, c := range checks {
		t := targets[i]
		b := ml.buckets[t.bucket]
		if b == nil {
			b = &memBucket{}
			ml.buckets[t.bucket] = b
			if isGhost(t.bucket) {
				ml.ghosts++
			}
		}
		b.note(c.l.Window, keepFor(c.l, c.backoff))
		ids = append(ids, ml.addLocked(t.bucket, now, t.tag))
		// Held while the limit is in force: every event of an account (or
		// of an unknown login) counts toward its limit within the window;
		// any other bucket matters once it is locked.
		if c.backoff || perAccount(t.bucket) {
			ml.holdLocked(t.bucket, now.Add(c.l.Window))
		} else if n, _, _ := ml.countLocked(t.bucket, now.Add(-c.l.Window), 0); n >= c.l.Max {
			ml.holdLocked(t.bucket, now.Add(c.l.Window))
		}
	}
	return ids, nil
}

// release takes reserved events back.
func (ml *memLimiter) release(ids []int64) {
	ml.mu.Lock()
	defer ml.mu.Unlock()
	for _, id := range ids {
		k, ok := ml.owner[id]
		if !ok {
			continue
		}
		delete(ml.owner, id)
		b := ml.buckets[k]
		if b == nil {
			continue
		}
		for j := range b.evs {
			if b.evs[j].id == id {
				b.evs = append(b.evs[:j:j], b.evs[j+1:]...)
				break
			}
		}
		if len(b.evs) == 0 {
			ml.dropLocked(k)
		}
	}
}

// count returns the number of events of bucket within window.
func (ml *memLimiter) count(bucket string, window time.Duration, now time.Time) int {
	ml.mu.Lock()
	defer ml.mu.Unlock()
	if b := ml.buckets[bucket]; b != nil {
		b.note(window, 0) // Allow: older events no longer count
	}
	n, _, _ := ml.countLocked(bucket, now.Add(-window), 0)
	return n
}

// hit records one event.
func (ml *memLimiter) hit(bucket string, now time.Time) {
	ml.mu.Lock()
	defer ml.mu.Unlock()
	ml.init()
	ml.gcLocked(now)
	ml.addLocked(bucket, now, 0)
}

// clear empties a bucket.
func (ml *memLimiter) clear(bucket string) {
	ml.mu.Lock()
	defer ml.mu.Unlock()
	ml.dropLocked(bucket)
}

// take records one event for key unless l.Max events already happened within
// l.Window. undo takes the event back (the attempt was not a failure).
func (ml *memLimiter) take(key string, l Limit, now time.Time) (undo func(), ok bool) {
	ids, err := ml.reserve(now, []check{{key, l, false}})
	if err != nil {
		return nil, false
	}
	return func() { ml.release(ids) }, true
}

// ---------------------------------------------------------------- known clients

// knownClients remembers, in memory, which clients (ClientKey) recently
// signed in to which account: failed logins from them do not count against
// the per-account bucket, so strangers cannot lock the owner out of their
// own devices. Forgotten on restart, after knownClientTTL, and by
// ResetPassword.
type knownClients struct {
	mu sync.Mutex
	m  map[knownKey]time.Time
}

type knownKey struct {
	user   int64
	client string
}

const maxKnownClients = 200_000

func (k *knownClients) at(user int64, client string) time.Time {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.m[knownKey{user, client}]
}

func (k *knownClients) touch(user int64, client string, now time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.m == nil {
		k.m = make(map[knownKey]time.Time)
	}
	if len(k.m) >= maxKnownClients {
		for key, t := range k.m {
			if now.Sub(t) >= knownClientTTL {
				delete(k.m, key)
			}
		}
		for key := range k.m { // still full: forget arbitrary entries
			if len(k.m) < maxKnownClients*3/4 {
				break
			}
			delete(k.m, key)
		}
	}
	k.m[knownKey{user, client}] = now
}

func (k *knownClients) forgetUser(user int64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for key := range k.m {
		if key.user == user {
			delete(k.m, key)
		}
	}
}
