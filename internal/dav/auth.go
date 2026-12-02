package dav

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"uplancemail/internal/auth"
	"uplancemail/internal/crypt"
	"uplancemail/internal/keyring"
	"uplancemail/internal/store"
)

// credCache remembers recent successful Basic logins so that a sync of
// hundreds of requests does not hash the password every time. Keys are a
// hash of login and password; nothing reversible is kept. An entry also
// holds the keyring the login unlocked (RAM only, like an IMAP connection
// holds it), dropped with the entry when it expires or the auth epoch moves.
type credCache struct {
	ttl time.Duration
	mu  sync.Mutex
	m   map[[32]byte]credEntry
}

type credEntry struct {
	userID  int64
	epoch   int64
	kr      *crypt.Keyring // nil: the account has no key, or this secret opens none
	noSlot  bool           // the account has keys this secret opens none of
	expires time.Time
}

const maxCredEntries = 10000

func newCredCache(ttl time.Duration) *credCache {
	return &credCache{ttl: ttl, m: make(map[[32]byte]credEntry)}
}

func credKey(login, password string) [32]byte {
	return sha256.Sum256([]byte("dav\x00" + strings.ToLower(login) + "\x00" + password))
}

func (c *credCache) get(k [32]byte, now time.Time) (credEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[k]
	if ok && now.After(e.expires) {
		delete(c.m, k)
		ok = false
	}
	return e, ok
}

func (c *credCache) put(k [32]byte, e credEntry, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= maxCredEntries {
		c.sweepLocked(now)
		if len(c.m) >= maxCredEntries {
			clear(c.m)
		}
	}
	e.expires = now.Add(c.ttl)
	c.m[k] = e
}

func (c *credCache) drop(k [32]byte) {
	c.mu.Lock()
	delete(c.m, k)
	c.mu.Unlock()
}

func (c *credCache) sweep(now time.Time) {
	c.mu.Lock()
	c.sweepLocked(now)
	c.mu.Unlock()
}

func (c *credCache) sweepLocked(now time.Time) {
	for k, e := range c.m {
		if now.After(e.expires) {
			delete(c.m, k)
		}
	}
}

// rateLimiter is a fixed-window request counter per user.
type rateLimiter struct {
	max    int
	window time.Duration
	mu     sync.Mutex
	start  time.Time
	counts map[int64]int
}

func newRateLimiter(max int, window time.Duration) *rateLimiter {
	return &rateLimiter{max: max, window: window, counts: make(map[int64]int)}
}

// allow counts a request; it reports false and the time left in the window
// when the user is over the limit.
func (l *rateLimiter) allow(userID int64, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.start) >= l.window {
		l.start = now
		clear(l.counts)
	}
	l.counts[userID]++
	if l.counts[userID] > l.max {
		return false, l.window - now.Sub(l.start)
	}
	return true, 0
}

// maxInFlight is how many requests one user may have in progress. A
// request holds its body and its answer in memory until the client has
// read it, so without a bound a client that reads slowly could park
// thousands of them.
const maxInFlight = 8

// inFlight counts the requests in progress per user.
type inFlight struct {
	max int
	mu  sync.Mutex
	n   map[int64]int
}

func (f *inFlight) enter(userID int64) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.n[userID] >= f.max {
		return false
	}
	f.n[userID]++
	return true
}

func (f *inFlight) leave(userID int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.n[userID]--; f.n[userID] <= 0 {
		delete(f.n, userID)
	}
}

const realm = `Basic realm="Uplance Mail", charset="UTF-8"`

// secure reports whether the request reached us over TLS (directly or at the
// reverse proxy). A client that forges X-Forwarded-Proto only exposes its
// own credentials.
func (m *module) secure(r *http.Request) bool {
	if !m.lim.requireTLS || r.TLS != nil {
		return true
	}
	proto, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ",")
	return strings.EqualFold(strings.TrimSpace(proto), "https")
}

var (
	errNoCredentials = errors.New("dav: authentication required")
	// errNoSlot: the secret is right, but opens none of the account's keys.
	errNoSlot = errors.New("dav: this app password does not unlock the account's keys")
)

// noSlotMessage answers errNoSlot (the text IMAP gives).
const noSlotMessage = "This app password was created before encryption was turned on. Create a new app password."

// authenticate checks the Basic credentials of a DAV request and unlocks
// the account's keys with them, as an IMAP login does (keyring.Protocol):
// the keyring opens sealed contacts and calendars for this request.
func (m *module) authenticate(r *http.Request) (*store.User, *crypt.Keyring, error) {
	login, password, ok := r.BasicAuth()
	if !ok || login == "" || password == "" {
		return nil, nil, errNoCredentials
	}
	ctx := r.Context()
	now := m.now()
	key := credKey(login, password)
	if e, ok := m.creds.get(key, now); ok {
		epoch, active, err := m.st.AuthState(ctx, e.userID)
		// A login without a key slot was cached while sealing was off; once
		// it is on, it is checked again (and refused) at once.
		if err == nil && active && epoch == e.epoch && !(e.noSlot && m.sealOn(ctx)) {
			u, err := m.st.UserByID(ctx, e.userID)
			return u, e.kr, err
		}
		m.creds.drop(key)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, nil, err
		}
	}
	u, err := m.a.Auth.AuthenticateProtocol(ctx, "dav", login, password, m.a.API.ClientIP(r))
	if err != nil {
		return nil, nil, err
	}
	kr, err := m.a.Keys.Protocol(ctx, u, password)
	noSlot := errors.Is(err, keyring.ErrNoSlot)
	if noSlot {
		// Keys exist, but this secret opens none of them (an app password
		// made before encryption was turned on). While sealing is off the
		// login still works; sealed data stays hidden from it.
		if m.sealOn(ctx) {
			return nil, nil, errNoSlot
		}
		kr = nil
	} else if err != nil {
		return nil, nil, err
	}
	m.creds.put(key, credEntry{userID: u.ID, epoch: u.AuthEpoch, kr: kr, noSlot: noSlot}, now)
	return u, kr, nil
}

// failAuth answers a request without valid credentials.
func (m *module) failAuth(w http.ResponseWriter, err error) {
	var rl *auth.RateLimitedError
	if errors.As(err, &rl) {
		w.Header().Set("Retry-After", retryAfter(rl.RetryAfter))
		errStatus(http.StatusTooManyRequests, "Too many failed logins, try again later").write(w)
		return
	}
	if errors.Is(err, errNoSlot) {
		w.Header().Set("WWW-Authenticate", realm)
		errStatus(http.StatusUnauthorized, noSlotMessage).write(w)
		return
	}
	if errors.Is(err, auth.ErrAppPasswordRequired) {
		// The right account password of a 2FA account: say what to do instead
		// (wraps ErrInvalidCredentials, so it must come first).
		w.Header().Set("WWW-Authenticate", realm)
		errStatus(http.StatusUnauthorized, auth.AppPasswordRequiredMessage).write(w)
		return
	}
	// Every other failure gets the same text, v2 accounts included.
	if errors.Is(err, errNoCredentials) || errors.Is(err, auth.ErrInvalidCredentials) {
		w.Header().Set("WWW-Authenticate", realm)
		errStatus(http.StatusUnauthorized, "Sign in with your email address and password or an app password").write(w)
		return
	}
	if errors.Is(err, context.Canceled) {
		return
	}
	m.log.Warn("dav authentication", "err", err)
	errStatus(http.StatusServiceUnavailable, "Try again later").write(w)
}

func retryAfter(d time.Duration) string {
	s := int(d.Round(time.Second) / time.Second)
	if s < 1 {
		s = 1
	}
	return itoa(int64(s))
}
