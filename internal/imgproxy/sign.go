package imgproxy

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// Signed URLs. Mail HTML is shown in a sandboxed frame without
// allow-same-origin: its image requests are cross-site and carry no session
// cookie. So the reader's images are linked with a signature instead:
//
//	/api/proxy/image?u=<url>&uid=<user id>&e=<unix expiry>&s=<sig>
//	sig = base64url(HMAC-SHA256(key, "uplance-imgproxy/v1|" + uid + "|" + e + "|" + u))
//
// A link lives at most MaxTTL. The key is 32 random bytes in the setting
// SettingSignKey (hex), made on first use and kept in RAM after that. A link
// is honoured only while its user is active: a suspended or deleted user's
// links stop working within activeTTL (the answer is cached that long).

// SettingSignKey is the settings key of the signing key.
const SettingSignKey = "imgproxy.sign_key"

// Lifetimes of signed links.
const (
	MaxTTL     = 24 * time.Hour
	DefaultTTL = 12 * time.Hour
)

const signContext = "uplance-imgproxy/v1|"

// activeTTL is how long Verify trusts a looked-up user status; at most
// maxActiveCache users are remembered.
const (
	activeTTL      = 30 * time.Second
	maxActiveCache = 10000
)

var errSignature = &httpapi.Error{Status: http.StatusForbidden, Code: "bad_signature", Message: "Invalid or expired image link"}

// Signer signs and checks image proxy links of one server (one store).
type Signer struct {
	load func(context.Context) ([]byte, error)
	// active reports whether uid is an active user; nil refuses every link.
	active func(ctx context.Context, uid int64) (bool, error)
	now    func() time.Time
	key    atomic.Pointer[[]byte]
	mu     sync.Mutex // one key load at a time

	cacheMu sync.Mutex
	cache   map[int64]activeEntry
}

type activeEntry struct {
	ok bool
	at time.Time
}

var signers sync.Map // *store.Store -> *Signer

// For returns the signer of the server whose state is st. The key lives in
// st, so every module (and every test server) finds the same one there.
func For(st *store.Store) *Signer {
	if s, ok := signers.Load(st); ok {
		return s.(*Signer)
	}
	n := newSigner(func(ctx context.Context) ([]byte, error) { return loadKey(ctx, st) })
	n.active = func(ctx context.Context, uid int64) (bool, error) {
		u, err := st.UserByID(ctx, uid)
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return u.Status == store.UserActive, nil
	}
	s, _ := signers.LoadOrStore(st, n)
	return s.(*Signer)
}

func newSigner(load func(context.Context) ([]byte, error)) *Signer {
	return &Signer{load: load, now: time.Now, cache: map[int64]activeEntry{}}
}

// isActive is active through a cache of activeTTL.
func (s *Signer) isActive(ctx context.Context, uid int64) (bool, error) {
	if s.active == nil {
		return false, nil
	}
	now := s.now()
	s.cacheMu.Lock()
	e, hit := s.cache[uid]
	s.cacheMu.Unlock()
	if hit && now.Sub(e.at) < activeTTL && !now.Before(e.at) {
		return e.ok, nil
	}
	ok, err := s.active(ctx, uid)
	if err != nil {
		return false, err
	}
	s.cacheMu.Lock()
	if len(s.cache) >= maxActiveCache {
		for id, old := range s.cache {
			if now.Sub(old.at) >= activeTTL || now.Before(old.at) {
				delete(s.cache, id)
			}
		}
		if len(s.cache) >= maxActiveCache {
			clear(s.cache)
		}
	}
	s.cache[uid] = activeEntry{ok: ok, at: now}
	s.cacheMu.Unlock()
	return ok, nil
}

// loadKey reads the key, making it on first use. Two servers that race both
// read the one that was stored first.
func loadKey(ctx context.Context, st *store.Store) ([]byte, error) {
	v, ok, err := st.GetSetting(ctx, SettingSignKey)
	if err != nil {
		return nil, err
	}
	if !ok {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		if err := st.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT (key) DO NOTHING`,
				SettingSignKey, hex.EncodeToString(raw), tx.Now())
			return err
		}); err != nil {
			return nil, err
		}
		if v, ok, err = st.GetSetting(ctx, SettingSignKey); err != nil || !ok {
			return nil, errors.Join(err, errors.New("imgproxy: signing key not stored"))
		}
	}
	b, err := hex.DecodeString(v)
	if err != nil || len(b) < 32 {
		return nil, errors.New("imgproxy: signing key unreadable")
	}
	return b, nil
}

func (s *Signer) keyBytes(ctx context.Context) ([]byte, error) {
	if k := s.key.Load(); k != nil {
		return *k, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if k := s.key.Load(); k != nil {
		return *k, nil
	}
	k, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	s.key.Store(&k)
	return k, nil
}

func mac(key []byte, uid, exp, u string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(signContext + uid + "|" + exp + "|" + u))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// Sign returns the relative proxy URL of the image u for user uid, valid for
// ttl (at most MaxTTL; 0 or less means DefaultTTL).
func (s *Signer) Sign(ctx context.Context, uid int64, u string, ttl time.Duration) (string, error) {
	key, err := s.keyBytes(ctx)
	if err != nil {
		return "", err
	}
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	ttl = min(ttl, MaxTTL)
	id := strconv.FormatInt(uid, 10)
	exp := strconv.FormatInt(s.now().Add(ttl).Unix(), 10)
	return "/api/proxy/image?u=" + url.QueryEscape(u) + "&uid=" + id + "&e=" + exp + "&s=" + mac(key, id, exp, u), nil
}

// Verify checks the signature of a signed link's query and that its user is
// still active, and returns that user.
func (s *Signer) Verify(ctx context.Context, q url.Values) (int64, error) {
	id, exp, sig, u := q.Get("uid"), q.Get("e"), q.Get("s"), q.Get("u")
	uid, err := strconv.ParseInt(id, 10, 64)
	if err != nil || uid <= 0 || strconv.FormatInt(uid, 10) != id {
		return 0, errSignature
	}
	e, err := strconv.ParseInt(exp, 10, 64)
	if err != nil || strconv.FormatInt(e, 10) != exp {
		return 0, errSignature
	}
	now := s.now()
	if !now.Before(time.Unix(e, 0)) || time.Unix(e, 0).After(now.Add(MaxTTL+time.Minute)) {
		return 0, errSignature
	}
	key, err := s.keyBytes(ctx)
	if err != nil {
		return 0, err
	}
	if !hmac.Equal([]byte(sig), []byte(mac(key, id, exp, u))) {
		return 0, errSignature
	}
	ok, err := s.isActive(ctx, uid)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, errSignature
	}
	return uid, nil
}
