package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"slices"
	"strings"
	"time"

	"uplancemail/internal/crypt"
	"uplancemail/internal/store"
)

// Prelogin (docs/E2EE.md, sign-in v2): before signing in, the browser asks
// how to derive its keys. Unknown logins get an answer of the same shape
// with a salt that is stable per login (an HMAC under a server secret), so
// the answer does not tell which accounts exist. The version is always 2,
// with the account's real auth salt also for an account still on v1, so the
// answer does not tell v1 from v2 either. A v1 account that then gets an
// auth key alone answers ErrPasswordRequired (behind the login limits), and
// the browser signs in once more with the password and the auth key.
//
// The KDF of an unknown login is not simply the instance default: once the
// default is raised, accounts made before keep their stored parameters, and
// "old parameters" would mean "this account exists". Unknown logins get one
// of the parameter sets accounts actually answer with, picked per login
// under the same secret and weighted by how many accounts answer it, so a
// given answer is as likely for a made-up login as for a real one. Upgrading
// stored parameters at sign-in is not possible server-side: the browser
// derives the master key, and a new KDF means new key material (a password
// change does it).

// SettingPreloginSecret holds the server secret of the fake answers (hex,
// made once).
const SettingPreloginSecret = "auth.prelogin_secret"

// PreloginInfo is the answer: Version (always 2 now; 1 was the answer for
// an account still on v1), the salt and the KDF (crypt.KDF JSON) of the
// master key.
type PreloginInfo struct {
	Version int
	Salt    []byte
	KDF     string
}

// PreloginLimit bounds prelogin requests per client (in memory).
var PreloginLimit = Limit{Max: 120, Window: 15 * time.Minute}

// Prelogin answers for a web login identifier. defaultKDF is the KDF of new
// v2 credentials (the keyring's password KDF). ErrEmailLoginDisabled as for
// Login; *RateLimitedError when the client asks too often.
func (s *Service) Prelogin(ctx context.Context, login, ip, defaultKDF string) (*PreloginInfo, error) {
	if _, ok := s.Take("auth:prelogin:"+ClientKey(ip), PreloginLimit); !ok {
		return nil, &RateLimitedError{RetryAfter: PreloginLimit.Window}
	}
	def := normalKDF(defaultKDF)
	u, err := s.ResolveLogin(ctx, login, true)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return s.fakePrelogin(ctx, login, def)
	case err != nil:
		return nil, err
	}
	if len(u.AuthSalt) == 0 {
		// Every account has one (migration 0006, CreateUser); stay safe anyway.
		return s.fakePrelogin(ctx, login, def)
	}
	return &PreloginInfo{Version: 2, Salt: u.AuthSalt, KDF: answeredKDF(u.AuthVersion, u.AuthKDF, def)}, nil
}

// answeredKDF is the KDF prelogin answers for an account: its stored one on
// v2, else the default (v1 switches with the default, docs/E2EE.md). def is
// already normalised.
func answeredKDF(version int, stored, def string) string {
	if version >= 2 && stored != "" {
		return normalKDF(stored)
	}
	return def
}

func (s *Service) fakePrelogin(ctx context.Context, login, def string) (*PreloginInfo, error) {
	secret, err := s.preloginSecret(ctx)
	if err != nil {
		return nil, err
	}
	mix, err := s.kdfsInUse(ctx, def)
	if err != nil {
		return nil, err
	}
	login = s.foldLogin(login)
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("uplance/prelogin/v1|" + login))
	return &PreloginInfo{Version: 2, Salt: m.Sum(nil)[:16], KDF: pickKDF(secret, login, mix, def)}, nil
}

// kdfWeight is one KDF prelogin answers and how many accounts answer it.
type kdfWeight struct {
	kdf string
	n   int64
}

// kdfMix caches the KDFs in use: counting every account per unknown login
// would make the fake answer slower than the real one.
type kdfMix struct {
	def string
	at  time.Time
	set []kdfWeight // sorted by kdf
}

// kdfMixTTL bounds how stale the cached mix may be. A fresh mix moves few
// logins (pickKDF), so a short TTL costs little.
const kdfMixTTL = 10 * time.Minute

// kdfsInUse counts the accounts per KDF that prelogin answers them with.
func (s *Service) kdfsInUse(ctx context.Context, def string) ([]kdfWeight, error) {
	now := s.now()
	if m := s.kdfMix.Load(); m != nil && m.def == def && now.Sub(m.at) < kdfMixTTL && now.Sub(m.at) >= 0 {
		return m.set, nil
	}
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT auth_version, auth_kdf, COUNT(*) FROM users GROUP BY auth_version, auth_kdf`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := map[string]int64{}
	for rows.Next() {
		var (
			version int
			stored  string
			n       int64
		)
		if err := rows.Scan(&version, &stored, &n); err != nil {
			return nil, err
		}
		counts[answeredKDF(version, stored, def)] += n
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	set := make([]kdfWeight, 0, len(counts))
	for k, n := range counts {
		set = append(set, kdfWeight{k, n})
	}
	slices.SortFunc(set, func(a, b kdfWeight) int { return strings.Compare(a.kdf, b.kdf) })
	s.kdfMix.Store(&kdfMix{def: def, at: now, set: set})
	return set, nil
}

// pickKDF picks the KDF of an unknown login from set by weighted rendezvous
// hashing under secret: deterministic per login, each KDF chosen in
// proportion to its count, and a change of the mix (a new KDF, more accounts
// on one) moves only the logins it has to, so repeated prelogins of a
// made-up login rarely change their answer. An empty set answers def.
func pickKDF(secret []byte, login string, set []kdfWeight, def string) string {
	best, bestScore := def, -1.0
	for _, w := range set {
		if w.n <= 0 {
			continue
		}
		m := hmac.New(sha256.New, secret)
		m.Write([]byte("uplance/prelogin/kdf/v1|" + w.kdf + "|" + login))
		x := binary.BigEndian.Uint64(m.Sum(nil)) >> 11 // 53 bits
		u := (float64(x) + 0.5) / (1 << 53)            // uniform in (0, 1)
		if score := float64(w.n) / -math.Log(u); score > bestScore {
			best, bestScore = w.kdf, score
		}
	}
	return best
}

// normalKDF answers a stored KDF record as crypt writes it (the same field
// order and form for every account, known or not), never the stored text
// as is. A record that does not parse as Argon2id answers the password
// default: the browser refuses weak parameters anyway (kdf.ts).
func normalKDF(s string) string {
	k, err := crypt.ParseKDF(s)
	if err != nil || k.Alg != "argon2id" {
		return crypt.PasswordKDF.String()
	}
	return k.String()
}

// preloginSecret reads the secret, making it on first use. Two servers that
// race both read the one that was stored first.
func (s *Service) preloginSecret(ctx context.Context) ([]byte, error) {
	if b := s.prelogin.Load(); b != nil {
		return *b, nil
	}
	v, ok, err := s.st.GetSetting(ctx, SettingPreloginSecret)
	if err != nil {
		return nil, err
	}
	if !ok {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		if err := s.st.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT (key) DO NOTHING`,
				SettingPreloginSecret, hex.EncodeToString(raw), tx.Now())
			return err
		}); err != nil {
			return nil, err
		}
		if v, ok, err = s.st.GetSetting(ctx, SettingPreloginSecret); err != nil || !ok {
			return nil, errors.Join(err, errors.New("auth: prelogin secret not stored"))
		}
	}
	b, err := hex.DecodeString(v)
	if err != nil || len(b) < 16 {
		return nil, errors.New("auth: prelogin secret unreadable")
	}
	s.prelogin.Store(&b)
	return b, nil
}
