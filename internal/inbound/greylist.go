package inbound

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"time"

	"blitiri.com.ar/go/spf"
	"github.com/emersion/go-smtp"

	"uplancemail/internal/smtpin"
	"uplancemail/internal/store"
)

// Greylisting (off by default): the first delivery attempt of an unknown
// (client net, sender, recipient) triplet is deferred; a retry after the
// delay passes and the triplet is remembered. Senders whose mail passed SPF
// and DKIM are whitelisted by domain and never delayed.
//
// The triplets name the connecting server's address, so they live in memory
// only (greylist): no IP address is written to disk. A restart forgets them,
// which costs a sender at most one more delayed retry. The domain whitelist
// holds no addresses and stays in the database.
const greylistRetryWindow = 24 * time.Hour // a retry after this starts over

// greylistMaxEntries bounds the memory a flood of distinct triplets can take.
const greylistMaxEntries = 200_000

type greylistCheck struct{ svc *service }

func (*greylistCheck) Name() string { return "greylist" }

func (c *greylistCheck) CheckRcpt(ctx context.Context, s *smtpin.Session, rcpt smtpin.Recipient) smtpin.Decision {
	set := c.svc.settings()
	if !set.Greylist || !s.RemoteIP.IsValid() || set.isTrusted(s.RemoteIP) {
		return smtpin.Continue()
	}
	sp := spfOf(s)
	if sp.Result == string(spf.Pass) && !sp.Helo {
		ok, err := isWhitelisted(ctx, c.svc.st, orgDomain(sp.Domain), c.svc.now())
		if err != nil {
			c.svc.log.Warn("greylist whitelist lookup", "err", err)
			return smtpin.Continue() // fail open
		}
		if ok {
			return smtpin.Continue()
		}
	}
	sender := s.MailFrom
	if a, err := store.ASCIIDomainAddress(sender); err == nil {
		sender = a // one triplet for an IDN sender however it writes its domain
	}
	key := ipKey(s.RemoteIP).String() + "|" + strings.ToLower(sender) + "|" + strings.ToLower(rcpt.Address)
	if !c.svc.grey.attempt(key, c.svc.now(), time.Duration(set.GreylistDelaySeconds)*time.Second) {
		return c.svc.tempFail(451, smtp.EnhancedCode{4, 7, 1}, "Greylisted, please try again later")
	}
	return smtpin.Continue()
}

// greylist holds the triplets in memory.
type greylist struct {
	mu sync.Mutex
	m  map[string]*greyEntry
}

type greyEntry struct {
	first, last time.Time
	passed      bool
}

func newGreylist() *greylist { return &greylist{m: make(map[string]*greyEntry)} }

// attempt records an attempt of the triplet key and reports whether it may
// pass.
func (g *greylist) attempt(key string, now time.Time, delay time.Duration) (pass bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	e, ok := g.m[key]
	if !ok {
		if len(g.m) >= greylistMaxEntries {
			g.evictLocked(now)
		}
		g.m[key] = &greyEntry{first: now, last: now}
		return false
	}
	switch {
	case e.passed:
		pass = true
	case now.Sub(e.first) > greylistRetryWindow:
		e.first = now // too late: start over
	case now.Sub(e.first) >= delay:
		pass = true
	}
	e.last, e.passed = now, pass
	return pass
}

// evictLocked makes room: unconfirmed triplets past the retry window first,
// then any unconfirmed ones, then anything.
func (g *greylist) evictLocked(now time.Time) {
	for _, drop := range []func(*greyEntry) bool{
		func(e *greyEntry) bool { return !e.passed && now.Sub(e.last) > greylistRetryWindow },
		func(e *greyEntry) bool { return !e.passed },
		func(*greyEntry) bool { return true },
	} {
		for k, e := range g.m {
			if drop(e) {
				delete(g.m, k)
			}
			if len(g.m) < greylistMaxEntries*3/4 {
				return
			}
		}
	}
}

// expire drops unconfirmed triplets after twice the retry window and passed
// ones after keep without traffic.
func (g *greylist) expire(now time.Time, keep time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, e := range g.m {
		if (!e.passed && now.Sub(e.last) > 2*greylistRetryWindow) || now.Sub(e.last) > keep {
			delete(g.m, k)
		}
	}
}

// len reports the number of remembered triplets.
func (g *greylist) len() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.m)
}

func isWhitelisted(ctx context.Context, st *store.Store, domain string, now time.Time) (bool, error) {
	var exp int64
	err := st.Reader().QueryRowContext(ctx, `SELECT expires_at FROM inbound_greylist_whitelist WHERE domain = ?`, domain).Scan(&exp)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil && exp > now.UnixMilli(), err
}

func whitelistDomain(ctx context.Context, st *store.Store, domain string, now time.Time, set *Settings) error {
	if domain == "" {
		return nil
	}
	exp := now.Add(time.Duration(set.GreylistWhitelistDays) * 24 * time.Hour).UnixMilli()
	return st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO inbound_greylist_whitelist (domain, expires_at) VALUES (?, ?)
			ON CONFLICT (domain) DO UPDATE SET expires_at = excluded.expires_at`, domain, exp)
		return err
	})
}

// expireGreylist drops remembered triplets (in memory) and expired
// whitelist entries.
func expireGreylist(ctx context.Context, st *store.Store, g *greylist, now time.Time, set *Settings) error {
	g.expire(now, time.Duration(set.GreylistWhitelistDays)*24*time.Hour)
	return st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM inbound_greylist_whitelist WHERE expires_at < ?`, now.UnixMilli())
		return err
	})
}
