// Package inbound holds the checks of the inbound SMTP pipeline: DNSBL and
// connection limits, greylisting, SPF, DKIM, DMARC, spam scoring and virus
// scanning. Owner: the "inbound" feature agent (together with
// internal/rules).
//
// The pipeline itself (stages, ordering, SMTP replies, header rewriting,
// Junk routing) is core code in internal/smtpin and must not be edited from
// here. A check is a type implementing smtpin.Check plus any of
// smtpin.ConnectChecker / MailChecker / RcptChecker / DataChecker:
//
//	type spfCheck struct{ resolver Resolver }
//	func (spfCheck) Name() string { return "spf" }
//	func (c spfCheck) CheckMail(ctx context.Context, s *smtpin.Session) smtpin.Decision {
//		res := ...                    // look up, with ctx as the deadline
//		s.Set(spfKey{}, res)          // for the DMARC check later in the chain
//		return smtpin.Continue()      // or smtpin.Reject(550, ...), smtpin.TempFail(451, ...)
//	}
//
// registered in Init with a.Inbound.Add(smtpin.OrderSPF, spfCheck{...}).
// DataCheckers add trace fields with Message.AddHeader (one
// Authentication-Results field for all methods), strip forged ones with
// Message.RemoveHeader and classify with Message.AddScore / MarkSpam.
//
// DNS must go through an interface you can fake: tests never touch the
// network. Tables (greylist whitelist, reputation) are prefixed "inbound_"
// and live in migrations/NNNN_*.sql registered through Module.Migrations;
// settings use UPLANCEMAIL_INBOUND_* (a.Cfg.Getenv) and "inbound." keys.
// Admin endpoints, if any, go under /api/admin/inbound/.
//
// Checks registered here, in pipeline order:
//
//	limits   (connect, 100)  trusted networks, per-IP concurrency and rate, message size
//	helo     (connect, 100)  HELO sanity, reverse DNS
//	dnsbl    (connect, 100)  configurable DNS block lists
//	spf      (mail,    200)  SPF of MAIL FROM (or HELO for the null sender)
//	greylist (rcpt,    250)  optional triplet greylisting
//	dkim     (data,    300)  strips forged Authentication-Results / X-Spam-*, verifies signatures
//	dmarc    (data,    400)  alignment + policy, writes Authentication-Results
//	spam     (data,    500)  header/content heuristics + auth/DNSBL/HELO results -> score
//	bayes    (data,    550)  learning Naive Bayes classifier (per user + global) -> score, X-Spam-Bayes
//	virus    (data,    600)  clamd INSTREAM
//	verdict  (data,    900)  score -> Junk / reject, X-Spam-* headers, counters
package inbound

import (
	"context"
	"embed"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/smtpin"
	"uplancemail/internal/store"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// nowFunc is the clock of new services (tests move it).
var nowFunc = time.Now

// instances maps a running app to its service (tests reach in through it).
var instances sync.Map

func init() {
	var svc *service
	app.Register(app.Module{
		Name:       "inbound",
		Migrations: app.SubFS(migrationsFS, "migrations"),
		Init: func(a *app.App) error {
			svc = newService(a)
			instances.Store(a, svc)
			svc.register(a)
			return nil
		},
		Start: func(ctx context.Context, a *app.App) error {
			svc.reload(ctx)
			svc.started.Store(true)
			a.Go("inbound-maintenance", func() error { svc.maintain(); return nil })
			svc.learner.start(a.Bus, a.Go)
			return nil
		},
		Stop: func(ctx context.Context) error {
			svc.stop()
			return nil
		},
	})
}

type service struct {
	st       *store.Store
	log      *slog.Logger
	hostname string
	getenv   func(string) string
	dns      Resolver
	now      func() time.Time

	mu  sync.RWMutex
	cur *Settings

	domMu     sync.Mutex
	domains   map[string]bool
	domainsAt time.Time

	conns   *connLimiter
	grey    *greylist // in memory only: the triplets name client addresses
	stats   *stats
	bayes   *bayes
	learner *learner

	started  atomic.Bool
	stopOnce sync.Once
	done     chan struct{}
	finished chan struct{}
}

func newService(a *app.App) *service {
	s := &service{
		st:       a.Store,
		log:      a.Log.With("module", "inbound"),
		hostname: strings.ToLower(a.Cfg.Hostname),
		getenv:   a.Cfg.Getenv,
		dns:      newResolver(a.Cfg),
		now:      nowFunc,
		conns:    newConnLimiter(),
		grey:     newGreylist(),
		done:     make(chan struct{}),
		finished: make(chan struct{}),
	}
	s.stats = newStats(a.Store, s.now)
	s.bayes = &bayes{st: a.Store, now: s.now}
	s.bayes.cur.Store(defaultBayesSettings())
	s.learner = newLearner(s)
	def := defaultSettings(s.getenv)
	def.normalize()
	s.cur = def
	return s
}

func (s *service) register(a *app.App) {
	a.Inbound.Add(smtpin.OrderConnection, &limitsCheck{svc: s})
	a.Inbound.Add(smtpin.OrderConnection, &heloCheck{svc: s})
	a.Inbound.Add(smtpin.OrderConnection, &dnsblCheck{svc: s})
	a.Inbound.Add(smtpin.OrderSPF, &spfCheck{svc: s})
	a.Inbound.Add(smtpin.OrderSPF+50, &greylistCheck{svc: s})
	a.Inbound.Add(smtpin.OrderDKIM, &dkimCheck{svc: s})
	a.Inbound.Add(smtpin.OrderDMARC, &dmarcCheck{svc: s})
	a.Inbound.Add(smtpin.OrderSpam, &spamCheck{svc: s})
	a.Inbound.Add(smtpin.OrderSpam+50, &bayesCheck{svc: s})
	a.Inbound.Add(smtpin.OrderVirus, &virusCheck{svc: s})
	a.Inbound.Add(smtpin.OrderFinal, &verdictCheck{svc: s})
	s.routes(a)
	s.bayesRoutes(a)
}

// settings returns the current (immutable) settings snapshot.
func (s *service) settings() *Settings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cur
}

func (s *service) setSettings(n *Settings) {
	s.mu.Lock()
	s.cur = n
	s.mu.Unlock()
}

// reload re-reads the stored settings (they may also change through another
// process, e.g. a restore).
func (s *service) reload(ctx context.Context) {
	n, err := loadSettings(ctx, s.st, s.getenv)
	if err != nil {
		s.log.Error("loading inbound settings; using defaults", "err", err)
	}
	s.setSettings(n)
	b, err := loadBayesSettings(ctx, s.st)
	if err != nil {
		s.log.Error("loading bayes settings; using defaults", "err", err)
	}
	s.bayes.cur.Store(b)
}

// trusted reports whether the session's client is in a trusted network.
func (s *service) trusted(sess *smtpin.Session) bool {
	return s.settings().isTrusted(sess.RemoteIP)
}

// isLocalDomain reports whether d (lowercase) is one of our verified
// domains or our hostname. The list is cached for a minute.
func (s *service) isLocalDomain(ctx context.Context, d string) bool {
	d = strings.TrimSuffix(strings.ToLower(d), ".")
	if d == "" {
		return false
	}
	if d == s.hostname {
		return true
	}
	return s.localDomains(ctx)[d]
}

func (s *service) localDomains(ctx context.Context) map[string]bool {
	s.domMu.Lock()
	defer s.domMu.Unlock()
	if s.domains != nil && s.now().Sub(s.domainsAt) < time.Minute {
		return s.domains
	}
	list, err := s.st.ListDomains(ctx, 0)
	if err != nil {
		s.log.Warn("listing local domains", "err", err)
		if s.domains != nil {
			return s.domains
		}
		return map[string]bool{}
	}
	m := map[string]bool{}
	for _, d := range list {
		if d.Verified() {
			m[d.Name] = true
		}
	}
	s.domains, s.domainsAt = m, s.now()
	return m
}

// maintain flushes counters every minute and expires old rows hourly.
func (s *service) maintain() {
	defer close(s.finished)
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	n := 0
	for {
		select {
		case <-s.done:
			s.flush()
			return
		case <-tick.C:
		}
		n++
		s.flush()
		s.conns.sweep()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		s.reload(ctx)
		if n%60 == 1 {
			if err := expireGreylist(ctx, s.st, s.grey, s.now(), s.settings()); err != nil {
				s.log.Warn("expiring greylist", "err", err)
			}
		}
		if n%360 == 5 {
			pctx, pcancel := context.WithTimeout(context.Background(), 5*time.Minute)
			if _, err := s.bayes.prune(pctx); err != nil {
				s.log.Warn("pruning bayes tokens", "err", err)
			}
			pcancel()
		}
		cancel()
	}
}

func (s *service) flush() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := s.stats.flush(ctx); err != nil {
		s.log.Warn("flushing inbound counters", "err", err)
	}
}

func (s *service) stop() {
	s.stopOnce.Do(func() {
		close(s.done)
		if !s.started.Load() {
			return
		}
		select {
		case <-s.finished:
		case <-time.After(10 * time.Second):
		}
	})
}

// ipKey groups addresses for per-client accounting: the address for IPv4,
// the /64 for IPv6 (one host usually owns a whole /64).
func ipKey(ip netip.Addr) netip.Prefix {
	ip = ip.Unmap()
	if ip.Is6() {
		p, _ := ip.Prefix(64)
		return p
	}
	return netip.PrefixFrom(ip, 32)
}
