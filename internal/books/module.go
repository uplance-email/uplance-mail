// Package books is the operator's bookkeeping from the whole Stripe account
// (docs/BOOKS.md): every balance transaction of a month or a year, sorted
// into income, refunds, chargebacks, Stripe's fees and payouts, with the
// product it paid for; a Buchungsjournal CSV, a summary and the
// Kleinunternehmer status (§ 19 UStG). A monthly job puts the previous
// month's report into the owner's mailbox; the owner reads and downloads
// the same on /admin/books.
//
// Only a live key (rk_live_) stores reports and sends mail; every row
// carries the mode it was made in, and rows of another mode are ignored.
// Kleinunternehmer thresholds (checked daily) and a report failing for
// three days are told to the owner alone, by system mail; no admin alert.
//
// The account sells more than Uplance Mail (the owner's other products),
// so nothing here assumes our catalog: products are named as Stripe names
// them, voluntary support (billing's support product, or a PaymentIntent
// with metadata purpose=support) is kept out of the turnover.
//
// It reads Stripe with a key of its own (UPLANCEMAIL_BOOKS_STRIPE_KEY, a
// restricted key with read access only, never billing's key) and writes
// nothing there. No customer name, e-mail address, address or charge
// description reaches the report, the mail or the database: only Stripe's
// ids, the amounts, dates, product names and invoice numbers.
//
// Routes (owner only, store.PermOwner):
//
//	GET /api/admin/books                       state: configured, mode, the stored months
//	GET /api/admin/books/report?period=        summary (month YYYY-MM or year YYYY), year to date, Kleinunternehmer status
//	GET /api/admin/books/journal.csv?period=   the Buchungsjournal (audited "books.export")
//	GET /api/admin/books/summary.csv?period=   the summary as CSV (audited "books.export")
//
// Environment:
//
//	UPLANCEMAIL_BOOKS_STRIPE_KEY         restricted read-only key (rk_…); unset = off
//	UPLANCEMAIL_BILLING_SUPPORT_PRODUCT  billing's support product (default uplance_support), read as billing does
package books

import (
	"context"
	"embed"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	_ "time/tzdata" // Europe/Berlin on every host: the month boundaries depend on it

	"github.com/stripe/stripe-go/v87"

	"uplancemail/internal/app"
	"uplancemail/internal/billing"
	"uplancemail/internal/store"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// EnvStripeKey is the module's own Stripe key.
const EnvStripeKey = "UPLANCEMAIL_BOOKS_STRIPE_KEY"

// Test hooks (export_test.go).
var (
	testBackendURL string
	testRetries    int64 = 2
	tickEvery            = time.Hour
	noWorker       bool  // tests run the job themselves (RunDue)
)

// supportID is billing's check of a Stripe id (billing.stripeID).
var supportID = regexp.MustCompile(`^[A-Za-z0-9_]{3,200}$`)

// berlin is the time zone of the books: months and dates are Berlin's.
var berlin = func() *time.Location {
	l, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		panic("books: no Europe/Berlin time zone: " + err.Error())
	}
	return l
}()

type config struct {
	key            string
	mode           string   // "test" or "live"
	supportProduct string   // "" = nothing is classified as support (an invalid billing setting)
	problems       []string // the module stays off
	warnings       []string // it runs, but should not like this
}

func (c *config) live() bool { return c.mode == "live" }

func loadConfig(a *app.App) *config {
	get := func(k string) string { return strings.TrimSpace(a.Cfg.Getenv(k)) }
	c := &config{key: get(EnvStripeKey)}
	switch {
	case c.key == "":
	case strings.HasPrefix(c.key, "rk_live_"):
		c.mode = "live"
	case strings.HasPrefix(c.key, "rk_test_"):
		c.mode = "test"
	case strings.HasPrefix(c.key, "sk_test_"):
		c.mode = "test"
		c.warnings = append(c.warnings, EnvStripeKey+" is a secret key (sk_test_…): use a read-only restricted key (rk_…) with the permissions in docs/BOOKS.md")
	case strings.HasPrefix(c.key, "sk_live_"):
		// A live secret key can write everything: never for a read-only report.
		c.problems = append(c.problems, EnvStripeKey+" is a live secret key (sk_live_…): create a read-only restricted key (rk_live_…, docs/BOOKS.md)")
	default:
		c.problems = append(c.problems, EnvStripeKey+" is not a Stripe API key (rk_live_…)")
	}
	if c.key != "" && c.key == get(billing.EnvAPIKey) {
		// One key per purpose (restricted or not): billing's key can write, this one must not.
		c.problems = append(c.problems, EnvStripeKey+" is billing's key: create a separate read-only restricted key (docs/BOOKS.md)")
	}
	// Exactly billing's reading of the support product (billing.loadConfig):
	// unset = the default; not an id = support is off there, so nothing is
	// support here either.
	if v := get(billing.EnvSupport); v == "" {
		c.supportProduct = billing.DefaultSupportProduct
	} else if supportID.MatchString(v) {
		c.supportProduct = v
	} else {
		c.warnings = append(c.warnings, billing.EnvSupport+" is not a product id: billing has voluntary support off, so nothing is booked as support.")
	}
	if a.Cfg.Offline() && testBackendURL == "" && c.key != "" {
		c.problems = append(c.problems, "offline mode: Stripe is not called")
	}
	return c
}

func init() {
	app.Register(app.Module{
		Name:       "books",
		Migrations: app.SubFS(migrationsFS, "migrations"),
		Init: func(a *app.App) error {
			s := newService(a)
			services.Store(a, s)
			s.routes()
			return nil
		},
		Start: func(ctx context.Context, a *app.App) error {
			if v, ok := services.Load(a); ok {
				v.(*service).start(ctx)
			}
			return nil
		},
		Stop: func(context.Context) error { return nil },
	})
}

var services sync.Map

type service struct {
	a    *app.App
	st   *store.Store
	log  *slog.Logger
	cfg  *config
	sc   *stripe.Client // nil while off
	skew atomic.Int64   // test clock offset

	// runMu: one monthly run at a time. lastTry is the Berlin day of the
	// last failed run (retried the next day); lastCheck the day of the last
	// threshold check of the running month.
	runMu     sync.Mutex
	lastTry   string
	lastCheck string

	// months caches the figures of months read live from Stripe: finished
	// months for good (a month's balance transactions are final), the
	// running month for runningTTL. flight joins concurrent reads of one month.
	monthsMu sync.Mutex
	months   map[string]*monthData
	flight   flightGroup

	// resolved: charge, refund and dispute → product, across requests (it
	// never changes); bounded.
	resolved *lru
}

func newService(a *app.App) *service {
	s := &service{a: a, st: a.Store, log: a.Log.With("module", "books"), cfg: loadConfig(a), months: map[string]*monthData{},
		resolved: newLRU(resolvedMax)}
	if s.cfg.key == "" || len(s.cfg.problems) > 0 {
		if s.cfg.key != "" {
			s.log.Warn("books is off", "problems", s.cfg.problems)
		}
		return s
	}
	s.sc = newStripeClient(s.cfg.key)
	if len(s.cfg.warnings) > 0 {
		s.log.Warn("books", "warnings", s.cfg.warnings)
	}
	return s
}

func newStripeClient(key string) *stripe.Client {
	cfg := &stripe.BackendConfig{
		HTTPClient:        &http.Client{Timeout: 30 * time.Second},
		LeveledLogger:     &stripe.LeveledLogger{Level: stripe.LevelNull},
		MaxNetworkRetries: stripe.Int64(testRetries),
	}
	if testBackendURL != "" {
		cfg.URL = stripe.String(testBackendURL)
	}
	return stripe.NewClient(key, stripe.WithBackends(stripe.NewBackendsWithConfig(cfg)))
}

func (s *service) enabled() bool { return s.sc != nil }

func (s *service) now() time.Time { return time.Now().Add(time.Duration(s.skew.Load())) }

// start runs the worker; without a key it only prunes (the records stay
// subject to their retention when the key is removed).
func (s *service) start(ctx context.Context) {
	if noWorker {
		return
	}
	s.a.Go("books-worker", func() error { s.worker(ctx); return nil })
}

// worker checks every hour: last month's report (and missed ones), the
// running month's thresholds once a day, and the retention.
func (s *service) worker(ctx context.Context) {
	t := time.NewTicker(tickEvery)
	defer t.Stop()
	for {
		if s.enabled() {
			if err := s.runDue(ctx); err != nil && ctx.Err() == nil {
				s.log.Warn("books: monthly report failed, retrying tomorrow", "err", err)
			}
			if err := s.checkDaily(ctx); err != nil && ctx.Err() == nil {
				s.log.Warn("books: threshold check failed", "err", err)
			}
		}
		if err := s.prune(ctx); err != nil && ctx.Err() == nil {
			s.log.Warn("books: prune", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Retention: ten years after the end of the calendar year a record was made
// in (§ 147 Abs. 3, 4 AO), plus one year for the Ablaufhemmung (§ 147
// Abs. 3 S. 5 AO: not before the assessment period ends). The margin is a
// cautious guess; the tax adviser should confirm it (docs/BOOKS.md).
const (
	keptYears   = 10
	marginYears = 1
)

func (s *service) prune(ctx context.Context) error {
	// A row made in year Y goes once Y + 10 + 1 is over.
	firstKept := s.now().In(berlin).Year() - keptYears - marginYears
	cut := time.Date(firstKept, time.January, 1, 0, 0, 0, 0, berlin).UnixMilli()
	return s.st.Write(ctx, func(tx *store.Tx) error {
		for _, q := range []string{`DELETE FROM books_reports WHERE created_at < ?`, `DELETE FROM books_runs WHERE created_at < ?`,
			`DELETE FROM books_alerts WHERE created_at < ?`} {
			if _, err := tx.ExecContext(ctx, q, cut); err != nil {
				return err
			}
		}
		return nil
	})
}
