// Package billing sells the paid plans through Stripe (docs/BILLING.md):
// embedded Stripe Checkout on a payment origin of its own (pay.go; Stripe.js
// never runs in the mail app), subscription management in the mail app
// through Stripe's API (manage.go), and a webhook that moves the account to
// the plan's tier and back. No card data and no personal data of ours goes
// to Stripe: Checkout collects what Stripe needs from the customer; we keep
// Stripe's ids and the subscription's state, and billing details typed in
// the mail app go straight to Stripe.
//
// Plans are tiers (store.Tier) named like the plan keys of
// UPLANCEMAIL_BILLING_PLANS ("business=uplance_business;…"); the key order
// is the plan rank (the later, the higher). Prices are found by lookup key
// (uplance_<plan>_monthly|yearly) at Stripe, cached 10 minutes.
//
// Routes (mail app):
//
//	GET  /api/billing/plans              public: plans with limits and prices ({enabled:false} + the free plan when off), sales contact
//	GET  /api/billing                    user: plan, subscription (amount, scheduled change), pending checkout, payOrigin
//	POST /api/billing/pay-link           user: {purpose, plan, interval} or {purpose: "support", amount} → {url} on the payment origin (single use, 15 min)
//	POST /api/billing/preview|change     user: plan changes (manage.go)
//	POST /api/billing/cancel|resume      user: cancel at the period end, and back
//	GET  /api/billing/invoices           user: invoices with Stripe's links
//	GET  /api/billing/payment-method     user: brand and last four digits
//	GET|PUT /api/billing/customer        user: billing details at Stripe
//	GET  /api/billing/withdrawal        user: whether a withdrawal is still possible and what it refunds
//	POST /api/billing/withdrawal        public: the withdrawal function (§ 356a BGB, declarations.go)
//	POST /api/billing/cancellation      public: the cancellation button (§ 312k BGB)
//	POST /api/billing/declarations/confirm|reject  user: decide on a declaration someone made without signing in
//	POST /api/admin/users/{id}/billing/withdraw  admin: a withdrawal received by e-mail or letter
//	POST /api/billing/portal             user: Stripe's Customer Portal, only with UPLANCEMAIL_STRIPE_PORTAL_CONFIG
//	GET  /api/admin/users/{id}/billing   team (rank rules: own or below): customer, subscriptions, risks
//	PUT  /api/admin/users/{id}/billing   admin: {managed} hands the tier back to the subscription (or not)
//	GET  /api/admin/billing              admin: configuration, counts, problems
//	POST /api/stripe/webhook             Stripe only: raw body, signature checked, idempotent by event id
//
// The payment origin (UPLANCEMAIL_PAY_HOST) serves only /checkout, /done,
// /api/pay/consent (the consent to start early, consent.go),
// /api/pay/session, /api/pay/status and its static files (pay.go).
//
// Every route but /api/billing/plans answers 404 "billing_not_configured"
// while the API key, the webhook secret, the publishable key, the payment
// origin or the public URL are missing (the plans default to DefaultPlans).
//
// Tier switching (sync.go): active or trialing → the plan's tier;
// past_due keeps it (Stripe retries the payment); unpaid, canceled,
// incomplete_expired (and paused, incomplete) → the default tier at once.
// Nothing is deleted; an account over its new quota behaves as any account
// over quota. Precedence: a tier set by hand (the admin user page, the CLI)
// always wins and ends billing's management of that account until an admin
// hands it back (audited "billing.unmanaged" / "billing.managed").
//
// Environment:
//
//	UPLANCEMAIL_STRIPE_API_KEY         restricted key (rk_…); permissions in docs/BILLING.md
//	UPLANCEMAIL_STRIPE_WEBHOOK_SECRET  signing secret of the webhook endpoint (whsec_…)
//	UPLANCEMAIL_STRIPE_PUBLISHABLE_KEY pk_… for Stripe.js on the payment origin (public)
//	UPLANCEMAIL_PAY_HOST               host of the payment origin, e.g. pay.uplance.email (pay.go)
//	UPLANCEMAIL_BILLING_PLANS          plan=product pairs; default (unset) business=uplance_business;business_pro=uplance_business_pro
//	UPLANCEMAIL_STRIPE_PORTAL_CONFIG   optional: bpc_… turns the Stripe Customer Portal on (off by default)
//	UPLANCEMAIL_BILLING_PROMOTION_CODES 1 = Checkout takes promotion codes (off; a 100 % code grants the plan unpaid)
//	UPLANCEMAIL_BILLING_SUPPORT_PRODUCT product of voluntary support payments (support.go); default uplance_support
//	UPLANCEMAIL_PUBLIC_URL             the mail app: the way back from the payment pages
//
// Secrets are never logged, stored or returned.
package billing

import (
	"context"
	"embed"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/stripe/stripe-go/v87"

	"uplancemail/internal/app"
	"uplancemail/internal/store"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Environment variables.
const (
	EnvAPIKey        = "UPLANCEMAIL_STRIPE_API_KEY"
	EnvWebhookSecret = "UPLANCEMAIL_STRIPE_WEBHOOK_SECRET"
	EnvPlans         = "UPLANCEMAIL_BILLING_PLANS"
	EnvPortalConfig  = "UPLANCEMAIL_STRIPE_PORTAL_CONFIG"
	EnvPayHost       = "UPLANCEMAIL_PAY_HOST"
	EnvPublishable   = "UPLANCEMAIL_STRIPE_PUBLISHABLE_KEY"
	EnvPromoCodes    = "UPLANCEMAIL_BILLING_PROMOTION_CODES"
	EnvSupport       = "UPLANCEMAIL_BILLING_SUPPORT_PRODUCT"
)

// DefaultPlans is UPLANCEMAIL_BILLING_PLANS while it is unset: the products
// of "billing setup-catalog" (the same ids in the sandbox and live).
const DefaultPlans = "business=uplance_business;business_pro=uplance_business_pro"

// IntegrationIdentifier tags our Checkout Sessions in the Stripe Dashboard
// (one fixed label, so the flow can be compared over time).
const IntegrationIdentifier = "uplance-plans-qkzmwhtr"

// BulkPlans may be given a sending pool by the owner (docs/BULK.md); the
// pricing page says so. Being on one assigns nothing by itself.
var BulkPlans = map[string]bool{"business_pro": true}

// Plan intervals offered.
const (
	IntervalMonth = "month"
	IntervalYear  = "year"
)

// Bus events.
const (
	// EventChanged goes to the account whenever its subscription or plan
	// changed, so an open settings page reloads.
	EventChanged = "billing.changed"
	// EventRisk and EventAttention go to every administrator (internal/notify).
	EventRisk      = "billing.risk"
	EventAttention = "billing.attention"
)

// Test hooks (export_test.go).
var (
	testBackendURL string // a fake Stripe API; also allows offline mode
	testRetries    int64  = 2
	tickEvery             = time.Minute
)

var (
	planKeyRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)
	stripeID  = regexp.MustCompile(`^[A-Za-z0-9_]{3,200}$`)
)

// planConf is one entry of UPLANCEMAIL_BILLING_PLANS.
type planConf struct {
	Key       string // tier name
	ProductID string
}

// config is the environment, read once.
type config struct {
	apiKey, webhookSecret string
	plans                 []planConf
	publicURL             string
	mode                  string // "test" or "live" (from the key)
	promoCodes            bool   // Checkout takes promotion codes (a 100 % code gives the plan without payment)
	portalConfig          string // bpc_…: the Customer Portal is on (off by default)
	payHost               string // host[:port] of the payment origin (pay.go)
	payHostname           string // its host name, lowercase
	payOrigin             string // scheme://host[:port]
	publishableKey        string // pk_…, public: the pay pages give it to Stripe.js
	supportProduct        string // product of support payments; "" when EnvSupport is not an id (support.go)
	supportProblem        string // why support is off by configuration (the admin overview)
	missing               []string
	problems              []string
}

func (c *config) ok() bool { return len(c.missing) == 0 && len(c.problems) == 0 }

func (c *config) plan(key string) (planConf, int, bool) {
	for i, p := range c.plans {
		if p.Key == key {
			return p, i, true
		}
	}
	return planConf{}, -1, false
}

func (c *config) planOfProduct(productID string) string {
	for _, p := range c.plans {
		if p.ProductID == productID {
			return p.Key
		}
	}
	return ""
}

// rank orders plans: -1 = none, then the order of UPLANCEMAIL_BILLING_PLANS.
func (c *config) rank(key string) int {
	_, i, _ := c.plan(key)
	return i
}

// parsePlans reads "business=prod_1;business_pro=prod_2" (also ',' or
// spaces between the pairs).
func parsePlans(v string) ([]planConf, []string) {
	var out []planConf
	var bad []string
	seenK, seenP := map[string]bool{}, map[string]bool{}
	for _, pair := range strings.FieldsFunc(v, func(r rune) bool { return r == ';' || r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
		k, p, ok := strings.Cut(pair, "=")
		k, p = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(p)
		switch {
		case !ok || !planKeyRe.MatchString(k) || !stripeID.MatchString(p):
			bad = append(bad, fmt.Sprintf("%s: %q is not plan=product", EnvPlans, pair))
		case k == "free":
			bad = append(bad, EnvPlans+": \"free\" is the default tier, not a paid plan")
		case seenK[k] || seenP[p]:
			bad = append(bad, fmt.Sprintf("%s: %q is listed twice", EnvPlans, pair))
		default:
			seenK[k], seenP[p] = true, true
			out = append(out, planConf{Key: k, ProductID: p})
		}
	}
	return out, bad
}

func loadConfig(a *app.App) *config {
	get := func(k string) string { return strings.TrimSpace(a.Cfg.Getenv(k)) }
	c := &config{apiKey: get(EnvAPIKey), webhookSecret: get(EnvWebhookSecret),
		promoCodes: get(EnvPromoCodes) == "1",
		publicURL:  strings.TrimSuffix(a.Cfg.PublicURL, "/")}
	c.payHost, c.publishableKey = strings.ToLower(get(EnvPayHost)), get(EnvPublishable)
	for _, v := range []struct{ name, val string }{{EnvAPIKey, c.apiKey}, {EnvWebhookSecret, c.webhookSecret},
		{EnvPublishable, c.publishableKey}, {EnvPayHost, c.payHost}} {
		if v.val == "" {
			c.missing = append(c.missing, v.name)
		}
	}
	switch {
	case c.apiKey == "":
	case strings.HasPrefix(c.apiKey, "rk_test_"), strings.HasPrefix(c.apiKey, "sk_test_"):
		c.mode = "test"
	case strings.HasPrefix(c.apiKey, "rk_live_"), strings.HasPrefix(c.apiKey, "sk_live_"):
		c.mode = "live"
	default:
		c.problems = append(c.problems, EnvAPIKey+" is not a Stripe API key (rk_test_…/rk_live_…)")
	}
	if c.webhookSecret != "" && !strings.HasPrefix(c.webhookSecret, "whsec_") {
		c.problems = append(c.problems, EnvWebhookSecret+" is not a webhook signing secret (whsec_…)")
	}
	plans := get(EnvPlans)
	if plans == "" {
		plans = DefaultPlans
	}
	var bad []string
	c.plans, bad = parsePlans(plans)
	c.problems = append(c.problems, bad...)
	if len(c.plans) == 0 && len(bad) == 0 {
		c.problems = append(c.problems, EnvPlans+" names no plan")
	}
	if c.portalConfig = get(EnvPortalConfig); c.portalConfig != "" && (!strings.HasPrefix(c.portalConfig, "bpc_") || !stripeID.MatchString(c.portalConfig)) {
		c.problems = append(c.problems, EnvPortalConfig+" is not a portal configuration id (bpc_…)")
	}
	if c.publicURL == "" {
		c.problems = append(c.problems, "UPLANCEMAIL_PUBLIC_URL is not set")
	}
	if c.supportProduct = get(EnvSupport); c.supportProduct == "" {
		c.supportProduct = DefaultSupportProduct
	} else if !stripeID.MatchString(c.supportProduct) {
		// Support only: the plans keep working.
		c.supportProduct, c.supportProblem = "", EnvSupport+" is not a product id: voluntary support is off."
	}
	c.checkPay(a)
	if a.Cfg.Offline() && testBackendURL == "" {
		c.problems = append(c.problems, "offline mode: Stripe is not called")
	}
	return c
}

func init() {
	app.Register(app.Module{
		Name:       "billing",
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
		// The worker ends with the context Start was given.
		Stop: func(context.Context) error { return nil },
	})
}

// services maps each running app to its service (tests run several servers).
var services sync.Map

type service struct {
	a    *app.App
	st   *store.Store
	log  *slog.Logger
	cfg  *config
	sc   *stripe.Client // nil while not configured
	cat  *catalog
	skew atomic.Int64 // test clock offset

	// syncMu serializes webhook processing and syncs: two events of one
	// customer never interleave their read-modify-write of the tier.
	syncMu sync.Mutex

	versionWarned sync.Map // webhook API versions already warned about

	// Declarations of the public forms (declarations.go): one at a time,
	// kicked after each new one.
	declMu   sync.Mutex
	declKick chan struct{}

	// Recent /api/pay/status answers (pay.go).
	statuses statusCache

	// The public count of founding places left (founding.go).
	foundLeft foundingLeftCache
}

func newService(a *app.App) *service {
	s := &service{a: a, st: a.Store, log: a.Log.With("module", "billing"), cfg: loadConfig(a), declKick: make(chan struct{}, 1)}
	s.cat = &catalog{s: s}
	if !s.cfg.ok() {
		if len(s.cfg.missing) < 4 {
			// Partly set up: say what is missing (never a value).
			s.log.Warn("billing is off", "missing", s.cfg.missing, "problems", s.cfg.problems)
		}
		return s
	}
	s.sc = newStripeClient(s.cfg.apiKey)
	if s.cfg.mode == "live" && strings.HasPrefix(s.cfg.apiKey, "sk_") {
		s.log.Warn("billing uses a secret key: use a restricted key (rk_live_…) with the permissions in docs/BILLING.md")
	}
	return s
}

// newStripeClient makes the client: our own HTTP client with a timeout, the
// SDK's logger silenced (we log ourselves, without request bodies).
func newStripeClient(key string) *stripe.Client {
	cfg := &stripe.BackendConfig{
		HTTPClient:        &http.Client{Timeout: 20 * time.Second},
		LeveledLogger:     &stripe.LeveledLogger{Level: stripe.LevelNull},
		MaxNetworkRetries: stripe.Int64(testRetries),
	}
	if testBackendURL != "" {
		cfg.URL = stripe.String(testBackendURL)
	}
	return stripe.NewClient(key, stripe.WithBackends(stripe.NewBackendsWithConfig(cfg)))
}

// NewCLIClient is the client of "uplancemail billing setup-catalog".
func NewCLIClient(key string) *stripe.Client { return newStripeClient(key) }

func (s *service) enabled() bool { return s.sc != nil }

func (s *service) now() time.Time { return time.Now().Add(time.Duration(s.skew.Load())) }

func (s *service) start(ctx context.Context) {
	// Plan grants run on the clock, with or without Stripe (trial.go).
	s.a.Go("plan-grants", func() error {
		t := time.NewTicker(tickEvery)
		defer t.Stop()
		for {
			s.processGrants(ctx)
			select {
			case <-ctx.Done():
				return nil
			case <-t.C:
			}
		}
	})
	if !s.enabled() {
		return
	}
	s.a.Go("billing-worker", func() error { s.worker(ctx); return nil })
}

// worker cancels the subscriptions of deleted accounts and prunes old rows.
func (s *service) worker(ctx context.Context) {
	t := time.NewTicker(tickEvery)
	defer t.Stop()
	var lastPrune time.Time
	for {
		s.processOrphans(ctx)
		s.processOrphanSessions(ctx)
		s.processDeclarations(ctx)
		s.processFoundingReservations(ctx)
		if err := s.finishRewards(ctx, ""); err != nil && ctx.Err() == nil {
			s.log.Info("billing: pending referral credits", "err", stripeErr(err))
		}
		if err := s.reconcileReferrals(ctx); err != nil && ctx.Err() == nil {
			s.log.Info("billing: referral decisions", "err", stripeErr(err))
		}
		if s.now().Sub(lastPrune) > 12*time.Hour {
			if err := s.prune(ctx); err != nil && ctx.Err() == nil {
				s.log.Warn("billing: prune", "err", err)
			}
			lastPrune = s.now()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.declKick:
		}
	}
}

// Retention.
const (
	eventsKept    = 30 * 24 * time.Hour // Stripe retries for 3 days
	checkoutsKept = 7 * 24 * time.Hour  // Checkout Sessions expire after 24 h
	// A support payment by a delayed method (SEPA) is confirmed days later;
	// its row must still be there to record it.
	supportCheckoutsKept = 30 * 24 * time.Hour
	risksKept            = 2 * 365 * 24 * time.Hour
	supportKept          = 2 * 365 * 24 * time.Hour // billing_support: at most 2 years (privacy policy)
)

func (s *service) prune(ctx context.Context) error {
	now := s.now()
	return s.st.Write(ctx, func(tx *store.Tx) error {
		for _, q := range []struct {
			sql string
			age time.Duration
		}{
			{`DELETE FROM billing_events WHERE received_at < ?`, eventsKept},
			{`DELETE FROM billing_checkouts WHERE created_at < ? AND purpose <> 'support'`, checkoutsKept},
			{`DELETE FROM billing_checkouts WHERE created_at < ? AND purpose = 'support'`, supportCheckoutsKept},
			{`DELETE FROM billing_risks WHERE created_at < ?`, risksKept},
			{`DELETE FROM billing_support WHERE created_at < ?`, supportKept},
			{`DELETE FROM billing_pay_tokens WHERE expires_at < ?`, 24 * time.Hour},
			{`DELETE FROM billing_declarations WHERE received_at < ? AND state = 'done'`, declarationsKept},
		} {
			if _, err := tx.ExecContext(ctx, q.sql, now.Add(-q.age).UnixMilli()); err != nil {
				return err
			}
		}
		return pruneTrials(ctx, tx, now)
	})
}
