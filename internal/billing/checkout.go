package billing

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base32"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/stripe/stripe-go/v87"

	"uplancemail/internal/auth"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// ErrNotConfigured answers every billing route while billing is off.
var ErrNotConfigured = &httpapi.Error{Status: http.StatusNotFound, Code: "billing_not_configured",
	Message: "Paid plans are not available on this server."}

var errUnavailable = &httpapi.Error{Status: http.StatusServiceUnavailable, Code: "stripe_unavailable",
	Message: "The payment service cannot be reached right now. Please try again in a few minutes."}

// Rate limits per account, in memory.
var (
	portalLimit = auth.Limit{Max: 30, Window: time.Hour}
	stateLimit  = auth.Limit{Max: 120, Window: time.Minute} // the settings page polls after a checkout
)

// PlanPage is the web app's "Plan & Abrechnung" page: the payment pages and
// the portal send the browser back there.
const PlanPage = "/settings/plan"

func (s *service) routes() {
	api := s.a.API
	api.Public("GET /api/billing/plans", s.plans)
	api.User("GET /api/billing", s.onQuiet(s.state))
	api.User("POST /api/billing/pay-link", s.on(s.clearnet(s.payLink)))
	// The 14-day Business trial (trial.go).
	api.User("POST /api/billing/trial", s.on(s.startTrial))
	api.Admin("PUT /api/admin/billing/trial", s.on(s.adminTrial))
	// Managing the subscription without Stripe's portal (manage.go).
	api.User("POST /api/billing/preview", s.on(s.preview))
	api.User("POST /api/billing/change", s.on(s.clearnet(s.change)))
	api.User("POST /api/billing/cancel", s.on(s.cancel))
	api.User("POST /api/billing/resume", s.on(s.clearnet(s.resume)))
	api.User("GET /api/billing/invoices", s.on(s.invoices))
	api.User("GET /api/billing/payment-method", s.on(s.paymentMethod))
	api.User("GET /api/billing/customer", s.on(s.customer))
	api.User("PUT /api/billing/customer", s.on(s.clearnet(s.updateCustomer)))
	// Consumer rights (withdrawal.go, declarations.go): the public withdrawal
	// function and cancellation button, usable without signing in.
	api.User("GET /api/billing/withdrawal", s.on(s.withdrawalPreview))
	api.Public("POST /api/billing/withdrawal", s.on(s.withdrawalForm))
	api.Public("POST /api/billing/cancellation", s.on(s.cancellationForm))
	api.User("POST /api/billing/declarations/confirm", s.on(s.decideDeclaration(true)))
	api.User("POST /api/billing/declarations/reject", s.on(s.decideDeclaration(false)))
	// The Stripe Customer Portal stays off unless a configuration is set.
	api.User("POST /api/billing/portal", s.on(s.clearnet(s.portal)))
	// Looking at an account's billing is for the team (own account or a
	// lower rank); handing the tier to the subscription and back is the
	// administrators'.
	api.Staff(store.PermUsers, "GET /api/admin/users/{id}/billing", s.onQuiet(s.adminUser))
	api.Admin("PUT /api/admin/users/{id}/billing", s.on(s.adminSetManaged))
	api.Admin("POST /api/admin/users/{id}/billing/withdraw", s.on(s.adminWithdraw))
	api.Admin("GET /api/admin/billing", s.onQuiet(s.adminOverview))
	// Stripe's own authority is the signature: no session, no CSRF token,
	// the raw body (webhook.go).
	api.Handle("POST /api/stripe/webhook", http.HandlerFunc(s.webhook))
	// The payment origin (pay.go).
	s.registerPayHost()
}

// on answers 404 billing_not_configured while billing is off.
func (s *service) on(h httpapi.HandlerFunc) httpapi.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		if !s.enabled() {
			return ErrNotConfigured
		}
		return h(w, r)
	}
}

// onQuiet is on for the three read routes the web app asks on every page load:
// while billing is off they answer 200 {"enabled":false,...} instead of 404, so
// the browser console stays clean. The web client (api/client.ts) turns that
// body back into the billing_not_configured error. The permission checks of
// the routes run before this.
func (s *service) onQuiet(h httpapi.HandlerFunc) httpapi.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		if !s.enabled() {
			httpapi.JSON(w, http.StatusOK, map[string]any{"enabled": false,
				"code": ErrNotConfigured.Code, "message": ErrNotConfigured.Message})
			return nil
		}
		return h(w, r)
	}
}

// ErrOnion refuses buying over the onion service (httpapi.IsOnion): the
// purchase pages name the operator, who stays unnamed over Tor, and the
// payment origin is a clearnet host anyway.
var ErrOnion = httpapi.Forbidden("onion_not_supported",
	"Buchungen sind über das Tor-Netz nicht möglich – bitte über uplance.email.")

// clearnet refuses a route that starts or changes a payment on the onion
// service. Cancelling and the withdrawal stay open there (consumer rights;
// their answers carry no operator data).
func (s *service) clearnet(h httpapi.HandlerFunc) httpapi.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		if httpapi.IsOnion(r) {
			return ErrOnion
		}
		return h(w, r)
	}
}

// SubscriptionDTO is the account's subscription (web: settings/types.ts).
type SubscriptionDTO struct {
	Plan              string        `json:"plan"`
	Status            string        `json:"status"`
	Interval          string        `json:"interval"`
	Amount            int64         `json:"amount"` // minor units, per interval
	Currency          string        `json:"currency"`
	CurrentPeriodEnd  *time.Time    `json:"currentPeriodEnd"`
	CancelAtPeriodEnd bool          `json:"cancelAtPeriodEnd"`
	CancelAt          *time.Time    `json:"cancelAt"`
	PendingUpdate     bool          `json:"pendingUpdate"` // an upgrade waits for its payment
	Scheduled         *ScheduledDTO `json:"scheduled"`
	// Founding: the subscription runs at the founding price, and so does the
	// monthly continuation after a yearly period (ensureYearlyTail).
	Founding bool `json:"founding"`
}

// ScheduledDTO is a change Stripe makes at the period end.
type ScheduledDTO struct {
	Plan     string    `json:"plan"`
	Interval string    `json:"interval"`
	At       time.Time `json:"at"`
}

// CheckoutDTO is the account's latest checkout (last 24 hours).
type CheckoutDTO struct {
	State     string    `json:"state"` // pending | completed
	Plan      string    `json:"plan"`
	Interval  string    `json:"interval"`
	StartedAt time.Time `json:"startedAt"`
}

// StateDTO is GET /api/billing.
type StateDTO struct {
	Plan     string `json:"plan"`
	TierName string `json:"tierName"`
	Managed  bool   `json:"managed"`
	// TeamSet: the account is on a tier other than the default that no
	// subscription pays for or that the team set by hand (unmanaged), e.g. a
	// custom plan or Business assigned on the admin user page. The plan page
	// says so, with the custom-plan contact, and offers no checkout.
	TeamSet      bool             `json:"teamSet"`
	Subscription *SubscriptionDTO `json:"subscription"`
	HasCustomer  bool             `json:"hasCustomer"`
	CanCheckout  bool             `json:"canCheckout"`
	Checkout     *CheckoutDTO     `json:"checkout"`
	PayOrigin    string           `json:"payOrigin"` // where pay links lead (the web app checks it)
	// Declarations someone made for the account without signing in, waiting
	// for the holder to confirm or reject them (declarations.go).
	Declarations []OpenDeclarationDTO `json:"declarations"`
	// Grant is a time-limited plan that applies now (the trial, a referral
	// month; store/grants.go), nil = none. Plan and TierName stay the base.
	Grant *GrantDTO `json:"grant"`
	// Trial: whether the account can start the 14-day Business trial (trial.go).
	Trial *TrialDTO `json:"trial"`
	// FoundingPrice: a Business checkout of this account would get the
	// founding price now (the founding prices exist and foundingBlock lets it,
	// the rule reserveFounding applies).
	FoundingPrice bool `json:"foundingPrice"`
	// FoundingLater: only the daily rule (foundingUnpaidPerDay,
	// foundingReservationsPerDay) keeps the founding price from it; that
	// rule lifts within 24 hours.
	FoundingLater bool `json:"foundingLater"`
}

func msPtr(v int64) *time.Time {
	if v <= 0 {
		return nil
	}
	t := time.UnixMilli(v).UTC()
	return &t
}

const subCols = `subscription_id, status, plan, product_id, price_id, interval, current_period_end, cancel_at_period_end,
	cancel_at, updated_at, scheduled_plan, scheduled_interval, scheduled_at, schedule_id, pending_update, item_id, amount, currency,
	started_at, period_start, confirmed_at`

func scanSub(rows interface{ Scan(...any) error }, r *subRow) error {
	return rows.Scan(&r.ID, &r.Status, &r.Plan, &r.ProductID, &r.PriceID, &r.Interval, &r.CurrentPeriodEnd, &r.CancelAtPeriodEnd,
		&r.CancelAt, &r.UpdatedAt, &r.ScheduledPlan, &r.ScheduledInterval, &r.ScheduledAt, &r.ScheduleID, &r.PendingUpdate,
		&r.ItemID, &r.Amount, &r.Currency, &r.StartedAt, &r.PeriodStart, &r.ConfirmedAt)
}

// subscriptions lists an account's subscriptions, the most relevant first:
// one that entitles (the highest plan), then the newest.
func (s *service) subscriptions(ctx context.Context, uid int64) ([]subRow, error) {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT `+subCols+` FROM billing_subscriptions WHERE user_id = ?
		ORDER BY updated_at DESC, subscription_id`, uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []subRow
	for rows.Next() {
		r := subRow{UserID: uid}
		if err := scanSub(rows, &r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Stable: entitling ones first, the higher plan first.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && s.before(out[j], out[j-1]); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out, nil
}

func (s *service) before(a, b subRow) bool {
	ea, eb := entitles(a.Status), entitles(b.Status)
	if ea != eb {
		return ea
	}
	return ea && s.cfg.rank(a.Plan) > s.cfg.rank(b.Plan)
}

func (s *service) state(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	if _, ok := s.a.Auth.Take("billing:state:"+strconv.FormatInt(u.ID, 10), stateLimit); !ok {
		return &auth.RateLimitedError{RetryAfter: time.Minute}
	}
	st, err := s.stateOf(ctx, u.ID)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, st)
	return nil
}

func (s *service) stateOf(ctx context.Context, uid int64) (*StateDTO, error) {
	u, err := s.st.UserByID(ctx, uid)
	if err != nil {
		return nil, err
	}
	tier, err := s.st.TierByID(ctx, u.TierID)
	if err != nil {
		return nil, err
	}
	out := &StateDTO{Plan: planKeyOfTier(tier), TierName: tier.Name, CanCheckout: true, PayOrigin: s.cfg.payOrigin}
	_, _, isPlan := s.cfg.plan(tier.Name)
	out.Managed = tier.IsDefault || isPlan
	if c, err := s.customerOfUser(ctx, uid); err == nil {
		out.HasCustomer, out.Managed = true, c.Managed
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	subs, err := s.subscriptions(ctx, uid)
	if err != nil {
		return nil, err
	}
	if len(subs) > 0 {
		r := subs[0]
		out.Subscription = &SubscriptionDTO{Plan: r.Plan, Status: r.Status, Interval: r.Interval, Amount: r.Amount, Currency: r.Currency,
			CurrentPeriodEnd: msPtr(r.CurrentPeriodEnd), CancelAtPeriodEnd: r.CancelAtPeriodEnd, CancelAt: msPtr(r.CancelAt),
			PendingUpdate: r.PendingUpdate}
		if out.Subscription.Founding, err = isFoundingSub(ctx, s.st.Reader(), r.ID); err != nil {
			return nil, err
		}
		if r.ScheduledAt > 0 && (r.ScheduledPlan != "" || r.ScheduledInterval != "") {
			out.Subscription.Scheduled = &ScheduledDTO{Plan: r.ScheduledPlan, Interval: r.ScheduledInterval, At: time.UnixMilli(r.ScheduledAt).UTC()}
		}
		out.CanCheckout = !entitles(r.Status)
	}
	entitled := len(subs) > 0 && entitles(subs[0].Status)
	out.TeamSet = !tier.IsDefault && (!out.Managed || !entitled)
	if out.TeamSet && !entitled {
		out.CanCheckout = false
	}
	var plan, interval string
	var created, completed int64
	err = s.st.Reader().QueryRowContext(ctx, `SELECT plan, interval, created_at, completed_at FROM billing_checkouts
		WHERE user_id = ? AND purpose = ? AND created_at >= ? ORDER BY created_at DESC LIMIT 1`, uid, PurposeCheckout,
		s.now().Add(-24*time.Hour).UnixMilli()).Scan(&plan, &interval, &created, &completed)
	switch {
	case err == nil:
		state := "pending"
		if completed > 0 {
			state = "completed"
		}
		out.Checkout = &CheckoutDTO{State: state, Plan: plan, Interval: interval, StartedAt: time.UnixMilli(created).UTC()}
	case !errors.Is(err, sql.ErrNoRows):
		return nil, err
	}
	if out.Declarations, err = s.openDeclarations(ctx, uid); err != nil {
		return nil, err
	}
	if out.Grant, err = s.activeGrant(ctx, uid); err != nil {
		return nil, err
	}
	if out.Trial, err = s.trialState(ctx, u); err != nil {
		return nil, err
	}
	if _, founding, ok := s.cat.getAll(ctx); ok && len(founding) > 0 {
		block, err := foundingBlock(ctx, s.st.Reader(), uid, s.now())
		if err != nil {
			return nil, err
		}
		out.FoundingPrice, out.FoundingLater = block == foundingOpen, block == foundingDaily
	}
	return out, nil
}

// newToken is an opaque random token (a pay link, a client_reference_id):
// 160 random bits, nothing that names the account.
func newToken() string {
	var b [20]byte
	_, _ = rand.Read(b[:])
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:]))
}

// portal is the Stripe Customer Portal, off unless
// UPLANCEMAIL_STRIPE_PORTAL_CONFIG names a configuration: the subscription
// is managed in the mail app (manage.go).
func (s *service) portal(w http.ResponseWriter, r *http.Request) error {
	if s.cfg.portalConfig == "" {
		return &httpapi.Error{Status: http.StatusNotFound, Code: "portal_disabled", Message: "Manage the subscription on this page."}
	}
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	if _, ok := s.a.Auth.Take("billing:portal:"+strconv.FormatInt(u.ID, 10), portalLimit); !ok {
		return &auth.RateLimitedError{RetryAfter: portalLimit.Window}
	}
	cust, err := s.customerOfUser(ctx, u.ID)
	if errors.Is(err, store.ErrNotFound) {
		return errNoCustomer
	} else if err != nil {
		return err
	}
	sess, err := s.sc.V1BillingPortalSessions.Create(ctx, &stripe.BillingPortalSessionCreateParams{Customer: stripe.String(cust.CustomerID),
		ReturnURL: stripe.String(s.cfg.publicURL + PlanPage), Configuration: stripe.String(s.cfg.portalConfig)})
	if err != nil {
		s.log.Warn("billing: cannot create a portal session", "err", stripeErr(err))
		return errUnavailable
	}
	httpapi.JSON(w, http.StatusOK, map[string]string{"url": sess.URL})
	return nil
}
