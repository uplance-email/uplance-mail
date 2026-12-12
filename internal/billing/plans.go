package billing

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/stripe/stripe-go/v87"

	"uplancemail/internal/booking"
	"uplancemail/internal/domains"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// Catalog cache.
const (
	catalogTTL   = 10 * time.Minute
	catalogRetry = time.Minute    // after a failed refresh, Stripe is not asked again before this
	catalogStale = 24 * time.Hour // an older answer is not shown any more when Stripe fails
)

// planPrice is one active recurring Price of a plan's product.
type planPrice struct {
	ID        string
	Interval  string // month | year
	Amount    int64  // minor units
	Currency  string
	LookupKey string
	Created   int64
	Plan      string // the plan key it belongs to
}

// catalog caches the plans' prices from Stripe.
type catalog struct {
	s *service

	mu     sync.Mutex
	prices map[string][]planPrice // plan key → one price per interval
	// founding are the founding prices of FoundingPlan by interval
	// (founding.go); empty while setup-catalog has not made them.
	founding map[string]planPrice
	fetched  time.Time // last successful refresh
	failed   time.Time // last failed refresh

	// The support product (support.go): whether it exists and is active.
	supportOK      bool
	supportFetched time.Time
	supportFailed  time.Time
}

// LookupKey is the Price lookup key setup-catalog gives a plan's interval.
func LookupKey(plan, interval string) string { return "uplance_" + plan + "_" + interval + "ly" }

// get returns the prices, refreshing them when older than catalogTTL. ok is
// false when Stripe could not be reached and nothing recent enough is
// cached.
func (c *catalog) get(ctx context.Context) (map[string][]planPrice, bool) {
	prices, _, ok := c.getAll(ctx)
	return prices, ok
}

// getAll is get with the founding prices.
func (c *catalog) getAll(ctx context.Context) (map[string][]planPrice, map[string]planPrice, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.s.now()
	fresh := !c.fetched.IsZero() && now.Sub(c.fetched) < catalogTTL
	if !fresh && now.Sub(c.failed) >= catalogRetry {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		prices, founding, err := c.load(ctx)
		cancel()
		if err != nil {
			c.failed = now
			c.s.log.Warn("billing: cannot read prices from Stripe", "err", stripeErr(err))
		} else {
			c.prices, c.founding, c.fetched = prices, founding, now
		}
	}
	if c.fetched.IsZero() || now.Sub(c.fetched) > catalogStale {
		return nil, nil, false
	}
	return c.prices, c.founding, true
}

// forget drops the cache (the admin view's "refresh" and tests).
func (c *catalog) forget() {
	c.mu.Lock()
	c.prices, c.founding, c.fetched, c.failed = nil, nil, time.Time{}, time.Time{}
	c.supportOK, c.supportFetched, c.supportFailed = false, time.Time{}, time.Time{}
	c.mu.Unlock()
}

func (c *catalog) load(ctx context.Context) (map[string][]planPrice, map[string]planPrice, error) {
	// First by lookup key (uplance_<plan>_monthly|yearly, one call for all
	// plans, with the founding prices); a plan whose product has prices
	// without our keys (made by hand in the Dashboard) is listed by product
	// instead.
	byKey := map[string][]planPrice{}
	founding := map[string]planPrice{}
	params := &stripe.PriceListParams{Active: stripe.Bool(true)}
	for _, p := range c.s.cfg.plans {
		for _, iv := range []string{IntervalMonth, IntervalYear} {
			params.LookupKeys = append(params.LookupKeys, stripe.String(LookupKey(p.Key, iv)))
		}
	}
	for _, iv := range []string{IntervalMonth, IntervalYear} {
		params.LookupKeys = append(params.LookupKeys, stripe.String(FoundingLookupKey(iv)))
	}
	params.Limit = stripe.Int64(100)
	for pr, err := range c.s.sc.V1Prices.List(ctx, params).All(ctx) {
		if err != nil {
			return nil, nil, err
		}
		if pp, ok := usablePrice(pr); ok && pr.Product != nil {
			plan := c.s.cfg.planOfProduct(pr.Product.ID)
			switch {
			case plan == "":
			case pp.LookupKey == LookupKey(plan, pp.Interval):
				byKey[plan] = append(byKey[plan], pp)
			case plan == FoundingPlan && pp.LookupKey == FoundingLookupKey(pp.Interval):
				pp.Plan = plan
				founding[pp.Interval] = pp
			}
		}
	}
	out := map[string][]planPrice{}
	for _, p := range c.s.cfg.plans {
		if got := pickPrices(p.Key, byKey[p.Key]); len(got) == 2 {
			out[p.Key] = got
			continue
		}
		params := &stripe.PriceListParams{Product: stripe.String(p.ProductID), Active: stripe.Bool(true),
			Type: stripe.String(string(stripe.PriceTypeRecurring))}
		params.Limit = stripe.Int64(100)
		var all []planPrice
		for pr, err := range c.s.sc.V1Prices.List(ctx, params).All(ctx) {
			if err != nil {
				return nil, nil, err
			}
			// The founding prices are never a plan's normal price.
			if pp, ok := usablePrice(pr); ok && !isFoundingKey(pp.LookupKey) {
				all = append(all, pp)
			}
		}
		out[p.Key] = pickPrices(p.Key, all)
	}
	return out, founding, nil
}

// usablePrice keeps active monthly and yearly prices of a fixed amount.
func usablePrice(pr *stripe.Price) (planPrice, bool) {
	if pr == nil || !pr.Active || pr.Recurring == nil || pr.Recurring.IntervalCount > 1 || pr.UnitAmount <= 0 {
		return planPrice{}, false
	}
	iv := string(pr.Recurring.Interval)
	if iv != IntervalMonth && iv != IntervalYear {
		return planPrice{}, false
	}
	return planPrice{ID: pr.ID, Interval: iv, Amount: pr.UnitAmount, Currency: string(pr.Currency),
		LookupKey: pr.LookupKey, Created: pr.Created}, true
}

// pickPrices keeps one price per interval: the one with our lookup key, else
// a euro price, else the newest.
func pickPrices(plan string, all []planPrice) []planPrice {
	var out []planPrice
	for _, iv := range []string{IntervalMonth, IntervalYear} {
		var best *planPrice
		score := func(p planPrice) int {
			n := 0
			if p.LookupKey == LookupKey(plan, iv) {
				n += 4
			}
			if p.Currency == "eur" {
				n += 2
			}
			return n
		}
		for i := range all {
			p := all[i]
			if p.Interval != iv {
				continue
			}
			if best == nil || score(p) > score(*best) || score(p) == score(*best) && p.Created > best.Created {
				best = &all[i]
			}
		}
		if best != nil {
			p := *best
			p.Plan = plan
			out = append(out, p)
		}
	}
	return out
}

// price finds the Price of a plan and interval.
func (c *catalog) price(ctx context.Context, plan, interval string) (planPrice, bool, error) {
	prices, ok := c.get(ctx)
	if !ok {
		return planPrice{}, false, errStripeUnavailable
	}
	for _, p := range prices[plan] {
		if p.Interval == interval {
			return p, true, nil
		}
	}
	return planPrice{}, false, nil
}

var errStripeUnavailable = errors.New("billing: Stripe is unavailable")

// ---------------------------------------------------------------- public plans

// LimitsDTO are a tier's limits (-1 = unlimited; quotaBytes 0 = unlimited).
type LimitsDTO struct {
	QuotaBytes  int64 `json:"quotaBytes"`
	SendPerHour int64 `json:"sendPerHour"`
	SendPerDay  int64 `json:"sendPerDay"`
	MaxRcpts    int64 `json:"maxRcpts"`
	MaxDomains  int64 `json:"maxDomains"`
	MaxAliases  int64 `json:"maxAliases"`
	// MaxMailboxes are the team mailboxes the account may create on its own
	// domains (they share its storage; domains_tier_limits).
	MaxMailboxes int64 `json:"maxMailboxes"`
	// MaxBookingPages are the booking pages the account may publish
	// (internal/booking, booking_tier_limits).
	MaxBookingPages int64 `json:"maxBookingPages"`
}

func (s *service) limitsOf(ctx context.Context, t *store.Tier) (LimitsDTO, error) {
	mm, err := domains.MaxMailboxes(ctx, s.st, t.ID)
	if err != nil {
		return LimitsDTO{}, err
	}
	bp, err := booking.MaxPages(ctx, s.st, t.ID)
	if err != nil {
		return LimitsDTO{}, err
	}
	return LimitsDTO{QuotaBytes: t.QuotaBytes, SendPerHour: t.SendPerHour, SendPerDay: t.SendPerDay, MaxRcpts: t.MaxRcpts,
		MaxDomains: t.MaxDomains, MaxAliases: t.MaxAliases, MaxMailboxes: mm, MaxBookingPages: bp}, nil
}

// PriceDTO is a plan's price for one interval.
type PriceDTO struct {
	Interval string `json:"interval"`
	Amount   int64  `json:"amount"` // minor units
	Currency string `json:"currency"`
}

// PlanDTO is one plan on the pricing page (web: features/pricing/types.ts).
type PlanDTO struct {
	ID           string     `json:"id"` // "free" or the plan key
	TierName     string     `json:"tierName"`
	Paid         bool       `json:"paid"`
	BulkEligible bool       `json:"bulkEligible"`
	Limits       LimitsDTO  `json:"limits"`
	Prices       []PriceDTO `json:"prices"`
}

// PlansDTO is GET /api/billing/plans.
type PlansDTO struct {
	Enabled         bool      `json:"enabled"`
	Currency        string    `json:"currency"`
	PricesAvailable bool      `json:"pricesAvailable"`
	Plans           []PlanDTO `json:"plans"`
	// PayOrigin is where buying continues ("" while billing is off); the
	// web app only navigates to links of this origin.
	PayOrigin string `json:"payOrigin"`
	// Sales is the contact for a custom plan (sales.go), also while billing is off.
	Sales SalesDTO `json:"sales"`
	// Founding is the founding offer for Business (founding.go): the
	// prices and the places left; nil while there are no founding prices.
	Founding *FoundingDTO `json:"founding"`
	// Trial: the 14-day Business trial is offered (trial.go).
	Trial struct {
		Enabled bool `json:"enabled"`
		Days    int  `json:"days"`
	} `json:"trial"`
}

func (s *service) plans(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	def, err := s.st.DefaultTier(ctx)
	if err != nil {
		return err
	}
	defLimits, err := s.limitsOf(ctx, def)
	if err != nil {
		return err
	}
	out := PlansDTO{Enabled: s.enabled(), Currency: "eur", Plans: []PlanDTO{{ID: "free", TierName: def.Name,
		Limits: defLimits, Prices: []PriceDTO{}}}}
	if out.Sales, err = Sales(ctx, s.st, s.a.Cfg.PublicURLHost()); err != nil {
		return err
	}
	if !s.enabled() {
		httpapi.JSON(w, http.StatusOK, out)
		return nil
	}
	out.PayOrigin = s.cfg.payOrigin
	out.Trial.Enabled, out.Trial.Days = s.trialEnabled(ctx), TrialDays
	prices, founding, ok := s.cat.getAll(ctx)
	out.PricesAvailable = ok
	if out.Founding, err = s.foundingOffer(ctx, founding); err != nil {
		return err
	}
	for _, p := range s.cfg.plans {
		t, err := s.st.TierByName(ctx, p.Key)
		if errors.Is(err, store.ErrNotFound) {
			continue // the admin view lists it as a problem
		} else if err != nil {
			return err
		}
		limits, err := s.limitsOf(ctx, t)
		if err != nil {
			return err
		}
		dto := PlanDTO{ID: p.Key, TierName: t.Name, Paid: true, BulkEligible: BulkPlans[p.Key], Limits: limits, Prices: []PriceDTO{}}
		for _, pr := range prices[p.Key] {
			dto.Prices = append(dto.Prices, PriceDTO{Interval: pr.Interval, Amount: pr.Amount, Currency: pr.Currency})
			if pr.Currency != "" {
				out.Currency = pr.Currency
			}
		}
		if ok && len(dto.Prices) == 0 {
			continue // nothing to buy: misconfigured at Stripe (admin view)
		}
		out.Plans = append(out.Plans, dto)
	}
	// Plain public data, the same for everyone: a short browser cache.
	w.Header().Set("Cache-Control", "public, max-age=60")
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

// planKeyOfTier names an account's plan: "free" for the default tier, else
// the tier's name (the plan key for a plan's tier, or a tier set by hand).
func planKeyOfTier(t *store.Tier) string {
	if t.IsDefault {
		return "free"
	}
	return t.Name
}

// stripeErr shortens an SDK error for the log: type, code, status and the
// request id, never a request body or a key.
func stripeErr(err error) string {
	var se *stripe.Error
	if errors.As(err, &se) {
		parts := []string{"stripe"}
		for _, v := range []string{string(se.Type), string(se.Code), http.StatusText(se.HTTPStatusCode), se.RequestID} {
			if v != "" {
				parts = append(parts, v)
			}
		}
		return strings.Join(parts, " ")
	}
	if err == nil {
		return ""
	}
	msg := err.Error()
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return msg
}

// alreadyEnded reports Stripe's 400 for expiring a Checkout Session that is
// already expired or complete: nothing left to do.
func alreadyEnded(err error) bool {
	var se *stripe.Error
	if !errors.As(err, &se) || se.HTTPStatusCode != http.StatusBadRequest {
		return false
	}
	m := strings.ToLower(se.Msg)
	return strings.Contains(m, "expired") || strings.Contains(m, "complete")
}

// isMissing reports Stripe's "No such …" (404 resource_missing).
func isMissing(err error) bool {
	var se *stripe.Error
	return errors.As(err, &se) && (se.Code == stripe.ErrorCodeResourceMissing || se.HTTPStatusCode == http.StatusNotFound)
}
