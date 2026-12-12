package billing

import (
	"context"
	"errors"
	"net/http"
	"time"

	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// AdminSubscriptionDTO is one subscription on the admin user page.
type AdminSubscriptionDTO struct {
	ID                string     `json:"id"`
	Plan              string     `json:"plan"`
	Status            string     `json:"status"`
	Interval          string     `json:"interval"`
	CurrentPeriodEnd  *time.Time `json:"currentPeriodEnd"`
	CancelAtPeriodEnd bool       `json:"cancelAtPeriodEnd"`
	CancelAt          *time.Time `json:"cancelAt"`
	UpdatedAt         time.Time  `json:"updatedAt"`
}

// RiskDTO is a dispute, refund or early fraud warning.
type RiskDTO struct {
	Kind     string    `json:"kind"`
	ObjectID string    `json:"objectId"`
	Amount   int64     `json:"amount"`
	Currency string    `json:"currency"`
	Reason   string    `json:"reason"`
	At       time.Time `json:"at"`
}

// AdminUserDTO is GET /api/admin/users/{id}/billing (web: features/admin/types.ts).
type AdminUserDTO struct {
	CustomerID    string                 `json:"customerId"`
	DashboardURL  string                 `json:"dashboardUrl"`
	Managed       bool                   `json:"managed"`
	AppliedTier   string                 `json:"appliedTier"`
	CanManage     bool                   `json:"canManage"`
	Subscriptions []AdminSubscriptionDTO `json:"subscriptions"`
	Risks         []RiskDTO              `json:"risks"`
}

// dashboardURL links the customer's page in the Stripe Dashboard (the
// admin signs in there; the link itself carries only the id).
func (s *service) dashboardURL(customerID string) string {
	if customerID == "" {
		return ""
	}
	if s.cfg.mode == "live" {
		return "https://dashboard.stripe.com/customers/" + customerID
	}
	return "https://dashboard.stripe.com/test/customers/" + customerID
}

// mayManage: administrators, on accounts below them, and on their own (as
// they may set their own plan on the user page).
func mayManage(me, target *store.User) bool {
	return me != nil && me.Can(store.PermAdmin) && (me.ID == target.ID || me.MayActOn(target))
}

func (s *service) adminUser(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	// The team sees billing of accounts below them and their own.
	target, err := s.a.API.SeeAccount(ctx, id)
	if err != nil {
		return err
	}
	dto, err := s.adminDTO(ctx, httpapi.UserFrom(ctx), target)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, dto)
	return nil
}

func (s *service) adminDTO(ctx context.Context, me, target *store.User) (*AdminUserDTO, error) {
	out := &AdminUserDTO{Subscriptions: []AdminSubscriptionDTO{}, Risks: []RiskDTO{}}
	c, err := s.customerOfUser(ctx, target.ID)
	switch {
	case err == nil:
		out.CustomerID, out.Managed = c.CustomerID, c.Managed
		out.DashboardURL = s.dashboardURL(c.CustomerID)
		out.CanManage = mayManage(me, target)
		if c.AppliedTierID != 0 {
			if t, err := s.st.TierByID(ctx, c.AppliedTierID); err == nil {
				out.AppliedTier = t.Name
			}
		}
	case !errors.Is(err, store.ErrNotFound):
		return nil, err
	}
	subs, err := s.subscriptions(ctx, target.ID)
	if err != nil {
		return nil, err
	}
	for _, r := range subs {
		out.Subscriptions = append(out.Subscriptions, AdminSubscriptionDTO{ID: r.ID, Plan: r.Plan, Status: r.Status,
			Interval: r.Interval, CurrentPeriodEnd: msPtr(r.CurrentPeriodEnd), CancelAtPeriodEnd: r.CancelAtPeriodEnd,
			CancelAt: msPtr(r.CancelAt), UpdatedAt: time.UnixMilli(r.UpdatedAt).UTC()})
	}
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT kind, object_id, amount, currency, reason, created_at FROM billing_risks
		WHERE user_id = ? ORDER BY created_at DESC LIMIT 50`, target.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var x RiskDTO
		var at int64
		if err := rows.Scan(&x.Kind, &x.ObjectID, &x.Amount, &x.Currency, &x.Reason, &at); err != nil {
			return nil, err
		}
		x.At = time.UnixMilli(at).UTC()
		out.Risks = append(out.Risks, x)
	}
	return out, rows.Err()
}

func (s *service) adminSetManaged(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	me := httpapi.UserFrom(ctx)
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Managed *bool `json:"managed"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if in.Managed == nil {
		return httpapi.Invalid(map[string]string{"managed": "true or false"})
	}
	// Like the plan on the user page: one's own account, or one below.
	var target *store.User
	if id == me.ID {
		target, err = s.st.UserByID(ctx, id)
	} else {
		target, err = s.a.API.ActOn(ctx, id)
	}
	if err != nil {
		return err
	}
	if _, err := s.customerOfUser(ctx, id); errors.Is(err, store.ErrNotFound) {
		return httpapi.Conflict("no_customer", "This account has no Stripe customer.")
	} else if err != nil {
		return err
	}
	changed, err := s.setManaged(ctx, me.ID, id, *in.Managed)
	if err != nil {
		return err
	}
	if changed && *in.Managed {
		// Hand it back: the subscription decides again, right now.
		c, err := s.customerOfUser(ctx, id)
		if err != nil {
			return err
		}
		s.syncMu.Lock()
		err = s.syncCustomer(ctx, c.CustomerID)
		s.syncMu.Unlock()
		if err != nil {
			s.log.Warn("billing: sync after handing the tier back", "err", stripeErr(err))
			return errUnavailable
		}
	}
	dto, err := s.adminDTO(ctx, me, target)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, dto)
	return nil
}

// OverviewDTO is GET /api/admin/billing.
type OverviewDTO struct {
	Configured    bool              `json:"configured"`
	Mode          string            `json:"mode"`
	PayOrigin     string            `json:"payOrigin"`
	LastEventAt   *time.Time        `json:"lastEventAt"`
	Plans         []OverviewPlanDTO `json:"plans"`
	Subscriptions struct {
		Active   int64 `json:"active"`
		Trialing int64 `json:"trialing"`
		PastDue  int64 `json:"pastDue"`
		Unpaid   int64 `json:"unpaid"`
		Canceled int64 `json:"canceled"`
	} `json:"subscriptions"`
	// Voluntary support payments of the last 30 days (support.go).
	Support SupportOverviewDTO `json:"support"`
	// Founding places (founding.go): the counts, and the founding prices
	// (empty while setup-catalog has not made them: no founding offer).
	Founding       FoundingCounts `json:"founding"`
	FoundingPrices []PriceDTO     `json:"foundingPrices"`
	// Trial: the switch (PUT /api/admin/billing/trial) and the trials
	// running now.
	Trial struct {
		Enabled bool  `json:"enabled"`
		Active  int64 `json:"active"`
		Total   int64 `json:"total"`
	} `json:"trial"`
	Problems []string `json:"problems"`
}

// OverviewPlanDTO is one configured plan.
type OverviewPlanDTO struct {
	Plan       string     `json:"plan"`
	ProductID  string     `json:"productId"`
	TierExists bool       `json:"tierExists"`
	Prices     []PriceDTO `json:"prices"`
}

func (s *service) adminOverview(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	out := OverviewDTO{Configured: true, Mode: s.cfg.mode, PayOrigin: s.cfg.payOrigin, Plans: []OverviewPlanDTO{}, Problems: []string{}}
	if !s.operator(ctx).complete() {
		out.Problems = append(out.Problems, "The operator data (name, postal address, e-mail) is not complete in Admin → Legal: "+
			"no plan can be booked until it is (the contract confirmation names the provider).")
	}
	if r.URL.Query().Get("refresh") == "1" {
		s.cat.forget()
	}
	prices, founding, ok := s.cat.getAll(ctx)
	if !ok {
		out.Problems = append(out.Problems, "Prices cannot be read from Stripe right now (API key, permissions or network).")
	}
	var err error
	if out.Founding, err = foundingCounts(ctx, s.st.Reader()); err != nil {
		return err
	}
	out.Trial.Enabled = s.trialEnabled(ctx)
	nowMs := s.now().UnixMilli()
	if err := s.st.Reader().QueryRowContext(ctx, `SELECT COALESCE(sum(revoked_at = 0 AND starts_at <= ? AND ends_at > ?), 0), count(*)
		FROM tier_grants WHERE source = 'trial'`, nowMs, nowMs).Scan(&out.Trial.Active, &out.Trial.Total); err != nil {
		return err
	}
	out.FoundingPrices = []PriceDTO{}
	for _, iv := range []string{IntervalMonth, IntervalYear} {
		if p, found := founding[iv]; found {
			out.FoundingPrices = append(out.FoundingPrices, PriceDTO{Interval: iv, Amount: p.Amount, Currency: p.Currency})
		}
	}
	for _, p := range s.cfg.plans {
		dto := OverviewPlanDTO{Plan: p.Key, ProductID: p.ProductID, Prices: []PriceDTO{}}
		if _, err := s.st.TierByName(ctx, p.Key); err == nil {
			dto.TierExists = true
		} else if errors.Is(err, store.ErrNotFound) {
			out.Problems = append(out.Problems, "No tier named \""+p.Key+"\": create it on this page or fix "+EnvPlans+".")
		} else {
			return err
		}
		for _, pr := range prices[p.Key] {
			dto.Prices = append(dto.Prices, PriceDTO{Interval: pr.Interval, Amount: pr.Amount, Currency: pr.Currency})
		}
		if ok && len(dto.Prices) == 0 {
			out.Problems = append(out.Problems, "The product "+p.ProductID+" has no active monthly or yearly price.")
		}
		out.Plans = append(out.Plans, dto)
	}
	if err := s.supportOverview(ctx, &out, ok); err != nil {
		return err
	}
	var last int64
	if err := s.st.Reader().QueryRowContext(ctx, `SELECT COALESCE(max(received_at), 0) FROM billing_events`).Scan(&last); err != nil {
		return err
	}
	out.LastEventAt = msPtr(last)
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT status, count(*) FROM billing_subscriptions GROUP BY status`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var st string
		var n int64
		if err := rows.Scan(&st, &n); err != nil {
			return err
		}
		switch st {
		case statusActive:
			out.Subscriptions.Active = n
		case statusTrialing:
			out.Subscriptions.Trialing = n
		case statusPastDue:
			out.Subscriptions.PastDue = n
		case statusUnpaid:
			out.Subscriptions.Unpaid = n
		case statusCanceled:
			out.Subscriptions.Canceled = n
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}
