package billing

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/stripe/stripe-go/v87"

	"uplancemail/internal/events"
	"uplancemail/internal/store"
)

// Subscription states (Stripe's).
const (
	statusActive            = "active"
	statusTrialing          = "trialing"
	statusPastDue           = "past_due"
	statusUnpaid            = "unpaid"
	statusCanceled          = "canceled"
	statusIncomplete        = "incomplete"
	statusIncompleteExpired = "incomplete_expired"
	statusPaused            = "paused"
)

// entitles reports whether a subscription in this state keeps its plan:
// active and trialing, and past_due while Stripe retries the payment
// (Smart Retries / dunning decide when it becomes unpaid or canceled).
// unpaid, canceled, incomplete_expired, incomplete and paused do not.
func entitles(status string) bool {
	return status == statusActive || status == statusTrialing || status == statusPastDue
}

// customerRow is billing_customers.
type customerRow struct {
	UserID        int64
	CustomerID    string
	Managed       bool
	AppliedTierID int64 // 0 = none
	SkippedTierID int64
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func customerBy(ctx context.Context, q queryRower, col string, v any) (*customerRow, error) {
	var c customerRow
	var applied, skipped sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT user_id, customer_id, managed, applied_tier_id, skipped_tier_id
		FROM billing_customers WHERE `+col+` = ?`, v).Scan(&c.UserID, &c.CustomerID, &c.Managed, &applied, &skipped)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	c.AppliedTierID, c.SkippedTierID = applied.Int64, skipped.Int64
	return &c, nil
}

func (s *service) customerOfUser(ctx context.Context, userID int64) (*customerRow, error) {
	return customerBy(ctx, s.st.Reader(), "user_id", userID)
}

// link records that a Stripe customer pays for an account. A customer
// already linked to another account, or an account that already has
// another customer, is left as it is and the admins are told: it needs a
// person (refund the duplicate, or move it by hand).
func (s *service) link(ctx context.Context, userID int64, customerID string) (linked bool, err error) {
	var conflict string
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		conflict = ""
		if c, err := customerBy(ctx, tx, "customer_id", customerID); err == nil {
			if c.UserID != userID {
				conflict = "customer_taken"
			}
			return nil // already linked
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if _, err := customerBy(ctx, tx, "user_id", userID); err == nil {
			conflict = "second_customer"
			return nil
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		u, err := tx.UserByID(ctx, userID)
		if err != nil {
			return err
		}
		// Billing manages the tier of an account on the default tier or on a
		// plan's tier; a tier somebody chose by hand (a partner, the team)
		// stays theirs.
		managed := true
		cur, err := tx.TierByID(ctx, u.TierID)
		if err != nil {
			return err
		}
		if _, _, isPlan := s.cfg.plan(cur.Name); !cur.IsDefault && !isPlan {
			managed = false
		}
		now := tx.Now()
		if _, err := tx.ExecContext(ctx, `INSERT INTO billing_customers (user_id, customer_id, managed, applied_tier_id, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?)`, userID, customerID, managed, cur.ID, now, now); err != nil {
			return err
		}
		linked = true
		if err := tx.Audit(ctx, store.AuditEntry{Actor: "stripe", Action: "billing.link", Target: u.Email,
			Detail: map[string]any{"customer": customerID, "managed": managed}}); err != nil {
			return err
		}
		if !managed {
			return tx.Audit(ctx, store.AuditEntry{Actor: "stripe", Action: "billing.unmanaged", Target: u.Email,
				Detail: map[string]any{"reason": "custom_tier", "tier": cur.Name}})
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	switch conflict {
	case "customer_taken":
		s.attention(ctx, userID, "A Stripe customer that already pays for another account completed a checkout for this one. Nothing was changed; check both accounts in the Stripe Dashboard.")
	case "second_customer":
		s.attention(ctx, userID, "This account completed a second checkout as a new Stripe customer ("+customerID+"). Only the first customer is linked: cancel and refund the duplicate subscription in the Stripe Dashboard.")
	}
	return linked, nil
}

// userOfCustomer finds the account a customer pays for. Unknown customers
// (the first events of a new one can arrive before checkout.session.completed)
// are looked up through their Checkout Sessions, whose client_reference_id
// is the token of our pending checkout.
func (s *service) userOfCustomer(ctx context.Context, customerID string) (int64, error) {
	if c, err := customerBy(ctx, s.st.Reader(), "customer_id", customerID); err == nil {
		return c.UserID, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return 0, err
	}
	params := &stripe.CheckoutSessionListParams{Customer: stripe.String(customerID)}
	params.Limit = stripe.Int64(20)
	params.Single = true
	for cs, err := range s.sc.V1CheckoutSessions.List(ctx, params).All(ctx) {
		if err != nil {
			return 0, err
		}
		if cs == nil || cs.ClientReferenceID == "" || cs.Mode != stripe.CheckoutSessionModeSubscription {
			continue
		}
		uid, err := s.checkoutUser(ctx, cs.ClientReferenceID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		} else if err != nil {
			return 0, err
		}
		// Note the subscription this checkout started before linking: the
		// contract confirmation sent by the sync that follows finds the
		// consent given on the payment page through it (consentOf).
		if err := s.noteCheckoutSubscription(ctx, cs); err != nil {
			return 0, err
		}
		if _, err := s.link(ctx, uid, customerID); err != nil {
			return 0, err
		}
		if c, err := customerBy(ctx, s.st.Reader(), "customer_id", customerID); err == nil {
			return c.UserID, nil
		}
		return 0, nil // linking was refused (conflict, admins told)
	}
	return 0, nil
}

// noteCheckoutSubscription records a completed Checkout Session's id and
// subscription on our checkout row (only if none is recorded yet).
func (s *service) noteCheckoutSubscription(ctx context.Context, cs *stripe.CheckoutSession) error {
	if cs.Subscription == nil || cs.Subscription.ID == "" {
		return nil
	}
	return s.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE billing_checkouts SET session_id = ?, subscription_id = ? WHERE token = ? AND subscription_id = ''`,
			cs.ID, cs.Subscription.ID, cs.ClientReferenceID)
		return err
	})
}

func (s *service) checkoutUser(ctx context.Context, token string) (int64, error) {
	var uid int64
	err := s.st.Reader().QueryRowContext(ctx, `SELECT user_id FROM billing_checkouts WHERE token = ?`, token).Scan(&uid)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, store.ErrNotFound
	}
	return uid, err
}

// syncCustomer reads every subscription of the customer from Stripe (the
// authoritative state: events may arrive late, twice or out of order) and
// sets the account's tier from it.
func (s *service) syncCustomer(ctx context.Context, customerID string) error {
	if customerID == "" {
		return nil
	}
	uid, err := s.userOfCustomer(ctx, customerID)
	if err != nil {
		return err
	}
	if uid == 0 {
		s.log.Info("billing: event for a customer without an account here")
		return nil
	}
	params := &stripe.SubscriptionListParams{Customer: stripe.String(customerID), Status: stripe.String("all")}
	params.Limit = stripe.Int64(100)
	var subs []subRow
	for sub, err := range s.sc.V1Subscriptions.List(ctx, params).All(ctx) {
		if err != nil {
			return err
		}
		if sub != nil {
			row := s.subRowOf(uid, sub)
			// § 309 Nr. 9 BGB: a yearly plan does not renew by another year;
			// after the first year it continues monthly (yearly.go).
			if row.ScheduleID == "" && s.needsYearlyTail(&row) {
				s.ensureYearlyTail(ctx, uid, &row)
			}
			if row.ScheduleID != "" && entitles(row.Status) {
				if err := s.readSchedule(ctx, &row); err != nil {
					return err
				}
			}
			subs = append(subs, row)
		}
	}
	return s.apply(ctx, uid, subs)
}

// subRow is billing_subscriptions.
type subRow struct {
	ID                string
	UserID            int64
	Status            string
	Plan              string
	ProductID         string
	PriceID           string
	Interval          string
	CurrentPeriodEnd  int64 // unix ms
	CancelAtPeriodEnd bool
	CancelAt          int64 // unix ms
	UpdatedAt         int64
	ItemID            string // the subscription item (plan changes swap its price)
	Amount            int64  // per interval, minor units
	Currency          string
	PendingUpdate     bool   // an upgrade waits for its payment
	ScheduleID        string // a subscription schedule manages it
	ScheduledPlan     string // what the schedule changes to at ScheduledAt
	ScheduledInterval string
	ScheduledAt       int64 // unix ms, 0 = nothing scheduled
	StartedAt         int64 // unix ms: the conclusion (Stripe's start_date)
	PeriodStart       int64 // unix ms: start of the current period
	ConfirmedAt       int64
}

func (s *service) subRowOf(uid int64, sub *stripe.Subscription) subRow {
	r := subRow{ID: sub.ID, UserID: uid, Status: string(sub.Status), CancelAtPeriodEnd: sub.CancelAtPeriodEnd,
		CancelAt: sub.CancelAt * 1000, PendingUpdate: sub.PendingUpdate != nil, StartedAt: sub.StartDate * 1000}
	if sub.Schedule != nil {
		r.ScheduleID = sub.Schedule.ID
	}
	if sub.Items != nil {
		// One item per subscription (Checkout with one line item; the
		// portal swaps it). The highest plan wins if there are more; an
		// item of a product we do not sell ranks -1, below every plan.
		best := -2
		for _, it := range sub.Items.Data {
			if it == nil || it.Price == nil {
				continue
			}
			prod := ""
			if it.Price.Product != nil {
				prod = it.Price.Product.ID
			}
			plan := s.cfg.planOfProduct(prod)
			if rk := s.cfg.rank(plan); rk > best {
				best = rk
				r.Plan, r.ProductID, r.PriceID, r.ItemID = plan, prod, it.Price.ID, it.ID
				r.Amount, r.Currency = it.Price.UnitAmount*max(it.Quantity, 1), string(it.Price.Currency)
				if it.Price.Recurring != nil {
					r.Interval = string(it.Price.Recurring.Interval)
				}
			}
			if ps := it.CurrentPeriodStart * 1000; ps > r.PeriodStart {
				r.PeriodStart = ps
			}
			if pe := it.CurrentPeriodEnd * 1000; pe > r.CurrentPeriodEnd {
				r.CurrentPeriodEnd = pe
			}
		}
	}
	return r
}

// apply stores the subscriptions and sets the tier: the highest plan of the
// subscriptions that entitle (entitles), else the default tier.
func (s *service) apply(ctx context.Context, uid int64, subs []subRow) error {
	desired, status := "", ""
	var best *subRow
	for i, r := range subs {
		if r.Plan != "" && entitles(r.Status) && s.cfg.rank(r.Plan) > s.cfg.rank(desired) {
			desired, status, best = r.Plan, r.Status, &subs[i]
		}
	}
	if desired == "" && len(subs) > 0 {
		status = subs[0].Status
	}
	// The founding prices, to notice a founding subscription moved to
	// another price (nil while Stripe cannot be read: nothing ends then).
	_, founding, _ := s.cat.getAll(ctx)
	var notice string
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		notice = ""
		now := tx.Now()
		for _, r := range subs {
			if _, err := tx.ExecContext(ctx, `INSERT INTO billing_subscriptions (subscription_id, user_id, status, plan, product_id,
				price_id, interval, current_period_end, cancel_at_period_end, cancel_at, updated_at, item_id, amount, currency, pending_update,
				schedule_id, scheduled_plan, scheduled_interval, scheduled_at, started_at, period_start) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (subscription_id) DO UPDATE SET user_id = excluded.user_id, status = excluded.status, plan = excluded.plan,
				product_id = excluded.product_id, price_id = excluded.price_id, interval = excluded.interval,
				current_period_end = excluded.current_period_end, cancel_at_period_end = excluded.cancel_at_period_end,
				cancel_at = excluded.cancel_at, updated_at = excluded.updated_at, item_id = excluded.item_id, amount = excluded.amount,
				currency = excluded.currency, pending_update = excluded.pending_update, schedule_id = excluded.schedule_id,
				scheduled_plan = excluded.scheduled_plan, scheduled_interval = excluded.scheduled_interval, scheduled_at = excluded.scheduled_at,
				started_at = excluded.started_at, period_start = excluded.period_start`,
				r.ID, uid, r.Status, r.Plan, r.ProductID, r.PriceID, r.Interval, r.CurrentPeriodEnd, r.CancelAtPeriodEnd, r.CancelAt, now,
				r.ItemID, r.Amount, r.Currency, r.PendingUpdate, r.ScheduleID, r.ScheduledPlan, r.ScheduledInterval, r.ScheduledAt, r.StartedAt, r.PeriodStart); err != nil {
				return err
			}
		}
		if err := s.settleFounding(ctx, tx, subs, founding); err != nil {
			return err
		}
		var err error
		// The contract confirmation comes first (§ 312f Abs. 2 BGB: before
		// the service starts), in the same transaction as the plan.
		if best != nil && (best.Status == statusActive || best.Status == statusTrialing) {
			u, err := tx.UserByID(ctx, uid)
			if err != nil {
				return err
			}
			if err := s.confirmContract(ctx, tx, u, best); err != nil {
				return err
			}
		}
		notice, err = s.applyTier(ctx, tx, uid, desired, status)
		tx.Emit(events.Event{Type: EventChanged, UserID: uid})
		return err
	})
	if err != nil {
		return err
	}
	if notice != "" {
		s.attention(ctx, uid, notice)
	}
	return nil
}

// applyTier moves the account to the tier of plan ("" = the default tier)
// if billing manages it. It returns a notice for the admins when a person's
// choice stands in the way.
//
// Precedence (docs/BILLING.md): billing changes the tier only while the
// account is managed and still on the tier billing set last. A tier set by
// hand since then ends the management (audited); while unmanaged, a tier the
// subscription would want is only recorded ("billing.tier_skipped") and the
// admins are told once.
func (s *service) applyTier(ctx context.Context, tx *store.Tx, uid int64, plan, status string) (string, error) {
	c, err := customerBy(ctx, tx, "user_id", uid)
	if err != nil {
		return "", err
	}
	u, err := tx.UserByID(ctx, uid)
	if err != nil {
		return "", err
	}
	want, err := tx.DefaultTier(ctx)
	if err != nil {
		return "", err
	}
	if plan != "" {
		var id int64
		err := tx.QueryRowContext(ctx, `SELECT id FROM tiers WHERE name = ?`, plan).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			s.log.Warn("billing: the tier of a plan is missing", "plan", plan)
			return fmt.Sprintf("The plan %q has no tier of that name, so the account's tier was not changed. Create or rename the tier on /admin/tiers.", plan), nil
		} else if err != nil {
			return "", err
		}
		if want, err = tx.TierByID(ctx, id); err != nil {
			return "", err
		}
	}
	cur, err := tx.TierByID(ctx, u.TierID)
	if err != nil {
		return "", err
	}
	now := tx.Now()
	if c.Managed && c.AppliedTierID != 0 && c.AppliedTierID != u.TierID {
		// Changed by hand since billing set it (e.g. on the CLI).
		c.Managed = false
		if _, err := tx.ExecContext(ctx, `UPDATE billing_customers SET managed = 0, skipped_tier_id = NULL, updated_at = ? WHERE user_id = ?`, now, uid); err != nil {
			return "", err
		}
		if err := tx.Audit(ctx, store.AuditEntry{Actor: "stripe", Action: "billing.unmanaged", Target: u.Email,
			Detail: map[string]any{"reason": "manual_change", "tier": cur.Name}}); err != nil {
			return "", err
		}
		c.SkippedTierID = 0
	}
	if !c.Managed {
		if want.ID == u.TierID || want.ID == c.SkippedTierID {
			return "", nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE billing_customers SET skipped_tier_id = ?, updated_at = ? WHERE user_id = ?`, want.ID, now, uid); err != nil {
			return "", err
		}
		if err := tx.Audit(ctx, store.AuditEntry{Actor: "stripe", Action: "billing.tier_skipped", Target: u.Email,
			Detail: map[string]any{"tier": cur.Name, "wanted": want.Name, "status": status}}); err != nil {
			return "", err
		}
		return fmt.Sprintf("The subscription (%s) would put this account on the tier %q, but its tier %q was set by hand, so it was left alone. "+
			"To let the subscription decide again, switch \"Tarif über Stripe-Abo steuern\" on on the user page.", or(status, "none"), want.Name, cur.Name), nil
	}
	if want.ID != u.TierID {
		// The plan's quota comes with the plan; going back to the default
		// tier also brings back its quota. Nothing is deleted: an account
		// over quota behaves like any other (no new mail until there is room).
		if err := tx.SetUserTier(ctx, uid, want.ID, true); err != nil {
			return "", err
		}
		if err := tx.Audit(ctx, store.AuditEntry{Actor: "stripe", Action: "billing.tier", Target: u.Email,
			Detail: map[string]any{"from": cur.Name, "to": want.Name, "status": status}}); err != nil {
			return "", err
		}
	}
	notice := ""
	if _, _, wasPlan := s.cfg.plan(cur.Name); wasPlan && want.ID != u.TierID && !BulkPlans[want.Name] {
		// Bulk sending came with the plan (an approved Business Pro
		// customer): its pool, trusted flag and pool limits end with it, or
		// the account would keep sending in bulk on the free tier.
		g, err := tx.ClearBulkSending(ctx, uid)
		if err != nil {
			return "", err
		}
		if g.Any() {
			if err := tx.Audit(ctx, store.AuditEntry{Actor: "stripe", Action: "billing.bulk_cleared", Target: u.Email,
				Detail: map[string]any{"accounts": g.Accounts, "pools": g.Pools, "trusted": g.Trusted, "poolLimits": g.PoolLimits, "tier": want.Name}}); err != nil {
				return "", err
			}
			notice = fmt.Sprintf("The plan ended or changed to one without bulk sending (now %q): its bulk sending grants were taken back "+
				"from %d account(s): %d sending pool(s), %d trusted-sender flag(s), %d pool limit(s). Grant them again on the user page if that is right.",
				want.Name, g.Accounts, g.Pools, g.Trusted, g.PoolLimits)
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE billing_customers SET applied_tier_id = ?, skipped_tier_id = NULL, updated_at = ? WHERE user_id = ?`,
		want.ID, now, uid)
	return notice, err
}

func or(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// ManualTierChange records that a person set the account's tier by hand
// (the admin user page): billing stops managing it, so the next event does
// not undo the choice. actorID is the signed-in administrator. An account
// without a Stripe customer is not affected.
func ManualTierChange(ctx context.Context, st *store.Store, actorID, userID int64) error {
	return st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE billing_customers SET managed = 0, skipped_tier_id = NULL, updated_at = ?
			WHERE user_id = ? AND managed = 1`, tx.Now(), userID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		u, err := tx.UserByID(ctx, userID)
		if err != nil {
			return err
		}
		return tx.Audit(ctx, store.AuditEntry{UserID: actorID, Actor: "web", Action: "billing.unmanaged", Target: u.Email,
			Detail: map[string]any{"reason": "admin"}})
	})
}

// setManaged is the admin's switch. Turning it on makes the current tier
// the one billing "set", so the sync that follows may change it.
func (s *service) setManaged(ctx context.Context, actorID, userID int64, managed bool) (bool, error) {
	changed := false
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		changed = false
		c, err := customerBy(ctx, tx, "user_id", userID)
		if err != nil {
			return err
		}
		if c.Managed == managed {
			return nil
		}
		u, err := tx.UserByID(ctx, userID)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE billing_customers SET managed = ?, applied_tier_id = ?, skipped_tier_id = NULL,
			updated_at = ? WHERE user_id = ?`, managed, u.TierID, tx.Now(), userID); err != nil {
			return err
		}
		changed = true
		action := "billing.unmanaged"
		if managed {
			action = "billing.managed"
		}
		return tx.Audit(ctx, store.AuditEntry{UserID: actorID, Actor: "web", Action: action, Target: u.Email,
			Detail: map[string]any{"reason": "admin"}})
	})
	return changed, err
}

// ---------------------------------------------------------------- admin notices

// attention tells every administrator about something billing could not
// decide alone (internal/notify "billing.attention"). The text names no
// person: the alert links the account.
func (s *service) attention(ctx context.Context, userID int64, message string) {
	s.toAdmins(ctx, EventAttention, map[string]any{"userId": userID, "message": message})
}

func (s *service) toAdmins(ctx context.Context, typ string, data map[string]any) {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT id FROM users WHERE is_admin = 1 AND status = 'active'`)
	if err != nil {
		s.log.Warn("billing: cannot list admins", "err", err)
		return
	}
	defer rows.Close()
	var evs []events.Event
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			evs = append(evs, events.Event{Type: events.Type(typ), UserID: id, Data: data})
		}
	}
	if len(evs) > 0 {
		s.a.Bus.Publish(evs...)
	}
}
