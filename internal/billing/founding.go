package billing

// Founding customers (docs/BILLING.md "Founding price"): the first
// FoundingSlots Business subscriptions pay the founding price (15 € a month
// or 150 € a year: the prices with the lookup keys
// uplance_business_founding_monthly|yearly on the Business product, made by
// "billing setup-catalog") for as long as that subscription stays on
// Business.
//
//   - A slot is reserved when a founding checkout starts (the Checkout
//     Session then expires after foundingCheckoutTTL, and so does the
//     reservation), held when the checkout completes, consumed when the
//     subscription becomes active, and released when the session expires
//     or the subscription never becomes active. Every slot that is not
//     released counts, so consumed + reserved never exceeds the limit: the
//     count and the new row are one write transaction (store.Write runs one
//     writer at a time). An expired reservation is released only after
//     Stripe confirms the session did not complete (the worker), never by
//     the clock alone.
//   - Monthly <-> yearly within Business keeps the founding price (the
//     other founding price is used; a yearly term again continues monthly
//     at the founding monthly price, yearly.go). An upgrade to Business Pro,
//     a subscription that ends, or a price changed by hand to a normal one
//     ends it for good: the slot stays consumed ("ended"), it is not given
//     back, and the account cannot take another one. The slot records the
//     founding price its subscription runs on (price_id): a new founding
//     price (setup-catalog run again with another amount) or an archived
//     one never ends existing founding subscriptions. Cancelling at the
//     period end ends it when the subscription ends; resuming before that
//     keeps it (the subscription never ended).
//   - Checkout picks the founding price by itself while places are left
//     (only for Business; an account that ever had a founding slot gets the
//     normal price).

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"

	"github.com/stripe/stripe-go/v87"

	"uplancemail/internal/store"
)

// FoundingPlan is the plan the founding price is for.
const FoundingPlan = "business"

// FoundingSlots is how many founding subscriptions there are.
const FoundingSlots = 50

// foundingLimit is FoundingSlots (tests lower it).
var foundingLimit = FoundingSlots

// foundingCheckoutTTL is how long a founding Checkout Session (and its
// reservation) stays open. Stripe allows 30 minutes to 24 hours: close to
// the minimum (a minute over, so the request never falls below it), since
// a reservation holds a place for everyone else.
var foundingCheckoutTTL = 31 * time.Minute

// foundingUnpaidPerDay is how many founding reservations an account may let
// expire unpaid (a checkout left open until it ran out) within 24 hours;
// after that its checkouts get the normal price until the day has passed.
// A checkout replaced by the same buyer's next one (switching between
// monthly and yearly, a reload) or a subscription that never became active
// (a declined payment) does not count: both free the place at once. With
// one open reservation per account, this bounds how long throwaway
// accounts can keep places from real buyers (docs/BILLING.md).
const foundingUnpaidPerDay = 3

// foundingReservationsPerDay bounds all founding reservations of an account
// that ended unpaid within 24 hours, replaced ones included, so reopening
// checkout before each session runs out cannot hold a place all day. An
// honest buyer switching between monthly and yearly stays far below it.
const foundingReservationsPerDay = 10

// FoundingLookupKey is the lookup key of the founding price for interval.
func FoundingLookupKey(interval string) string {
	return "uplance_" + FoundingPlan + "_founding_" + interval + "ly"
}

func isFoundingKey(lk string) bool {
	return lk != "" && (lk == FoundingLookupKey(IntervalMonth) || lk == FoundingLookupKey(IntervalYear))
}

// Founding slot states (billing_founding_slots.state).
const (
	slotReserved = "reserved"
	slotHeld     = "held"
	slotConsumed = "consumed"
	slotEnded    = "ended"
	slotReleased = "released"
)

// foundingPrice is the founding price for interval (ok false while it does
// not exist at Stripe).
func (c *catalog) foundingPrice(ctx context.Context, interval string) (planPrice, bool, error) {
	_, founding, ok := c.getAll(ctx)
	if !ok {
		return planPrice{}, false, errStripeUnavailable
	}
	p, found := founding[interval]
	return p, found, nil
}

// FoundingCounts are the slots by state (the admin overview).
type FoundingCounts struct {
	Limit    int `json:"limit"`
	Reserved int `json:"reserved"`
	Held     int `json:"held"`
	Consumed int `json:"consumed"`
	Ended    int `json:"ended"`
	Left     int `json:"left"`
}

func foundingCounts(ctx context.Context, q queryer) (FoundingCounts, error) {
	out := FoundingCounts{Limit: foundingLimit}
	rows, err := q.QueryContext(ctx, `SELECT state, count(*) FROM billing_founding_slots WHERE state <> 'released' GROUP BY state`)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	used := 0
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return out, err
		}
		used += n
		switch st {
		case slotReserved:
			out.Reserved = n
		case slotHeld:
			out.Held = n
		case slotConsumed:
			out.Consumed = n
		case slotEnded:
			out.Ended = n
		}
	}
	out.Left = max(out.Limit-used, 0)
	return out, rows.Err()
}

type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// foundingLeftCache keeps the public count of places left briefly, so the
// public plans endpoint does not count on every request.
type foundingLeftCache struct {
	mu   sync.Mutex
	at   time.Time
	left int
}

const foundingLeftTTL = 30 * time.Second

func (s *service) foundingLeft(ctx context.Context) (int, error) {
	c := &s.foundLeft
	c.mu.Lock()
	defer c.mu.Unlock()
	now := s.now()
	if !c.at.IsZero() && now.Sub(c.at) < foundingLeftTTL && now.After(c.at) {
		return c.left, nil
	}
	n, err := foundingCounts(ctx, s.st.Reader())
	if err != nil {
		return 0, err
	}
	c.left, c.at = n.Left, now
	return c.left, nil
}

func (s *service) forgetFoundingLeft() {
	s.foundLeft.mu.Lock()
	s.foundLeft.at = time.Time{}
	s.foundLeft.mu.Unlock()
}

// FoundingDTO is the founding offer on the pricing page (GET /api/billing/plans).
type FoundingDTO struct {
	Plan   string     `json:"plan"`
	Limit  int        `json:"limit"`
	Left   int        `json:"left"`
	Prices []PriceDTO `json:"prices"`
}

// foundingOffer is the offer while both founding prices exist (nil otherwise).
func (s *service) foundingOffer(ctx context.Context, founding map[string]planPrice) (*FoundingDTO, error) {
	if len(founding) == 0 {
		return nil, nil
	}
	left, err := s.foundingLeft(ctx)
	if err != nil {
		return nil, err
	}
	out := &FoundingDTO{Plan: FoundingPlan, Limit: foundingLimit, Left: left, Prices: []PriceDTO{}}
	for _, iv := range []string{IntervalMonth, IntervalYear} {
		if p, ok := founding[iv]; ok {
			out.Prices = append(out.Prices, PriceDTO{Interval: iv, Amount: p.Amount, Currency: p.Currency})
		}
	}
	return out, nil
}

// Why an account would not get a founding place now (foundingBlock).
const (
	foundingOpen  = ""      // it would get one
	foundingHad   = "had"   // it ever had a slot (held, consumed, ended)
	foundingDaily = "daily" // foundingUnpaidPerDay expired or foundingReservationsPerDay reservations within 24 hours
	foundingFull  = "full"  // no place is left
)

type rowQueryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// foundingBlock is the rule reserveFounding applies (and the plan page shows,
// stateOf): foundingOpen when the account would get a founding place now,
// otherwise the first reason it would not.
func foundingBlock(ctx context.Context, q rowQueryer, uid int64, now time.Time) (string, error) {
	var had int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM billing_founding_slots WHERE user_id = ? AND state IN ('held', 'consumed', 'ended')`,
		uid).Scan(&had); err != nil {
		return "", err
	}
	if had > 0 {
		return foundingHad, nil
	}
	var expired, unpaid int
	if err := q.QueryRowContext(ctx, `SELECT coalesce(sum(reason = 'expired'), 0), count(*) FROM billing_founding_slots
		WHERE user_id = ? AND state = 'released' AND reason <> 'no_session' AND created_at > ?`,
		uid, now.Add(-24*time.Hour).UnixMilli()).Scan(&expired, &unpaid); err != nil {
		return "", err
	}
	if expired >= foundingUnpaidPerDay || unpaid >= foundingReservationsPerDay {
		return foundingDaily, nil
	}
	var used int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM billing_founding_slots WHERE state <> 'released'`).Scan(&used); err != nil {
		return "", err
	}
	if used >= foundingLimit {
		return foundingFull, nil
	}
	return foundingOpen, nil
}

// reserveFounding takes a founding slot for the checkout token, unless
// foundingBlock says the account would not get one. One write transaction:
// the count and the new row cannot interleave with another checkout's.
func (s *service) reserveFounding(ctx context.Context, uid int64, token, interval string, until time.Time) (bool, error) {
	ok := false
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		ok = false
		if block, err := foundingBlock(ctx, tx, uid, s.now()); err != nil || block != foundingOpen {
			return err
		}
		now := tx.Now()
		if _, err := tx.ExecContext(ctx, `INSERT INTO billing_founding_slots (user_id, state, checkout_token, interval, reserved_until, created_at, updated_at)
			VALUES (?, 'reserved', ?, ?, ?, ?, ?)`, uid, token, interval, until.UnixMilli(), now, now); err != nil {
			return err
		}
		ok = true
		return nil
	})
	if ok {
		s.forgetFoundingLeft()
	}
	return ok, err
}

// setFoundingSession records the Checkout Session of a reservation.
func (s *service) setFoundingSession(ctx context.Context, token, sessionID string) error {
	return s.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE billing_founding_slots SET session_id = ?, updated_at = ? WHERE checkout_token = ? AND state = 'reserved'`,
			sessionID, tx.Now(), token)
		return err
	})
}

// releaseFounding frees the reservation of a checkout (its session could
// not be made, or Stripe confirmed it expired).
func (s *service) releaseFounding(ctx context.Context, col string, v any, reason string) error {
	if v == "" {
		return nil
	}
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE billing_founding_slots SET state = 'released', reason = ?, updated_at = ?
			WHERE `+col+` = ? AND state = 'reserved'`, reason, tx.Now(), v)
		return err
	})
	s.forgetFoundingLeft()
	return err
}

// holdFounding: a founding checkout completed; its slot belongs to the
// subscription now (consumed once it is active: settleFounding).
func holdFounding(ctx context.Context, tx *store.Tx, token, sessionID, subID string) error {
	if token == "" || subID == "" {
		return nil
	}
	_, err := tx.ExecContext(ctx, `UPDATE billing_founding_slots SET state = 'held', session_id = ?, subscription_id = ?, updated_at = ?
		WHERE checkout_token = ? AND state = 'reserved'`, sessionID, subID, tx.Now(), token)
	return err
}

// settleFounding moves the slots of the account's subscriptions along
// (inside apply's transaction): held → consumed when active, held →
// released when it never became active, consumed → ended when it left
// Business, ended, or moved to a price that is neither its own founding
// price (recorded on the slot) nor a current founding price.
func (s *service) settleFounding(ctx context.Context, tx *store.Tx, subs []subRow, founding map[string]planPrice) error {
	for _, r := range subs {
		var id int64
		var state, slotPrice string
		err := tx.QueryRowContext(ctx, `SELECT id, state, price_id FROM billing_founding_slots WHERE subscription_id = ?`, r.ID).
			Scan(&id, &state, &slotPrice)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		} else if err != nil {
			return err
		}
		set := func(to, reason string) error {
			q := `UPDATE billing_founding_slots SET state = ?, reason = ?, updated_at = ? WHERE id = ?`
			args := []any{to, reason, tx.Now(), id}
			switch to {
			case slotConsumed:
				q = `UPDATE billing_founding_slots SET state = ?, reason = ?, updated_at = ?, consumed_at = ? WHERE id = ?`
				args = []any{to, reason, tx.Now(), tx.Now(), id}
			case slotEnded:
				q = `UPDATE billing_founding_slots SET state = ?, reason = ?, updated_at = ?, ended_at = ? WHERE id = ?`
				args = []any{to, reason, tx.Now(), tx.Now(), id}
			}
			if _, err := tx.ExecContext(ctx, q, args...); err != nil {
				return err
			}
			state = to
			s.forgetFoundingLeft()
			return nil
		}
		gone := r.Status == statusCanceled || r.Status == statusIncompleteExpired
		if state == slotHeld {
			switch {
			case r.Status == statusActive || r.Status == statusTrialing || r.Status == statusPastDue:
				if err := set(slotConsumed, ""); err != nil {
					return err
				}
				// The founding checkout's price: the subscription's own
				// founding price from now on.
				if slotPrice == "" && r.PriceID != "" && r.Plan == FoundingPlan {
					if err := setSlotPrice(ctx, tx, id, r.PriceID); err != nil {
						return err
					}
					slotPrice = r.PriceID
				}
			case gone:
				if err := set(slotReleased, "not_active"); err != nil {
					return err
				}
			}
		}
		if state != slotConsumed {
			continue
		}
		switch {
		case gone:
			err = set(slotEnded, "ended")
		case r.Plan != FoundingPlan:
			err = set(slotEnded, "plan_change")
		case r.PriceID == "" || r.PriceID == slotPrice:
			// Its own founding price, even if no longer the active one.
		case foundingPriceID(founding, r.PriceID):
			// Moved to a current founding price (interval switch, the
			// yearly term's monthly tail): that is its price now.
			err = setSlotPrice(ctx, tx, id, r.PriceID)
		case len(founding) > 0:
			err = set(slotEnded, "price_change")
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func setSlotPrice(ctx context.Context, tx *store.Tx, id int64, priceID string) error {
	_, err := tx.ExecContext(ctx, `UPDATE billing_founding_slots SET price_id = ?, updated_at = ? WHERE id = ?`, priceID, tx.Now(), id)
	return err
}

func foundingPriceID(founding map[string]planPrice, id string) bool {
	for _, p := range founding {
		if p.ID == id {
			return true
		}
	}
	return false
}

// isFoundingSub reports whether the subscription has the founding price
// (its slot is held or consumed).
func isFoundingSub(ctx context.Context, q queryRower, subID string) (bool, error) {
	if subID == "" {
		return false, nil
	}
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM billing_founding_slots WHERE subscription_id = ? AND state IN ('held', 'consumed')`,
		subID).Scan(&n)
	return n > 0, err
}

// priceFor is the price of plan and interval for the subscription cur (nil
// = a new one): the founding price for a founding subscription staying on
// Business, else the plan's normal price.
func (s *service) priceFor(ctx context.Context, cur *subRow, plan, interval string) (planPrice, bool, error) {
	if plan == FoundingPlan && cur != nil && cur.Plan == FoundingPlan {
		founding, err := isFoundingSub(ctx, s.st.Reader(), cur.ID)
		if err != nil {
			return planPrice{}, false, err
		}
		if founding {
			if p, ok, err := s.cat.foundingPrice(ctx, interval); err != nil || ok {
				return p, ok, err
			}
			// The founding price is gone at Stripe: the normal price.
		}
	}
	return s.cat.price(ctx, plan, interval)
}

// processFoundingReservations settles reservations whose Checkout Session
// has expired by the clock: Stripe says whether it completed (held) or
// expired (released). Until Stripe answers, the slot stays reserved.
func (s *service) processFoundingReservations(ctx context.Context) {
	type res struct {
		id               int64
		token, sessionID string
		created          int64
	}
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT f.id, f.checkout_token, CASE WHEN f.session_id <> '' THEN f.session_id ELSE COALESCE(c.session_id, '') END,
		f.created_at FROM billing_founding_slots f LEFT JOIN billing_checkouts c ON c.token = f.checkout_token
		WHERE f.state = 'reserved' AND f.reserved_until < ? LIMIT 100`, s.now().Add(-time.Minute).UnixMilli())
	if err != nil {
		s.log.Warn("billing: founding reservations", "err", err)
		return
	}
	var list []res
	for rows.Next() {
		var r res
		if rows.Scan(&r.id, &r.token, &r.sessionID, &r.created) == nil {
			list = append(list, r)
		}
	}
	rows.Close()
	for _, r := range list {
		if ctx.Err() != nil {
			return
		}
		if r.sessionID == "" {
			// No session was ever recorded (it could not be made, or the
			// server stopped in between): nobody can have paid through it.
			if err := s.releaseFounding(ctx, "id", r.id, "no_session"); err != nil {
				s.log.Warn("billing: release founding slot", "err", err)
			}
			continue
		}
		cs, err := s.sc.V1CheckoutSessions.Retrieve(ctx, r.sessionID, nil)
		switch {
		case isMissing(err):
			_ = s.releaseFounding(ctx, "id", r.id, "no_session")
		case err != nil:
			s.log.Info("billing: cannot read a founding checkout", "err", stripeErr(err))
		case cs.Status == stripe.CheckoutSessionStatusComplete && cs.Subscription != nil:
			if err := s.st.Write(ctx, func(tx *store.Tx) error {
				return holdFounding(ctx, tx, r.token, cs.ID, cs.Subscription.ID)
			}); err != nil {
				s.log.Warn("billing: hold founding slot", "err", err)
				continue
			}
			// The subscription may be active already: settle it now.
			if cs.Customer != nil {
				s.syncMu.Lock()
				err := s.syncCustomer(ctx, cs.Customer.ID)
				s.syncMu.Unlock()
				if err != nil {
					s.log.Info("billing: sync after a founding checkout", "err", stripeErr(err))
				}
			}
		case cs.Status == stripe.CheckoutSessionStatusExpired:
			if err := s.releaseFounding(ctx, "id", r.id, "expired"); err != nil {
				s.log.Warn("billing: release founding slot", "err", err)
			}
		}
	}
}
