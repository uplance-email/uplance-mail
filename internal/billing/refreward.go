package billing

// Paid referrals (docs/BILLING.md "Paid referrals"). When an account invited
// through the referral program (internal/referral) pays its first invoice
// (invoice.paid: the first invoice of the customer with an amount paid, for
// one of our plans), the invited account and the inviter each get one month
// of Business, once per referral:
//
//   - an account on the free plan: a plan grant of the Business tier for one
//     month (store/grants.go, source "referral"), added after a grant of the
//     same tier that still runs (a trial) instead of overlapping;
//   - an account that pays: a credit on its Stripe customer balance worth one
//     month of the monthly Business price it actually pays (the founding
//     price for a founding subscription; Business Pro gets the Business
//     monthly amount), used by Stripe on the next invoices;
//   - an account on a tier the team set: nothing (recorded as "none").
//
// The program's rules decide who takes part (referral.PaidReferral: not a
// refused or revoked referral, not a blocked inviter, …); an inviter gets at
// most referral.PaidRewardsPerYear rewards in any 365 days (the invited
// account still gets its own). A refund, a credit note or a lost dispute of
// the qualifying invoice takes both back: the grant is revoked and the part
// of a credit that is still unused on the customer balance is reversed with
// an opposite balance transaction (what Stripe already set off against an
// invoice is never charged again). Every Stripe write has an
// idempotency key of our own row, and the rows (one per side and referral,
// unique) make the webhook idempotent: a retried or repeated event changes
// nothing, a failed Stripe call is retried by the next delivery or the
// worker.

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"

	"github.com/stripe/stripe-go/v87"

	"uplancemail/internal/referral"
	"uplancemail/internal/store"
)

// Reward kinds and states (billing_referral_rewards).
const (
	rewardGrant  = "grant"
	rewardCredit = "credit"
	rewardNone   = "none"

	rewardPending = "pending"
	rewardGranted = "granted"
	rewardRevoked = "revoked"
)

const rewardDescription = "Uplance Mail: referral reward (one month of Business)"
const reversalDescription = "Uplance Mail: referral reward taken back (refund)"

// onInvoicePaid gives the paid referral rewards of a paid invoice (after the
// subscription sync recorded it).
func (s *service) onInvoicePaid(ctx context.Context, invoiceID string) error {
	if invoiceID == "" {
		return nil
	}
	// Already decided for this invoice: only finish what is pending.
	var n int
	if err := s.st.Reader().QueryRowContext(ctx, `SELECT count(*) FROM billing_referral_rewards WHERE invoice_id = ?`, invoiceID).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if err := s.decideRewards(ctx, invoiceID); err != nil {
			return err
		}
	}
	return s.finishRewards(ctx, invoiceID)
}

// decideRewards checks the invoice and the referral and stores both sides.
func (s *service) decideRewards(ctx context.Context, invoiceID string) error {
	inv, err := s.sc.V1Invoices.Retrieve(ctx, invoiceID, nil)
	if isMissing(err) {
		return nil
	} else if err != nil {
		return err
	}
	if inv.Status != stripe.InvoiceStatusPaid || inv.AmountPaid <= 0 || inv.Customer == nil || inv.Parent == nil ||
		inv.Parent.SubscriptionDetails == nil || inv.Parent.SubscriptionDetails.Subscription == nil {
		return nil
	}
	cust, err := customerBy(ctx, s.st.Reader(), "customer_id", inv.Customer.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	uid := cust.UserID
	// One of our plans (the sync recorded it for this account).
	var plan string
	err = s.st.Reader().QueryRowContext(ctx, `SELECT plan FROM billing_subscriptions WHERE subscription_id = ? AND user_id = ?`,
		inv.Parent.SubscriptionDetails.Subscription.ID, uid).Scan(&plan)
	if errors.Is(err, sql.ErrNoRows) || err == nil && plan == "" {
		return nil
	} else if err != nil {
		return err
	}
	paid, ok, err := referral.PaidReferral(ctx, s.st, uid)
	if err != nil || !ok {
		return err
	}
	if paid.Pending {
		// Only a referral the program confirmed earns paid rewards: the
		// decision waits until it is qualified (reconcileReferrals).
		return s.st.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO billing_referral_deferred (referral_id, invoice_id, created_at) VALUES (?, ?, ?)
				ON CONFLICT (referral_id) DO NOTHING`, paid.ReferralID, invoiceID, tx.Now())
			return err
		})
	}
	// The customer's first paid invoice only.
	first, err := s.firstPaidInvoice(ctx, inv)
	if err != nil || !first {
		return err
	}
	// Not one whose payment was taken back already: Stripe keeps a refunded,
	// credited or charged-back invoice "paid". A refund recorded before (the
	// webhook arrived first) or one Stripe shows now earns nothing.
	if inv.PostPaymentCreditNotesAmount > 0 {
		return s.markReversed(ctx, inv.ID, "credit_note")
	}
	if why, err := s.paymentReversed(ctx, inv.ID); err != nil || why != "" {
		if err != nil {
			return err
		}
		return s.markReversed(ctx, inv.ID, why)
	}
	type side struct {
		role   string
		uid    int64
		reason string
	}
	sides := []side{{role: "referred", uid: uid}}
	if paid.ReferrerID != 0 || paid.ReferrerReason != "" {
		sides = append(sides, side{role: "referrer", uid: paid.ReferrerID, reason: paid.ReferrerReason})
	}
	// What each side gets, decided before the transaction (Stripe prices).
	type plan2 struct {
		kind, reason, customer, currency string
		amount                           int64
	}
	plans := make([]plan2, len(sides))
	for i, sd := range sides {
		p := plan2{kind: rewardNone, reason: sd.reason}
		if sd.uid != 0 && sd.reason == "" {
			kind, custID, amount, currency, reason, err := s.rewardFor(ctx, sd.uid)
			if err != nil {
				return err
			}
			p = plan2{kind: kind, reason: reason, customer: custID, amount: amount, currency: currency}
		}
		plans[i] = p
	}
	biz, err := s.st.TierByName(ctx, TrialPlan)
	if err != nil {
		return err
	}
	return s.st.Write(ctx, func(tx *store.Tx) error {
		now := s.now()
		if gone, err := reversedInvoice(ctx, tx, invoiceID); err != nil || gone {
			return err
		}
		for i, sd := range sides {
			p := plans[i]
			var user any
			if sd.uid != 0 {
				user = sd.uid
			}
			if sd.role == "referrer" && p.kind != rewardNone {
				var got int
				if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM billing_referral_rewards WHERE user_id = ? AND role = 'referrer'
					AND kind <> 'none' AND created_at > ?`, sd.uid, now.Add(-365*24*time.Hour).UnixMilli()).Scan(&got); err != nil {
					return err
				}
				if got >= referral.PaidRewardsPerYear {
					p = plan2{kind: rewardNone, reason: "yearly_cap"}
				}
			}
			state := rewardGranted
			if p.kind == rewardCredit {
				state = rewardPending // the Stripe call follows (finishRewards)
			}
			res, err := tx.ExecContext(ctx, `INSERT INTO billing_referral_rewards (referral_id, role, user_id, invoice_id, kind, state, reason,
				customer_id, amount, currency, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (referral_id, role) DO NOTHING`,
				paid.ReferralID, sd.role, user, invoiceID, p.kind, state, p.reason, p.customer, p.amount, p.currency, now.UnixMilli())
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				continue // this side was rewarded before (another invoice)
			}
			id, _ := res.LastInsertId()
			if p.kind == rewardGrant {
				start := now
				if end, err := tx.LatestGrantEnd(ctx, sd.uid, biz.ID, now); err != nil {
					return err
				} else if end.After(start) {
					start = end
				}
				gid, err := tx.AddTierGrant(ctx, store.TierGrant{UserID: sd.uid, TierID: biz.ID, Source: store.GrantReferral,
					StartsAt: start, EndsAt: start.AddDate(0, 1, 0), Reference: "invoice:" + invoiceID}, now)
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `UPDATE billing_referral_rewards SET grant_id = ? WHERE id = ?`, gid, id); err != nil {
					return err
				}
			}
			if sd.uid != 0 {
				// Each entry names only its own account (the inviter must not
				// learn who paid).
				if err := tx.Audit(ctx, store.AuditEntry{UserID: sd.uid, Actor: "stripe", Action: "billing.referral_reward",
					Detail: map[string]any{"as": sd.role, "kind": p.kind, "reason": p.reason, "amount": p.amount}}); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// paymentReversed reports why an invoice's payment no longer counts ("" =
// it does): a charge of it was refunded (in part) or disputed.
func (s *service) paymentReversed(ctx context.Context, invoiceID string) (string, error) {
	params := &stripe.InvoicePaymentListParams{Invoice: stripe.String(invoiceID)}
	params.Limit = stripe.Int64(10)
	params.Single = true
	for ip, err := range s.sc.V1InvoicePayments.List(ctx, params).All(ctx) {
		if err != nil {
			return "", err
		}
		if ip == nil || ip.Payment == nil || ip.Payment.PaymentIntent == nil || ip.Payment.PaymentIntent.ID == "" {
			continue
		}
		cp := &stripe.ChargeListParams{PaymentIntent: stripe.String(ip.Payment.PaymentIntent.ID)}
		cp.Limit = stripe.Int64(10)
		cp.Single = true
		for ch, err := range s.sc.V1Charges.List(ctx, cp).All(ctx) {
			if err != nil {
				return "", err
			}
			switch {
			case ch == nil:
			case ch.Disputed:
				return "dispute", nil
			case ch.AmountRefunded > 0:
				return "refund", nil
			}
		}
	}
	return "", nil
}

// markReversed records that an invoice's payment was taken back
// (billing_reversed_invoices), so it never earns paid referral rewards.
func (s *service) markReversed(ctx context.Context, invoiceID, reason string) error {
	if invoiceID == "" {
		return nil
	}
	return s.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO billing_reversed_invoices (invoice_id, reason, created_at) VALUES (?, ?, ?)
			ON CONFLICT (invoice_id) DO NOTHING`, invoiceID, reason, tx.Now())
		return err
	})
}

func reversedInvoice(ctx context.Context, tx *store.Tx, invoiceID string) (bool, error) {
	var n int
	err := tx.QueryRowContext(ctx, `SELECT count(*) FROM billing_reversed_invoices WHERE invoice_id = ?`, invoiceID).Scan(&n)
	return n > 0, err
}

// firstPaidInvoice: no other invoice of the customer was paid with an amount.
func (s *service) firstPaidInvoice(ctx context.Context, inv *stripe.Invoice) (bool, error) {
	params := &stripe.InvoiceListParams{Customer: stripe.String(inv.Customer.ID), Status: stripe.String(string(stripe.InvoiceStatusPaid))}
	params.Limit = stripe.Int64(20)
	params.Single = true
	for other, err := range s.sc.V1Invoices.List(ctx, params).All(ctx) {
		if err != nil {
			return false, err
		}
		if other != nil && other.ID != inv.ID && other.AmountPaid > 0 && other.Created <= inv.Created {
			return false, nil
		}
	}
	return true, nil
}

// rewardFor decides what an account gets: a credit worth one month of the
// Business price it pays, a grant on the free plan, nothing on a tier the
// team set.
func (s *service) rewardFor(ctx context.Context, uid int64) (kind, customer string, amount int64, currency, reason string, err error) {
	subs, err := s.subscriptions(ctx, uid)
	if err != nil {
		return "", "", 0, "", "", err
	}
	if len(subs) > 0 && entitles(subs[0].Status) {
		cust, err := s.customerOfUser(ctx, uid)
		if err != nil {
			return "", "", 0, "", "", err
		}
		price, ok, err := s.cat.price(ctx, TrialPlan, IntervalMonth)
		if subs[0].Plan == FoundingPlan {
			f, ferr := isFoundingSub(ctx, s.st.Reader(), subs[0].ID)
			if ferr != nil {
				return "", "", 0, "", "", ferr
			}
			if !f {
				// checkout.session.completed links the place to the
				// subscription, and Stripe often delivers invoice.paid
				// first: a subscription on the founding price is one too.
				if fp, fok, ferr := s.cat.foundingPrice(ctx, subs[0].Interval); ferr == nil && fok && fp.ID == subs[0].PriceID {
					f = true
				}
			}
			if f {
				if fp, fok, ferr := s.cat.foundingPrice(ctx, IntervalMonth); ferr == nil && fok {
					price, ok, err = fp, fok, ferr
				}
			}
		}
		if err != nil {
			return "", "", 0, "", "", err // Stripe unavailable: the event is retried
		}
		if !ok {
			return rewardNone, "", 0, "", "no_price", nil
		}
		return rewardCredit, cust.CustomerID, price.Amount, price.Currency, "", nil
	}
	u, err := s.st.UserByID(ctx, uid)
	if err != nil {
		return "", "", 0, "", "", err
	}
	base, err := s.st.TierByID(ctx, u.TierID)
	if err != nil {
		return "", "", 0, "", "", err
	}
	if !base.IsDefault {
		return rewardNone, "", 0, "", "team_set", nil
	}
	return rewardGrant, "", 0, "", "", nil
}

// finishRewards makes the Stripe credits still pending for an invoice ("" =
// every pending one: the worker).
func (s *service) finishRewards(ctx context.Context, invoiceID string) error {
	q := `SELECT id, customer_id, amount, currency FROM billing_referral_rewards WHERE state = 'pending' AND kind = 'credit'`
	args := []any{}
	if invoiceID != "" {
		q += ` AND invoice_id = ?`
		args = append(args, invoiceID)
	}
	rows, err := s.st.Reader().QueryContext(ctx, q+` LIMIT 50`, args...)
	if err != nil {
		return err
	}
	type pend struct {
		id            int64
		customer, cur string
		amount        int64
	}
	var list []pend
	for rows.Next() {
		var p pend
		if err := rows.Scan(&p.id, &p.customer, &p.amount, &p.cur); err != nil {
			rows.Close()
			return err
		}
		list = append(list, p)
	}
	rows.Close()
	for _, p := range list {
		txn, err := s.credit(ctx, p.id, p.customer, -p.amount, p.cur, rewardDescription, "credit")
		if err != nil {
			return err
		}
		if err := s.st.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE billing_referral_rewards SET state = 'granted', balance_txn = ? WHERE id = ? AND state = 'pending'`, txn, p.id)
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}

// credit is one balance transaction (negative = a credit for the customer),
// idempotent per reward row and purpose.
func (s *service) credit(ctx context.Context, rewardID int64, customer string, amount int64, currency, desc, purpose string) (string, error) {
	if currency == "" {
		currency = "eur"
	}
	params := &stripe.CustomerBalanceTransactionCreateParams{Customer: stripe.String(customer), Amount: stripe.Int64(amount),
		Currency: stripe.String(currency), Description: stripe.String(desc)}
	params.SetIdempotencyKey("uplance-referral-" + purpose + "-" + strconv.FormatInt(rewardID, 10))
	t, err := s.sc.V1CustomerBalanceTransactions.Create(ctx, params)
	if err != nil {
		s.log.Warn("billing: referral credit", "purpose", purpose, "err", stripeErr(err))
		return "", err
	}
	return t.ID, nil
}

// revokeRewards takes back the rewards of a refunded or disputed invoice.
func (s *service) revokeRewards(ctx context.Context, invoiceID, reason string) error {
	if invoiceID == "" {
		return nil
	}
	return s.revokeRewardsWhere(ctx, "invoice_id", invoiceID, reason)
}

// revokeRewardsWhere takes back the rewards whose col is v (col is one of
// our constants: invoice_id or referral_id).
func (s *service) revokeRewardsWhere(ctx context.Context, col string, v any, reason string) error {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT id, user_id, kind, state, grant_id, customer_id, amount, currency, balance_txn,
		reversed_amount FROM billing_referral_rewards WHERE `+col+` = ? AND state <> 'revoked'`, v)
	if err != nil {
		return err
	}
	type rw struct {
		id                     int64
		uid                    sql.NullInt64
		kind, state            string
		grantID                int64
		customer, cur, balance string
		amount, back           int64
	}
	var list []rw
	for rows.Next() {
		var r rw
		if err := rows.Scan(&r.id, &r.uid, &r.kind, &r.state, &r.grantID, &r.customer, &r.amount, &r.cur, &r.balance, &r.back); err != nil {
			rows.Close()
			return err
		}
		list = append(list, r)
	}
	rows.Close()
	for _, r := range list {
		reversal := ""
		if r.kind == rewardCredit && r.amount > 0 {
			// A pending credit may have reached Stripe already (an answer
			// lost on the way): make it (idempotent), then take it back.
			if r.balance == "" {
				if r.balance, err = s.credit(ctx, r.id, r.customer, -r.amount, r.cur, rewardDescription, "credit"); err != nil {
					return err
				}
			}
			if r.back, err = s.reversalAmount(ctx, r.id, r.customer, r.balance, r.amount, r.back); err != nil {
				return err
			}
			if r.back > 0 {
				if reversal, err = s.credit(ctx, r.id, r.customer, r.back, r.cur, reversalDescription, "reverse"); err != nil {
					return err
				}
			}
		}
		if err := s.st.Write(ctx, func(tx *store.Tx) error {
			if r.kind == rewardGrant && r.grantID > 0 {
				if _, err := tx.RevokeTierGrant(ctx, r.grantID, s.now()); err != nil {
					return err
				}
			}
			res, err := tx.ExecContext(ctx, `UPDATE billing_referral_rewards SET state = 'revoked', reason = ?, balance_txn = ?, reversal_txn = ?,
				revoked_at = ? WHERE id = ? AND state <> 'revoked'`, reason, r.balance, reversal, tx.Now(), r.id)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 || !r.uid.Valid {
				return nil
			}
			return tx.Audit(ctx, store.AuditEntry{UserID: r.uid.Int64, Actor: "stripe", Action: "billing.referral_reward_revoked",
				Detail: map[string]any{"kind": r.kind, "reason": reason, "amount": r.amount, "reversed": max(r.back, 0)}})
		}); err != nil {
			return err
		}
	}
	return nil
}

// reconcileReferrals follows the referral program's decisions (worker):
//   - a decision deferred while the referral was pending is made once the
//     program qualified it (as on invoice.paid), or dropped once it refused
//     or revoked it (or the row is gone);
//   - the rewards of a referral the program refused or revoked after they
//     were given (an administrator found abuse, the inviter was blocked)
//     are taken back like after a refund (revokeRewards).
func (s *service) reconcileReferrals(ctx context.Context) error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	type def struct {
		referral int64
		invoice  string
		status   sql.NullString
	}
	defs, err := queryRows(ctx, s.st, func(r interface{ Scan(...any) error }) (def, error) {
		var d def
		return d, r.Scan(&d.referral, &d.invoice, &d.status)
	}, `SELECT d.referral_id, d.invoice_id, r.status FROM billing_referral_deferred d
		LEFT JOIN referral_referrals r ON r.id = d.referral_id WHERE r.status IS NULL OR r.status <> ? LIMIT 50`, referral.StatusPending)
	if err != nil {
		return err
	}
	for _, d := range defs {
		if d.status.String == referral.StatusQualified {
			if err := s.decideRewards(ctx, d.invoice); err != nil {
				return err
			}
			if err := s.finishRewards(ctx, d.invoice); err != nil {
				return err
			}
		}
		if err := s.st.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM billing_referral_deferred WHERE referral_id = ?`, d.referral)
			return err
		}); err != nil {
			return err
		}
	}
	ids, err := queryRows(ctx, s.st, func(r interface{ Scan(...any) error }) (int64, error) {
		var id int64
		return id, r.Scan(&id)
	}, `SELECT DISTINCT w.referral_id FROM billing_referral_rewards w JOIN referral_referrals r ON r.id = w.referral_id
		WHERE w.state <> 'revoked' AND w.kind <> 'none' AND r.status IN (?, ?) LIMIT 50`, referral.StatusRefused, referral.StatusRevoked)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := s.revokeRewardsWhere(ctx, "referral_id", id, "referral_revoked"); err != nil {
			return err
		}
	}
	return nil
}

func queryRows[T any](ctx context.Context, st *store.Store, scan func(interface{ Scan(...any) error }) (T, error), q string, args ...any) ([]T, error) {
	rows, err := st.Reader().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// reversalAmount decides how much of a credit reward is taken back: only
// what is still unused, so taking a reward back never makes a customer pay
// more (terms section 12, paragraph 13). The customer balance is one pool,
// and Stripe does not say whose credit paid an invoice, so the reward is
// taken as used first: everything that lowered the credit after the reward
// was posted (credit set off against invoices, other reversals, debits)
// counts against this reward. Credit added later (a credit note for the
// refund, another referral credit, a proration) is never taken, and neither
// is more than the credit on the balance now (Stripe keeps a credit as a
// negative balance):
//
//	back = min(amount - debits after the reward, credit now), at least 0
//
// If the reward's transaction is not found, nothing is taken back. The
// decision is stored before the Stripe call (decided >= 0 is kept), so a
// retried revocation posts the same amount under the same idempotency key.
func (s *service) reversalAmount(ctx context.Context, rewardID int64, customer, rewardTxn string, amount, decided int64) (int64, error) {
	if decided >= 0 {
		return decided, nil
	}
	c, err := s.sc.V1Customers.Retrieve(ctx, customer, nil)
	if err != nil {
		s.log.Warn("billing: referral reversal balance", "err", stripeErr(err))
		return 0, err
	}
	// Newest first, down to the reward's own transaction.
	var used int64
	found := false
	params := &stripe.CustomerBalanceTransactionListParams{Customer: stripe.String(customer)}
	for t, err := range s.sc.V1CustomerBalanceTransactions.List(ctx, params).All(ctx) {
		if err != nil {
			s.log.Warn("billing: referral reversal history", "err", stripeErr(err))
			return 0, err
		}
		if t.ID == rewardTxn {
			found = true
			break
		}
		if t.Amount > 0 {
			used += t.Amount
		}
	}
	back := int64(0)
	if found {
		back = max(min(amount-used, -c.Balance), 0)
	}
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE billing_referral_rewards SET reversed_amount = ? WHERE id = ? AND reversed_amount < 0`,
			back, rewardID); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `SELECT reversed_amount FROM billing_referral_rewards WHERE id = ?`, rewardID).Scan(&back)
	})
	return back, err
}

// invoiceOfCharge finds the invoice a charge paid (charge → payment intent
// → invoice payment → invoice); "" if none. A Stripe error is returned, so
// the webhook event is retried instead of being taken as "no invoice".
func (s *service) invoiceOfCharge(ctx context.Context, ch *stripe.Charge) (string, error) {
	if ch == nil || ch.PaymentIntent == nil || ch.PaymentIntent.ID == "" {
		return "", nil
	}
	params := &stripe.InvoicePaymentListParams{Payment: &stripe.InvoicePaymentListPaymentParams{
		Type: stripe.String("payment_intent"), PaymentIntent: stripe.String(ch.PaymentIntent.ID)}}
	params.Limit = stripe.Int64(1)
	params.Single = true
	for ip, err := range s.sc.V1InvoicePayments.List(ctx, params).All(ctx) {
		if err != nil {
			return "", err
		}
		if ip == nil || ip.Invoice == nil {
			return "", nil
		}
		return ip.Invoice.ID, nil
	}
	return "", nil
}

// ourCharge reports whether a charge belongs to one of our customers (the
// Stripe account is shared with other products): cheap, so the refund paths
// ask before calling Stripe.
func (s *service) ourCharge(ctx context.Context, ch *stripe.Charge) (bool, error) {
	if ch == nil || ch.Customer == nil || ch.Customer.ID == "" {
		return false, nil
	}
	_, err := customerBy(ctx, s.st.Reader(), "customer_id", ch.Customer.ID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// revokeForCharge takes back the rewards of the invoice a refunded or
// lost-disputed charge paid. Errors (Stripe, DB) are returned so Stripe
// retries the event; a retry is idempotent (revokeRewards).
func (s *service) revokeForCharge(ctx context.Context, ch *stripe.Charge, reason string) error {
	if ours, err := s.ourCharge(ctx, ch); err != nil || !ours {
		return err
	}
	inv, err := s.invoiceOfCharge(ctx, ch)
	if err != nil {
		s.log.Warn("billing: invoice of a charge", "err", stripeErr(err))
		return err
	}
	// Recorded even without rewards yet: a later invoice.paid grants none.
	if err := s.markReversed(ctx, inv, reason); err != nil {
		return err
	}
	if s.rewardedInvoice(ctx, inv) {
		return s.revokeRewards(ctx, inv, reason)
	}
	return nil
}

// rewardedInvoice reports whether an invoice qualified for paid referral
// rewards (cheap: the refund paths ask before calling Stripe).
func (s *service) rewardedInvoice(ctx context.Context, invoiceID string) bool {
	if invoiceID == "" {
		return false
	}
	var n int
	err := s.st.Reader().QueryRowContext(ctx, `SELECT count(*) FROM billing_referral_rewards WHERE invoice_id = ? AND state <> 'revoked'`, invoiceID).Scan(&n)
	return err == nil && n > 0
}
