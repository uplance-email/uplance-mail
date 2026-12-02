package billing

// Voluntary support (docs/BILLING.md, "Voluntary support"): a signed-in
// account pays a one-time amount of its choice (3 to 500 €, whole euros)
// without anything in return – no plan, no limits, no perks. It is not a
// donation in the tax sense (the operator is a business, not a charity):
// nothing here or on the payment page calls it one, and Checkout never
// uses submit_type "donate". Being a gift, no consumer purchase rules
// apply (no consent to start early, no contract confirmation); the terms
// promise a refund on request within 14 days, made by hand in the Stripe
// Dashboard.
//
// The pay link carries the amount (billing_pay_tokens.amount); the payment
// page makes a payment-mode Checkout Session (ui_mode elements) with one
// line of price_data on the support product; the webhook records each paid
// session once in billing_support (pruned after two years) and changes
// nothing else.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/stripe/stripe-go/v87"

	"uplancemail/internal/events"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// DefaultSupportProduct is UPLANCEMAIL_BILLING_SUPPORT_PRODUCT while it is
// unset: the product "billing setup-catalog" makes.
const DefaultSupportProduct = "uplance_support"

// SupportProductName is the support product's name at Stripe (Checkout,
// the receipt).
const SupportProductName = "Uplance Mail – freiwillige Unterstützung"

// Support amounts, in cents: whole euros from 3 to 500.
const (
	SupportMin int64 = 300 // 3 €: a lower minimum invites card testing on the shared account
	SupportMax int64 = 50000
)

var errSupportUnavailable = httpapi.Conflict("support_unavailable", "Voluntary support is not available right now.")

func validSupportAmount(n int64) bool { return n >= SupportMin && n <= SupportMax && n%100 == 0 }

// SupportDTO is what the payment page shows for a support payment.
type SupportDTO struct {
	Amount   int64  `json:"amount"`
	Currency string `json:"currency"`
}

// support reports whether the support product exists and is active at
// Stripe, cached like the prices. An error means Stripe could not be asked
// and nothing recent is known.
func (c *catalog) support(ctx context.Context, id string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.s.now()
	fresh := !c.supportFetched.IsZero() && now.Sub(c.supportFetched) < catalogTTL
	if !fresh && now.Sub(c.supportFailed) >= catalogRetry {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		prod, err := c.s.sc.V1Products.Retrieve(ctx, id, nil)
		cancel()
		switch {
		case isMissing(err):
			c.supportOK, c.supportFetched = false, now
		case err != nil:
			c.supportFailed = now
			c.s.log.Warn("billing: cannot read the support product from Stripe", "err", stripeErr(err))
		default:
			c.supportOK, c.supportFetched = prod.Active, now
		}
	}
	if c.supportFetched.IsZero() || now.Sub(c.supportFetched) > catalogStale {
		return false, errStripeUnavailable
	}
	return c.supportOK, nil
}

// supportReady: nil, errSupportUnavailable (not configured, or the product
// is missing at Stripe) or errUnavailable (Stripe cannot be reached).
func (s *service) supportReady(ctx context.Context) error {
	if s.cfg.supportProduct == "" {
		return errSupportUnavailable
	}
	ok, err := s.cat.support(ctx, s.cfg.supportProduct)
	if err != nil {
		return errUnavailable
	}
	if !ok {
		return errSupportUnavailable
	}
	return nil
}

// onSupport records a paid support payment once (by session id). Only our
// own sessions count: the checkout row's purpose, or, when the account was
// deleted meanwhile (the row is gone), our integration's marks. The tier
// stays as it is and no mail goes out (Stripe sends the receipt).
func (s *service) onSupport(ctx context.Context, cs *stripe.CheckoutSession) error {
	if cs.ClientReferenceID == "" {
		return nil // a payment link, or another integration's one-off payment
	}
	var uid int64
	var purpose string
	err := s.st.Reader().QueryRowContext(ctx, `SELECT user_id, purpose FROM billing_checkouts WHERE token = ?`, cs.ClientReferenceID).Scan(&uid, &purpose)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if !s.ours(cs) || cs.Metadata["purpose"] != PurposeSupport {
			return nil
		}
		uid = 0 // the account is gone; the payment is still ours
	case err != nil:
		return err
	case purpose != PurposeSupport:
		return nil
	}
	if cs.Status != stripe.CheckoutSessionStatusComplete || cs.PaymentStatus != stripe.CheckoutSessionPaymentStatusPaid {
		return nil // a delayed method: checkout.session.async_payment_succeeded follows
	}
	pi := ""
	if cs.PaymentIntent != nil {
		pi = cs.PaymentIntent.ID
	}
	return s.st.Write(ctx, func(tx *store.Tx) error {
		var user any
		if uid > 0 {
			user = uid
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO billing_support (user_id, amount, currency, session_id, payment_intent, created_at)
			VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (session_id) DO NOTHING`, user, cs.AmountTotal, string(cs.Currency), cs.ID, pi, tx.Now())
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil // recorded before (both events, or a retry)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE billing_checkouts SET session_id = ?, completed_at = ? WHERE token = ? AND completed_at = 0`,
			cs.ID, tx.Now(), cs.ClientReferenceID); err != nil {
			return err
		}
		target := ""
		if uid > 0 {
			if u, err := tx.UserByID(ctx, uid); err == nil {
				target = u.Email
			}
		}
		if err := tx.Audit(ctx, store.AuditEntry{Actor: "stripe", Action: "billing.support", Target: target,
			Detail: map[string]any{"amount": cs.AmountTotal, "currency": string(cs.Currency), "session": cs.ID}}); err != nil {
			return err
		}
		if uid > 0 {
			tx.Emit(events.Event{Type: EventChanged, UserID: uid})
		}
		return nil
	})
}

// supportOfCharge finds the support payment a charge belongs to (through
// its payment intent): ok, and the account (0 if deleted).
func (s *service) supportOfCharge(ctx context.Context, ch *stripe.Charge) (int64, bool, error) {
	if ch == nil || ch.PaymentIntent == nil || ch.PaymentIntent.ID == "" {
		return 0, false, nil
	}
	var uid sql.NullInt64
	err := s.st.Reader().QueryRowContext(ctx, `SELECT user_id FROM billing_support WHERE payment_intent = ? LIMIT 1`, ch.PaymentIntent.ID).Scan(&uid)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	} else if err != nil {
		return 0, false, err
	}
	return uid.Int64, true, nil
}

// SupportOverviewDTO is the admin overview's support line: the last 30 days.
type SupportOverviewDTO struct {
	Available bool   `json:"available"`
	ProductID string `json:"productId"`
	Count     int64  `json:"count"`
	Sum       int64  `json:"sum"` // minor units
	Currency  string `json:"currency"`
}

// supportOverview fills the admin overview's support line and its problems.
func (s *service) supportOverview(ctx context.Context, out *OverviewDTO, pricesOK bool) error {
	sup := SupportOverviewDTO{ProductID: s.cfg.supportProduct, Currency: "eur"}
	switch err := s.supportReady(ctx); {
	case err == nil:
		sup.Available = true
	case s.cfg.supportProblem != "":
		out.Problems = append(out.Problems, s.cfg.supportProblem)
	case errors.Is(err, errSupportUnavailable):
		out.Problems = append(out.Problems, "The support product "+s.cfg.supportProduct+" does not exist at Stripe or is archived: "+
			"voluntary support is off (run \"uplancemail billing setup-catalog\"). The plans are not affected.")
	case pricesOK:
		out.Problems = append(out.Problems, "The support product cannot be read from Stripe right now.")
	}
	if err := s.st.Reader().QueryRowContext(ctx, `SELECT count(*), COALESCE(sum(amount), 0) FROM billing_support WHERE created_at >= ? AND currency = 'eur'`,
		s.now().Add(-30*24*time.Hour).UnixMilli()).Scan(&sup.Count, &sup.Sum); err != nil {
		return err
	}
	out.Support = sup
	return nil
}

// SetupSupportProduct makes the support product of "billing setup-catalog"
// if it is missing (idempotent by id): type service, no prices (each
// payment names its amount with price_data), metadata kind=support.
func SetupSupportProduct(ctx context.Context, sc *stripe.Client, id string, out io.Writer) error {
	prod, err := sc.V1Products.Retrieve(ctx, id, nil)
	switch {
	case isMissing(err):
		params := &stripe.ProductCreateParams{ID: stripe.String(id), Name: stripe.String(SupportProductName),
			Type: stripe.String("service"), StatementDescriptor: stripe.String(StatementDescriptor)}
		params.AddMetadata("kind", "support")
		params.SetIdempotencyKey("uplance-product-" + id)
		if prod, err = sc.V1Products.Create(ctx, params); err != nil {
			return fmt.Errorf("create product %s: %s", id, stripeErr(err))
		}
		fmt.Fprintf(out, "product %s: created\n", prod.ID)
	case err != nil:
		return fmt.Errorf("read product %s: %s", id, stripeErr(err))
	case !prod.Active:
		if _, err := sc.V1Products.Update(ctx, id, &stripe.ProductUpdateParams{Active: stripe.Bool(true)}); err != nil {
			return fmt.Errorf("reactivate product %s: %s", id, stripeErr(err))
		}
		fmt.Fprintf(out, "product %s: reactivated\n", prod.ID)
	default:
		fmt.Fprintf(out, "product %s: exists\n", prod.ID)
	}
	return nil
}
