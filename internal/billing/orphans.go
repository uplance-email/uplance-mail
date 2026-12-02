package billing

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/stripe/stripe-go/v87"

	"uplancemail/internal/store"
)

// Orphans: a deleted account's customer (queued by the trigger
// billing_customers_ended). Its live subscriptions are cancelled at once,
// so nobody pays for an account that no longer exists; refunds are a
// person's decision (the admins are told).
const (
	orphanRetry   = time.Minute
	orphanMaxWait = 6 * time.Hour
	orphanGiveUp  = 14 * 24 * time.Hour
	orphanBatch   = 20
)

type orphan struct {
	customer string
	queued   int64
	attempts int
}

func (s *service) processOrphans(ctx context.Context) {
	if !s.enabled() {
		return
	}
	now := s.now()
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT customer_id, queued_at, attempts FROM billing_orphans
		WHERE next_attempt_at <= ? ORDER BY next_attempt_at, queued_at LIMIT ?`, now.UnixMilli(), orphanBatch)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("billing: orphans", "err", err)
		}
		return
	}
	var due []orphan
	for rows.Next() {
		var o orphan
		if rows.Scan(&o.customer, &o.queued, &o.attempts) == nil {
			due = append(due, o)
		}
	}
	rows.Close()
	for _, o := range due {
		if ctx.Err() != nil {
			return
		}
		n, err := s.cancelAll(ctx, o.customer)
		if err == nil {
			_ = s.st.Write(ctx, func(tx *store.Tx) error {
				if _, err := tx.ExecContext(ctx, `DELETE FROM billing_orphans WHERE customer_id = ?`, o.customer); err != nil {
					return err
				}
				if n == 0 {
					return nil
				}
				return tx.Audit(ctx, store.AuditEntry{Actor: "system", Action: "billing.canceled_deleted", Target: o.customer,
					Detail: map[string]any{"subscriptions": n}})
			})
			if n > 0 {
				s.attention(ctx, 0, fmt.Sprintf("An account with a subscription was deleted: %d subscription(s) of the Stripe customer %s were cancelled at once. "+
					"Refund the unused time in the Stripe Dashboard if that is fair.", n, o.customer))
			}
			continue
		}
		s.log.Warn("billing: cannot cancel the subscriptions of a deleted account", "err", stripeErr(err), "attempt", o.attempts+1)
		if now.Sub(time.UnixMilli(o.queued)) > orphanGiveUp {
			_ = s.st.Write(ctx, func(tx *store.Tx) error {
				_, err := tx.ExecContext(ctx, `DELETE FROM billing_orphans WHERE customer_id = ?`, o.customer)
				return err
			})
			s.attention(ctx, 0, "The subscriptions of a deleted account could not be cancelled for two weeks (Stripe customer "+o.customer+
				"). Cancel them in the Stripe Dashboard.")
			continue
		}
		wait := orphanRetry << min(o.attempts, 10)
		if wait > orphanMaxWait {
			wait = orphanMaxWait
		}
		_ = s.st.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE billing_orphans SET attempts = attempts + 1, next_attempt_at = ? WHERE customer_id = ?`,
				now.Add(wait).UnixMilli(), o.customer)
			return err
		})
	}
}

// cancelAll cancels every subscription of the customer that still runs.
func (s *service) cancelAll(ctx context.Context, customer string) (int, error) {
	params := &stripe.SubscriptionListParams{Customer: stripe.String(customer), Status: stripe.String("all")}
	params.Limit = stripe.Int64(100)
	var live []string
	for sub, err := range s.sc.V1Subscriptions.List(ctx, params).All(ctx) {
		if isMissing(err) {
			return 0, nil // the customer is gone at Stripe too
		}
		if err != nil {
			return 0, err
		}
		if sub == nil {
			continue
		}
		switch string(sub.Status) {
		case statusCanceled, statusIncompleteExpired:
		default:
			live = append(live, sub.ID)
		}
	}
	n := 0
	for _, id := range live {
		if _, err := s.sc.V1Subscriptions.Cancel(ctx, id, nil); err != nil && !isMissing(err) {
			return n, err
		}
		n++
	}
	return n, nil
}

// processOrphanSessions handles the Checkout Sessions of deleted accounts
// (billing_orphan_sessions, filled by the trigger billing_checkouts_ended):
// an open one is expired, a completed one is undone (abandonSession).
func (s *service) processOrphanSessions(ctx context.Context) {
	now := s.now()
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT session_id, queued_at, attempts FROM billing_orphan_sessions
		WHERE next_attempt_at <= ? ORDER BY next_attempt_at, queued_at LIMIT ?`, now.UnixMilli(), orphanBatch)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("billing: orphan sessions", "err", err)
		}
		return
	}
	var due []orphan
	for rows.Next() {
		var o orphan
		if rows.Scan(&o.customer, &o.queued, &o.attempts) == nil {
			due = append(due, o)
		}
	}
	rows.Close()
	for _, o := range due {
		if ctx.Err() != nil {
			return
		}
		err := s.settleOrphanSession(ctx, o.customer)
		if err == nil || now.Sub(time.UnixMilli(o.queued)) > orphanGiveUp {
			if err != nil {
				s.attention(ctx, 0, "A checkout of a deleted account could not be settled for two weeks (session "+o.customer+
					"). Check it in the Stripe Dashboard and cancel/refund its subscription if there is one.")
			}
			_ = s.st.Write(ctx, func(tx *store.Tx) error {
				_, err := tx.ExecContext(ctx, `DELETE FROM billing_orphan_sessions WHERE session_id = ?`, o.customer)
				return err
			})
			continue
		}
		s.log.Warn("billing: cannot settle the checkout of a deleted account", "err", stripeErr(err), "attempt", o.attempts+1)
		wait := min(orphanRetry<<min(o.attempts, 10), orphanMaxWait)
		_ = s.st.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE billing_orphan_sessions SET attempts = attempts + 1, next_attempt_at = ? WHERE session_id = ?`,
				now.Add(wait).UnixMilli(), o.customer)
			return err
		})
	}
}

func (s *service) settleOrphanSession(ctx context.Context, id string) error {
	cs, err := s.sc.V1CheckoutSessions.Retrieve(ctx, id, nil)
	if isMissing(err) {
		return nil
	} else if err != nil {
		return err
	}
	switch cs.Status {
	case stripe.CheckoutSessionStatusOpen:
		// Nobody may pay for an account that no longer exists.
		if _, err := s.sc.V1CheckoutSessions.Expire(ctx, id, nil); err != nil && !isMissing(err) {
			// It may have been completed in the meantime: look again next time.
			return err
		}
		return nil
	case stripe.CheckoutSessionStatusComplete:
		return s.abandonSession(ctx, cs, "deleted")
	}
	return nil // expired
}

// abandonSession undoes a completed subscription Checkout that no account
// here belongs to (the account was deleted while it was open): the
// subscription is cancelled at once and its first payment refunded (the
// customer never had the plan), and the admins are told.
func (s *service) abandonSession(ctx context.Context, cs *stripe.CheckoutSession, why string) error {
	if cs.Mode != stripe.CheckoutSessionModeSubscription || cs.Subscription == nil || cs.Subscription.ID == "" {
		return nil
	}
	params := &stripe.SubscriptionRetrieveParams{}
	params.AddExpand("latest_invoice")
	sub, err := s.sc.V1Subscriptions.Retrieve(ctx, cs.Subscription.ID, params)
	if isMissing(err) {
		return nil
	} else if err != nil {
		return err
	}
	if string(sub.Status) != statusCanceled && string(sub.Status) != statusIncompleteExpired {
		if _, err := s.sc.V1Subscriptions.Cancel(ctx, sub.ID, nil); err != nil && !isMissing(err) {
			return err
		}
	}
	refunded := int64(0)
	if inv := sub.LatestInvoice; inv != nil && inv.ID != "" && inv.AmountPaid > 0 {
		lp := &stripe.InvoicePaymentListParams{Invoice: stripe.String(inv.ID)}
		lp.Limit = stripe.Int64(10)
		lp.Single = true
		for ip, err := range s.sc.V1InvoicePayments.List(ctx, lp).All(ctx) {
			if err != nil {
				return err
			}
			if ip == nil || ip.Status != "paid" || ip.Payment == nil || ip.Payment.PaymentIntent == nil || ip.Payment.PaymentIntent.ID == "" {
				continue
			}
			rp := &stripe.RefundCreateParams{PaymentIntent: stripe.String(ip.Payment.PaymentIntent.ID)}
			rp.SetIdempotencyKey("abandon-" + ip.Payment.PaymentIntent.ID)
			if _, err := s.sc.V1Refunds.Create(ctx, rp); err != nil {
				var se *stripe.Error
				if !(errors.As(err, &se) && se.Code == stripe.ErrorCodeChargeAlreadyRefunded) {
					return err
				}
			}
			refunded += ip.AmountPaid
		}
	}
	if err := s.st.Audit(ctx, store.AuditEntry{Actor: "system", Action: "billing.abandoned", Target: sub.ID,
		Detail: map[string]any{"session": cs.ID, "refunded": refunded, "reason": why}}); err != nil {
		s.log.Warn("billing: audit", "err", err)
	}
	s.attention(ctx, 0, fmt.Sprintf("A checkout completed for an account that no longer exists (session %s): its subscription %s "+
		"was cancelled at once and %d.%02d %s refunded. Check the Stripe customer and delete it if nothing else is left.",
		cs.ID, sub.ID, refunded/100, refunded%100, strings.ToUpper(string(sub.Currency))))
	return nil
}
