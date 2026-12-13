package billing

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/stripe/stripe-go/v87"

	"uplancemail/internal/events"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// Webhook limits.
const (
	maxWebhookBody   = 512 << 10
	webhookTolerance = 5 * time.Minute // signed timestamp age; older deliveries are replays
	handleTimeout    = 45 * time.Second
)

// Events is the list of events the webhook endpoint must be subscribed to
// (docs/BILLING.md); anything else is acknowledged and ignored.
var Events = []string{
	"checkout.session.completed",
	"checkout.session.async_payment_succeeded",
	"checkout.session.expired",
	"customer.subscription.created",
	"customer.subscription.updated",
	"customer.subscription.deleted",
	"invoice.paid",
	"invoice.payment_failed",
	"charge.dispute.created",
	"charge.dispute.closed",
	"charge.refunded",
	"credit_note.created",
	"radar.early_fraud_warning.created",
}

var errBadSignature = &httpapi.Error{Status: http.StatusBadRequest, Code: "signature", Message: "Invalid signature."}

// webhook receives Stripe's events: the raw body is verified with the
// endpoint's signing secret before anything else, the signed timestamp must
// be recent, and an event id already handled is acknowledged without doing
// anything again. A failure answers 500, so Stripe delivers the event again.
func (s *service) webhook(w http.ResponseWriter, r *http.Request) {
	if !s.enabled() {
		s.a.API.WriteError(w, r, ErrNotConfigured)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxWebhookBody))
	if err != nil {
		s.a.API.WriteError(w, r, httpapi.BadRequest("body", "The body is too large or unreadable."))
		return
	}
	// Events of another API version are accepted (after the signature):
	// only ids are read from the payload, the state itself is read again
	// with the SDK's pinned version. That keeps `stripe listen` and an
	// endpoint made with the account's default version working; a warning
	// says to align the version.
	ev, err := stripe.ConstructEvent(body, r.Header.Get("Stripe-Signature"), s.cfg.webhookSecret,
		stripe.WithTolerance(webhookTolerance), stripe.WithIgnoreAPIVersionMismatch())
	if err != nil {
		// Never log err itself: a signature error quotes the end of our secret.
		switch {
		case errors.Is(err, stripe.ErrWebhookNoValidSignature), errors.Is(err, stripe.ErrWebhookNotSigned),
			errors.Is(err, stripe.ErrWebhookInvalidHeader), errors.Is(err, stripe.ErrWebhookTooOld):
			s.log.Info("billing: webhook refused: bad or old signature")
		default:
			s.log.Warn("billing: webhook refused: unreadable event")
		}
		s.a.API.WriteError(w, r, errBadSignature)
		return
	}
	if _, train, _ := strings.Cut(ev.APIVersion, "."); train != stripe.APIMajorVersion {
		if _, warned := s.versionWarned.LoadOrStore(ev.APIVersion, true); !warned {
			s.log.Warn("billing: webhook events use another API version; set the endpoint to this one (docs/BILLING.md)",
				"eventVersion", ev.APIVersion, "want", stripe.APIVersion)
		}
	}
	if ev.Livemode != (s.cfg.mode == "live") {
		s.log.Warn("billing: webhook refused: a test event for a live key or the other way round")
		s.a.API.WriteError(w, r, httpapi.BadRequest("livemode", "The event's mode does not match the API key."))
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), handleTimeout)
	defer cancel()
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	if done, err := s.seen(ctx, ev.ID); err != nil {
		s.a.API.WriteError(w, r, err)
		return
	} else if done {
		httpapi.JSON(w, http.StatusOK, map[string]any{"received": true, "duplicate": true})
		return
	}
	if err := s.handle(ctx, &ev); err != nil {
		s.log.Warn("billing: webhook event failed, Stripe will retry", "type", string(ev.Type), "err", stripeErr(err))
		s.a.API.WriteError(w, r, errUnavailable)
		return
	}
	if err := s.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO billing_events (event_id, type, received_at) VALUES (?, ?, ?)`,
			ev.ID, string(ev.Type), tx.Now())
		return err
	}); err != nil {
		s.a.API.WriteError(w, r, err)
		return
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"received": true})
}

func (s *service) seen(ctx context.Context, id string) (bool, error) {
	var one int
	err := s.st.Reader().QueryRowContext(ctx, `SELECT 1 FROM billing_events WHERE event_id = ?`, id).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// objectRef reads the ids of an event's object: its own and its customer's
// (a string, or an object when expanded).
type objectRef struct {
	ID       string          `json:"id"`
	Object   string          `json:"object"`
	Customer json.RawMessage `json:"customer"`
}

func idOf(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var id string
	if json.Unmarshal(raw, &id) == nil {
		return id
	}
	var obj struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(raw, &obj)
	return obj.ID
}

// handle acts on one verified event. The event's object only tells which
// customer or session it is about: the state is read again from Stripe.
func (s *service) handle(ctx context.Context, ev *stripe.Event) error {
	if ev.Data == nil {
		return nil
	}
	var ref objectRef
	if err := json.Unmarshal(ev.Data.Raw, &ref); err != nil {
		return nil // nothing we could act on; retrying will not help
	}
	switch string(ev.Type) {
	case "checkout.session.completed", "checkout.session.async_payment_succeeded":
		return s.onCheckout(ctx, ref.ID)
	case "checkout.session.expired":
		// Expired: it can never complete, so a founding place it held is
		// free again (the worker would find out too, a bit later).
		return s.releaseFounding(ctx, "session_id", ref.ID, "expired")
	case "customer.subscription.created", "customer.subscription.updated", "customer.subscription.deleted",
		"customer.subscription.paused", "customer.subscription.resumed",
		"invoice.payment_failed":
		return s.syncCustomer(ctx, idOf(ref.Customer))
	case "invoice.paid":
		if err := s.syncCustomer(ctx, idOf(ref.Customer)); err != nil {
			return err
		}
		// A paying invited account: the paid referral rewards (refreward.go).
		return s.onInvoicePaid(ctx, ref.ID)
	case "charge.refunded":
		var ch stripe.Charge
		if err := json.Unmarshal(ev.Data.Raw, &ch); err != nil {
			return nil
		}
		if err := s.onRisk(ctx, riskRefund, ch.ID, &ch, ch.AmountRefunded, ""); err != nil {
			return err
		}
		// Any refund of an invoice that earned referral rewards takes them back.
		if ch.AmountRefunded > 0 {
			return s.revokeForCharge(ctx, &ch, "refund")
		}
		return nil
	case "credit_note.created":
		var cn stripe.CreditNote
		if err := json.Unmarshal(ev.Data.Raw, &cn); err != nil || cn.Invoice == nil || cn.Amount <= 0 {
			return nil
		}
		// Recorded for our customers even without rewards yet (refreward.go):
		// a later invoice.paid grants none for this invoice.
		if cn.Customer != nil {
			if _, err := customerBy(ctx, s.st.Reader(), "customer_id", cn.Customer.ID); err == nil {
				if err := s.markReversed(ctx, cn.Invoice.ID, "credit_note"); err != nil {
					return err
				}
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
		}
		if s.rewardedInvoice(ctx, cn.Invoice.ID) {
			return s.revokeRewards(ctx, cn.Invoice.ID, "credit_note")
		}
		return nil
	case "charge.dispute.closed":
		var d stripe.Dispute
		if err := json.Unmarshal(ev.Data.Raw, &d); err != nil || d.Charge == nil || d.Status != stripe.DisputeStatusLost {
			return nil
		}
		ch, err := s.charge(ctx, d.Charge.ID)
		if err != nil {
			return err
		}
		return s.revokeForCharge(ctx, ch, "dispute_lost")
	case "charge.dispute.created":
		var d stripe.Dispute
		if err := json.Unmarshal(ev.Data.Raw, &d); err != nil || d.Charge == nil {
			return nil
		}
		ch, err := s.charge(ctx, d.Charge.ID)
		if err != nil {
			return err
		}
		return s.onRisk(ctx, riskDispute, d.ID, ch, d.Amount, string(d.Reason))
	case "radar.early_fraud_warning.created":
		var e stripe.RadarEarlyFraudWarning
		if err := json.Unmarshal(ev.Data.Raw, &e); err != nil || e.Charge == nil {
			return nil
		}
		ch, err := s.charge(ctx, e.Charge.ID)
		if err != nil {
			return err
		}
		return s.onRisk(ctx, riskFraudWarning, e.ID, ch, ch.Amount, string(e.FraudType))
	}
	return nil
}

// onCheckout links the customer of a completed subscription Checkout to the
// account that started it and, once the payment is through (paid, or no
// payment needed: a 100 % promotion code), sets the tier. A delayed payment
// method completes "unpaid": the account is linked, the plan follows with
// checkout.session.async_payment_succeeded (or the subscription's events).
func (s *service) onCheckout(ctx context.Context, sessionID string) error {
	if sessionID == "" {
		return nil
	}
	params := &stripe.CheckoutSessionRetrieveParams{}
	params.AddExpand("setup_intent")
	cs, err := s.sc.V1CheckoutSessions.Retrieve(ctx, sessionID, params)
	if isMissing(err) {
		return nil
	} else if err != nil {
		return err
	}
	if cs.Mode == stripe.CheckoutSessionModeSetup {
		return s.onSetup(ctx, cs)
	}
	// Ours only if this integration made it: anyone can put a
	// client_reference_id on a payment link (the Stripe account also sells
	// other things), so the reference alone proves nothing.
	if cs.IntegrationIdentifier != IntegrationIdentifier || cs.PaymentLink != nil {
		return nil
	}
	if cs.Mode == stripe.CheckoutSessionModePayment {
		// Our one-off payments are voluntary support (support.go); any
		// other payment-mode session is not ours.
		return s.onSupport(ctx, cs)
	}
	if cs.Mode != stripe.CheckoutSessionModeSubscription || cs.ClientReferenceID == "" || cs.Customer == nil || cs.Customer.ID == "" {
		return nil // not one of ours (a payment link, a one-off payment)
	}
	uid, err := s.checkoutUser(ctx, cs.ClientReferenceID)
	if errors.Is(err, store.ErrNotFound) {
		// Our row is gone: the account was deleted while the checkout was
		// open. If the session is ours, nobody may keep paying for it.
		if !s.ours(cs) {
			s.log.Info("billing: completed checkout that is not ours")
			return nil
		}
		if err := s.abandonSession(ctx, cs, "no_account"); err != nil {
			return err
		}
		return s.st.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM billing_orphan_sessions WHERE session_id = ?`, cs.ID)
			return err
		})
	} else if err != nil {
		return err
	}
	paid := cs.PaymentStatus == stripe.CheckoutSessionPaymentStatusPaid || cs.PaymentStatus == stripe.CheckoutSessionPaymentStatusNoPaymentRequired
	subID := ""
	if cs.Subscription != nil {
		subID = cs.Subscription.ID
	}
	// The checkout row learns its subscription before the customer is
	// linked: a subscription event handled meanwhile syncs as soon as the
	// link exists, and its contract confirmation reads the consent through
	// the subscription (consentOf).
	var consentAt int64
	if err := s.st.Write(ctx, func(tx *store.Tx) error {
		q := `UPDATE billing_checkouts SET session_id = ?, subscription_id = ? WHERE token = ?`
		args := []any{cs.ID, subID, cs.ClientReferenceID}
		if paid {
			q = `UPDATE billing_checkouts SET session_id = ?, subscription_id = ?, completed_at = ? WHERE token = ? AND completed_at = 0`
			args = []any{cs.ID, subID, tx.Now(), cs.ClientReferenceID}
		}
		if _, err := tx.ExecContext(ctx, q, args...); err != nil {
			return err
		}
		// A founding checkout's place now belongs to its subscription.
		if err := holdFounding(ctx, tx, cs.ClientReferenceID, cs.ID, subID); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `SELECT consent_at FROM billing_checkouts WHERE token = ?`, cs.ClientReferenceID).Scan(&consentAt)
	}); err != nil {
		return err
	}
	if _, err := s.link(ctx, uid, cs.Customer.ID); err != nil {
		return err
	}
	if !paid {
		return nil
	}
	if consentAt == 0 {
		s.flagNoConsent(ctx, uid, cs.ID)
	}
	return s.syncCustomer(ctx, cs.Customer.ID)
}

// Risk kinds (billing_risks.kind).
const (
	riskDispute      = "dispute"
	riskRefund       = "refund"
	riskFraudWarning = "fraud_warning"
)

func (s *service) charge(ctx context.Context, id string) (*stripe.Charge, error) {
	ch, err := s.sc.V1Charges.Retrieve(ctx, id, nil)
	if isMissing(err) {
		return &stripe.Charge{ID: id}, nil
	}
	return ch, err
}

// subscriptionOfCharge finds the subscription a charge paid for, through
// the object graph of this API version: charge → payment intent → invoice
// payment → invoice → parent subscription. Best effort ("" if not found).
func (s *service) subscriptionOfCharge(ctx context.Context, ch *stripe.Charge) string {
	if ch == nil || ch.PaymentIntent == nil || ch.PaymentIntent.ID == "" {
		return ""
	}
	params := &stripe.InvoicePaymentListParams{Payment: &stripe.InvoicePaymentListPaymentParams{
		Type: stripe.String("payment_intent"), PaymentIntent: stripe.String(ch.PaymentIntent.ID)}}
	params.Limit = stripe.Int64(1)
	params.Single = true
	for ip, err := range s.sc.V1InvoicePayments.List(ctx, params).All(ctx) {
		if err != nil || ip == nil || ip.Invoice == nil || ip.Invoice.ID == "" {
			return ""
		}
		inv, err := s.sc.V1Invoices.Retrieve(ctx, ip.Invoice.ID, nil)
		if err != nil || inv.Parent == nil || inv.Parent.SubscriptionDetails == nil || inv.Parent.SubscriptionDetails.Subscription == nil {
			return ""
		}
		return inv.Parent.SubscriptionDetails.Subscription.ID
	}
	return ""
}

// planSubscription reports whether the Stripe subscription is one of our
// plans (its price belongs to a configured plan product). No subscription:
// not ours (we only sell subscriptions).
func (s *service) planSubscription(ctx context.Context, subID string) (bool, error) {
	if subID == "" {
		return false, nil
	}
	ss, err := s.sc.V1Subscriptions.Retrieve(ctx, subID, nil)
	if isMissing(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if ss.Items == nil {
		return false, nil
	}
	for _, it := range ss.Items.Data {
		if it == nil || it.Price == nil || it.Price.Product == nil {
			continue
		}
		for _, p := range s.cfg.plans {
			if p.ProductID != "" && p.ProductID == it.Price.Product.ID {
				return true, nil
			}
		}
	}
	return false, nil
}

// onRisk records a dispute, refund or early fraud warning and tells the
// admins. Nothing happens automatically: whether to refund, cancel or
// fight a dispute is a person's decision (in the Stripe Dashboard).
func (s *service) onRisk(ctx context.Context, kind, objectID string, ch *stripe.Charge, amount int64, reason string) error {
	if objectID == "" {
		return nil
	}
	var uid int64
	cust := ""
	currency := ""
	if ch != nil {
		currency = string(ch.Currency)
		if ch.Customer != nil {
			cust = ch.Customer.ID
		}
	}
	if cust != "" {
		if c, err := customerBy(ctx, s.st.Reader(), "customer_id", cust); err == nil {
			uid = c.UserID
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}
	sub := s.subscriptionOfCharge(ctx, ch)
	if uid == 0 {
		// The Stripe account may sell other things too: their refunds,
		// disputes and warnings are none of this server's business. A charge
		// of a customer we do not know (any more) is ours only if it paid for
		// one of our plans or was a support payment recorded here (those
		// usually have no customer at all).
		supUID, support, err := s.supportOfCharge(ctx, ch)
		if err != nil {
			return err
		}
		if support {
			uid = supUID
		} else if ours, err := s.planSubscription(ctx, sub); err != nil {
			return err
		} else if !ours {
			return nil
		}
	}
	// A retried event (Stripe retries while a later step fails, for up to
	// about three days) records, audits and notifies only once; a new
	// amount (a further partial refund) or reason is news again.
	changed := false
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		changed = false
		var prevAmount int64
		var prevReason string
		err := tx.QueryRowContext(ctx, `SELECT amount, reason FROM billing_risks WHERE kind = ? AND object_id = ?`, kind, objectID).
			Scan(&prevAmount, &prevReason)
		if err == nil && prevAmount == amount && prevReason == reason {
			return nil
		} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		changed = true
		var user any
		target := ""
		if uid > 0 {
			user = uid
			if u, err := tx.UserByID(ctx, uid); err == nil {
				target = u.Email
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO billing_risks (user_id, kind, object_id, subscription_id, amount, currency, reason, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (kind, object_id) DO UPDATE SET amount = excluded.amount, reason = excluded.reason,
			subscription_id = excluded.subscription_id, created_at = excluded.created_at`,
			user, kind, objectID, sub, amount, currency, reason, tx.Now()); err != nil {
			return err
		}
		return tx.Audit(ctx, store.AuditEntry{Actor: "stripe", Action: "billing.risk", Target: target,
			Detail: map[string]any{"kind": kind, "object": objectID, "amount": amount, "currency": currency, "reason": reason, "subscription": sub}})
	})
	if err != nil || !changed {
		return err
	}
	s.toAdmins(ctx, EventRisk, map[string]any{"userId": uid, "kind": kind, "amount": amount, "currency": currency,
		"reason": reason, "object": objectID})
	return nil
}

// onSetup finishes a payment method change (a setup-mode Checkout from the
// payment origin): the new method becomes the default of the customer and
// of its running subscriptions, so the next invoice (and a retry of an
// unpaid one) uses it. Only for our own sessions of the linked customer.
func (s *service) onSetup(ctx context.Context, cs *stripe.CheckoutSession) error {
	if cs.Status != stripe.CheckoutSessionStatusComplete || cs.ClientReferenceID == "" || cs.Customer == nil ||
		cs.SetupIntent == nil || cs.SetupIntent.PaymentMethod == nil || cs.SetupIntent.PaymentMethod.ID == "" {
		return nil
	}
	uid, err := s.checkoutUser(ctx, cs.ClientReferenceID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	c, err := s.customerOfUser(ctx, uid)
	if errors.Is(err, store.ErrNotFound) || err == nil && c.CustomerID != cs.Customer.ID {
		s.log.Warn("billing: a payment method session of another customer")
		return nil
	} else if err != nil {
		return err
	}
	if err := s.setDefaultPaymentMethod(ctx, c.CustomerID, cs.SetupIntent.PaymentMethod.ID); err != nil {
		return err
	}
	return s.st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE billing_checkouts SET session_id = ?, completed_at = ? WHERE token = ? AND completed_at = 0`,
			cs.ID, tx.Now(), cs.ClientReferenceID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			u, err := tx.UserByID(ctx, uid)
			if err != nil {
				return err
			}
			if err := tx.Audit(ctx, store.AuditEntry{Actor: "stripe", Action: "billing.payment_method", Target: u.Email}); err != nil {
				return err
			}
		}
		tx.Emit(events.Event{Type: EventChanged, UserID: uid})
		return nil
	})
}

// refRe is the shape of our client_reference_id (newToken).
var refRe = regexp.MustCompile(`^[a-z2-7]{32}$`)

// ours reports whether a Checkout Session was made by this integration:
// our integration identifier, our reference shape, and recent.
func (s *service) ours(cs *stripe.CheckoutSession) bool {
	return cs.IntegrationIdentifier == IntegrationIdentifier && refRe.MatchString(cs.ClientReferenceID) &&
		s.now().Sub(time.Unix(cs.Created, 0)) < checkoutsKept
}
