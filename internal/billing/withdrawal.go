package billing

// Withdrawal by a consumer (§§ 355, 356, 356a, 357a BGB). Within fourteen
// days of the conclusion (the subscription's start) the contract ends at
// once and the amount paid is refunded minus the value of the service
// provided until the withdrawal (§ 357a Abs. 2 BGB) — but only if the
// consumer had asked expressly for the service to start early (consent.go);
// without that consent the whole amount is refunded.
//
//	refund = paid − round(paid × daysUsed / daysInPeriod)
//
// paid: what the subscription's paid invoices took; daysInPeriod: the days
// of the billing period paid for (30/31 for a month, 365/366 for a year);
// daysUsed: the days begun from the conclusion up to the receipt of the
// withdrawal (at least 1). The refund goes back over the same payments.
//
// Withdrawals arrive through the public withdrawal function (§ 356a BGB,
// declarations.go), or by e-mail/letter, entered by an admin ("Widerruf
// erfassen", PUT …/billing/withdraw).

import (
	"context"
	"errors"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/stripe/stripe-go/v87"

	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

const withdrawalDays = 14

var errPeriodOver = httpapi.Conflict("withdrawal_period_over", "The withdrawal period of this subscription has ended.")

// withdrawalUntil is the last moment of the withdrawal period: the end of
// the fourteenth day after the day of the conclusion (German time).
func withdrawalUntil(start time.Time) time.Time {
	d := start.In(berlin)
	end := time.Date(d.Year(), d.Month(), d.Day(), 0, 0, 0, 0, berlin).AddDate(0, 0, withdrawalDays+1)
	return end.Add(-time.Millisecond)
}

// wertersatz computes the refund (see the package comment of this file).
func wertersatz(paid int64, start, periodStart, periodEnd, at time.Time, consent bool) (refund int64, used, total int) {
	if periodStart.IsZero() || periodStart.After(start) {
		periodStart = start
	}
	total = int(math.Round(periodEnd.Sub(periodStart).Hours() / 24))
	if total < 1 {
		total = 1
	}
	used = int(math.Ceil(at.Sub(start).Hours() / 24))
	if used < 1 {
		used = 1
	}
	if used > total {
		used = total
	}
	if !consent {
		return paid, used, total
	}
	refund = paid - int64(math.Round(float64(paid)*float64(used)/float64(total)))
	if refund < 0 {
		refund = 0
	}
	return refund, used, total
}

// withdrawalQuote is what a withdrawal now (or at a given time) gives back.
type withdrawalQuote struct {
	Sub                *subRow
	Customer           string
	Possible           bool
	Until              time.Time
	Paid, Refund       int64
	Currency           string
	DaysUsed, DaysTotl int
	Consent            bool
	invoices           []*stripe.Invoice
}

// quote reads the account's running subscription and its payments from
// Stripe. errNoSubscription when there is none.
func (s *service) quote(ctx context.Context, uid int64, at time.Time) (*withdrawalQuote, error) {
	cust, cur, err := s.current(ctx, uid)
	if err != nil {
		return nil, err
	}
	start := time.UnixMilli(cur.StartedAt)
	if cur.StartedAt == 0 {
		start = time.UnixMilli(cur.UpdatedAt)
	}
	q := &withdrawalQuote{Sub: cur, Customer: cust.CustomerID, Until: withdrawalUntil(start), Currency: cur.Currency}
	q.Possible = !at.After(q.Until)
	params := &stripe.InvoiceListParams{Customer: stripe.String(cust.CustomerID), Subscription: stripe.String(cur.ID), Status: stripe.String("paid")}
	params.Limit = stripe.Int64(20)
	params.Single = true
	for inv, err := range s.sc.V1Invoices.List(ctx, params).All(ctx) {
		if err != nil {
			s.log.Warn("billing: invoices for a withdrawal", "err", stripeErr(err))
			return nil, errUnavailable
		}
		if inv == nil || inv.AmountPaid <= 0 {
			continue
		}
		q.Paid += inv.AmountPaid
		if q.Currency == "" {
			q.Currency = string(inv.Currency)
		}
		q.invoices = append(q.invoices, inv)
	}
	_, consentAt := s.consentOf(ctx, s.st.Reader(), cur.ID)
	q.Consent = !consentAt.IsZero()
	q.Refund, q.DaysUsed, q.DaysTotl = wertersatz(q.Paid, start, time.UnixMilli(cur.PeriodStart), time.UnixMilli(cur.CurrentPeriodEnd), at, q.Consent)
	return q, nil
}

// withdraw ends the subscription at once and refunds (q from quote).
func (s *service) withdraw(ctx context.Context, uid int64, q *withdrawalQuote, source, note string) error {
	if q.Sub.ScheduleID != "" {
		if _, err := s.sc.V1SubscriptionSchedules.Release(ctx, q.Sub.ScheduleID, nil); err != nil && !isMissing(err) {
			return err
		}
	}
	if _, err := s.sc.V1Subscriptions.Cancel(ctx, q.Sub.ID, nil); err != nil && !isMissing(err) && !alreadyEnded(err) {
		return err
	}
	left := q.Refund
	// The newest payment first: a refund never exceeds what one payment took.
	for i := len(q.invoices) - 1; i >= 0 && left > 0; i-- {
		inv := q.invoices[i]
		lp := &stripe.InvoicePaymentListParams{Invoice: stripe.String(inv.ID)}
		lp.Limit = stripe.Int64(10)
		lp.Single = true
		for ip, err := range s.sc.V1InvoicePayments.List(ctx, lp).All(ctx) {
			if err != nil {
				return err
			}
			if ip == nil || ip.Status != "paid" || ip.Payment == nil || ip.Payment.PaymentIntent == nil || left <= 0 {
				continue
			}
			amount := min(left, ip.AmountPaid)
			rp := &stripe.RefundCreateParams{PaymentIntent: stripe.String(ip.Payment.PaymentIntent.ID), Amount: stripe.Int64(amount),
				Reason: stripe.String("requested_by_customer")}
			rp.SetIdempotencyKey("withdrawal-" + ip.Payment.PaymentIntent.ID + "-" + strconv.FormatInt(amount, 10))
			if _, err := s.sc.V1Refunds.Create(ctx, rp); err != nil {
				return err
			}
			left -= amount
		}
	}
	if left > 0 {
		s.attention(ctx, uid, "A withdrawal could not refund everything automatically: "+fmtMoney(left, q.Currency, "en")+
			" are left to refund by hand in the Stripe Dashboard (subscription "+q.Sub.ID+").")
	}
	s.syncMu.Lock()
	err := s.syncCustomer(ctx, q.Customer)
	s.syncMu.Unlock()
	if err != nil {
		s.log.Warn("billing: sync after a withdrawal", "err", stripeErr(err))
	}
	target := ""
	if u, err := s.st.UserByID(ctx, uid); err == nil {
		target = u.Email
	}
	detail := map[string]any{"source": source, "paid": q.Paid, "refund": q.Refund - left, "daysUsed": q.DaysUsed,
		"daysInPeriod": q.DaysTotl, "consent": q.Consent, "subscription": q.Sub.ID}
	if note != "" {
		detail["note"] = note
	}
	return s.st.Audit(ctx, store.AuditEntry{Actor: "system", Action: "billing.withdrawal", Target: target, Detail: detail})
}

// WithdrawalDTO is GET /api/billing/withdrawal: whether a withdrawal is
// still possible and what it would refund now.
type WithdrawalDTO struct {
	Possible     bool       `json:"possible"`
	Until        *time.Time `json:"until"`
	Paid         int64      `json:"paid"`
	Refund       int64      `json:"refund"`
	Currency     string     `json:"currency"`
	DaysUsed     int        `json:"daysUsed"`
	DaysInPeriod int        `json:"daysInPeriod"`
}

func (s *service) withdrawalPreview(w http.ResponseWriter, r *http.Request) error {
	if err := s.readLimit(r); err != nil {
		return err
	}
	ctx := r.Context()
	q, err := s.quote(ctx, httpapi.UserFrom(ctx).ID, s.now())
	if errors.Is(err, errNoSubscription) {
		httpapi.JSON(w, http.StatusOK, WithdrawalDTO{})
		return nil
	} else if err != nil {
		return err
	}
	until := q.Until.UTC()
	httpapi.JSON(w, http.StatusOK, WithdrawalDTO{Possible: q.Possible, Until: &until, Paid: q.Paid, Refund: q.Refund, Currency: q.Currency,
		DaysUsed: q.DaysUsed, DaysInPeriod: q.DaysTotl})
	return nil
}

// adminWithdraw is POST /api/admin/users/{id}/billing/withdraw: a
// withdrawal received by e-mail or letter ("Widerruf erfassen").
func (s *service) adminWithdraw(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	me := httpapi.UserFrom(ctx)
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		ReceivedAt string `json:"receivedAt"` // YYYY-MM-DD, default today
		Note       string `json:"note"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	at := s.now()
	if in.ReceivedAt != "" {
		d, err := time.ParseInLocation("2006-01-02", in.ReceivedAt, berlin)
		if err != nil || d.After(at) {
			return httpapi.Invalid(map[string]string{"receivedAt": "A date (YYYY-MM-DD), not in the future."})
		}
		at = d.Add(12 * time.Hour) // the day counts; noon keeps it on that day
	}
	if len(in.Note) > 500 {
		return httpapi.Invalid(map[string]string{"note": "At most 500 characters."})
	}
	var target *store.User
	if id == me.ID {
		target, err = s.st.UserByID(ctx, id)
	} else {
		target, err = s.a.API.ActOn(ctx, id)
	}
	if err != nil {
		return err
	}
	q, err := s.quote(ctx, id, at)
	if err != nil {
		return err
	}
	if !q.Possible {
		return errPeriodOver
	}
	if err := s.withdraw(ctx, id, q, "admin", in.Note); err != nil {
		s.log.Warn("billing: withdrawal", "err", stripeErr(err))
		return errUnavailable
	}
	s.sendWithdrawalReceipt(ctx, target, "", at, q, "")
	dto, err := s.adminDTO(ctx, me, target)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, dto)
	return nil
}
