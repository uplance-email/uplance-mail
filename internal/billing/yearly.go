package billing

// Yearly plans and § 309 Nr. 9 BGB: a consumer contract may not renew
// tacitly by another year. A yearly subscription therefore runs one year at
// the yearly price and then continues MONTHLY at the plan's monthly price,
// cancellable every month. Stripe does this through a subscription
// schedule, made as soon as a yearly subscription is seen (sync.go): phase
// 1 = the current year at the yearly price, phase 2 = one month at the
// monthly price, then the schedule releases the subscription, which goes on
// monthly. Plan changes keep the rule (manage.go applyChange): a change to
// a yearly price is again one year, then monthly.

import (
	"context"

	"github.com/stripe/stripe-go/v87"

	"uplancemail/internal/store"
)

// needsYearlyTail: a running yearly subscription without a schedule (and
// not ending anyway).
func (s *service) needsYearlyTail(r *subRow) bool {
	return r.Interval == IntervalYear && r.Plan != "" && entitles(r.Status) && !r.CancelAtPeriodEnd && r.CancelAt == 0 &&
		r.PriceID != "" && r.CurrentPeriodEnd > 0
}

// ensureYearlyTail schedules the switch to monthly after the current year.
// Failures are logged and told to the admins, never fatal for the sync: the
// tier must still follow the subscription; the next event tries again.
func (s *service) ensureYearlyTail(ctx context.Context, uid int64, r *subRow) {
	// A founding subscription continues at the founding monthly price.
	monthly, ok, err := s.priceFor(ctx, r, r.Plan, IntervalMonth)
	if err != nil || !ok {
		s.log.Warn("billing: no monthly price for the yearly plan's continuation", "plan", r.Plan)
		s.attention(ctx, uid, "A yearly subscription ("+r.ID+") could not be set to continue monthly after its first year: the plan \""+
			r.Plan+"\" has no monthly price. Without it the subscription would renew by a year (§ 309 Nr. 9 BGB): fix the price, it is retried with the next event.")
		return
	}
	id, err := s.scheduleTail(ctx, r.ID, r.PriceID, monthly.ID, IntervalMonth)
	if err != nil {
		s.log.Warn("billing: cannot schedule the monthly continuation", "err", stripeErr(err))
		return
	}
	r.ScheduleID = id
	target := ""
	if u, err := s.st.UserByID(ctx, uid); err == nil {
		target = u.Email
	}
	_ = s.st.Audit(ctx, store.AuditEntry{Actor: "stripe", Action: "billing.yearly_tail", Target: target,
		Detail: map[string]any{"subscription": r.ID, "plan": r.Plan}})
}

// scheduleTail puts the subscription on a schedule: the current phase with
// its price until the period end, then next (one interval), then released.
// With nextInterval "year" a third phase continues monthly: a yearly term
// chosen anew is again one year only.
func (s *service) scheduleTail(ctx context.Context, subID, curPrice, nextPrice, nextInterval string, after ...string) (string, error) {
	sch, err := s.sc.V1SubscriptionSchedules.Create(ctx, &stripe.SubscriptionScheduleCreateParams{FromSubscription: stripe.String(subID)})
	if err != nil {
		return "", err
	}
	if len(sch.Phases) == 0 || sch.Phases[0] == nil {
		_, _ = s.sc.V1SubscriptionSchedules.Release(ctx, sch.ID, nil)
		return "", errUnavailable
	}
	first := sch.Phases[0]
	phases := []*stripe.SubscriptionScheduleUpdatePhaseParams{
		{Items: []*stripe.SubscriptionScheduleUpdatePhaseItemParams{{Price: stripe.String(curPrice), Quantity: stripe.Int64(1)}},
			StartDate: stripe.Int64(first.StartDate), EndDate: stripe.Int64(first.EndDate)},
		{Items: []*stripe.SubscriptionScheduleUpdatePhaseItemParams{{Price: stripe.String(nextPrice), Quantity: stripe.Int64(1)}},
			Duration: &stripe.SubscriptionScheduleUpdatePhaseDurationParams{Interval: stripe.String(nextInterval), IntervalCount: stripe.Int64(1)}},
	}
	for _, p := range after { // e.g. the monthly price after a new yearly term
		phases = append(phases, &stripe.SubscriptionScheduleUpdatePhaseParams{
			Items:    []*stripe.SubscriptionScheduleUpdatePhaseItemParams{{Price: stripe.String(p), Quantity: stripe.Int64(1)}},
			Duration: &stripe.SubscriptionScheduleUpdatePhaseDurationParams{Interval: stripe.String(IntervalMonth), IntervalCount: stripe.Int64(1)}})
	}
	if _, err := s.sc.V1SubscriptionSchedules.Update(ctx, sch.ID, &stripe.SubscriptionScheduleUpdateParams{
		EndBehavior: stripe.String("release"), Phases: phases}); err != nil {
		// Do not leave an empty schedule behind.
		_, _ = s.sc.V1SubscriptionSchedules.Release(ctx, sch.ID, nil)
		return "", err
	}
	return sch.ID, nil
}
