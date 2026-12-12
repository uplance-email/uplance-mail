package billing

// Managing the subscription in the mail app, without Stripe's Customer
// Portal: every call goes from our server to Stripe; nothing the customer
// enters here (billing details) is stored by us.
//
//	POST /api/billing/preview {plan, interval}  what a change costs: now (upgrade, prorated) or at the period end
//	POST /api/billing/change  {plan, interval}  upgrade now (prorated, applied once paid) or schedule a downgrade
//	POST /api/billing/cancel                    cancel at the period end (drops a scheduled change)
//	POST /api/billing/resume                    take the cancellation back
//	GET  /api/billing/invoices                  the latest invoices with Stripe's hosted page and PDF
//	GET  /api/billing/payment-method            brand and last four digits of the default method
//	GET  /api/billing/customer                  billing details (name, address, VAT id) from Stripe
//	PUT  /api/billing/customer                  … changed at Stripe
//
// Upgrades (a higher plan, or monthly → yearly) take effect at once with
// prorations (proration_behavior always_invoice) and only once the invoice
// is paid (payment_behavior pending_if_incomplete). Downgrades and shorter
// intervals take effect at the period end through a subscription schedule
// (current phase until the period end, then the new price; released after
// one period, so the subscription simply continues on it).

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/stripe/stripe-go/v87"

	"uplancemail/internal/auth"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

var manageLimit = auth.Limit{Max: 60, Window: time.Hour}

var (
	errNoSubscription = httpapi.Conflict("no_subscription", "There is no running subscription to change.")
	errSamePlan       = httpapi.Conflict("same_plan", "This is your plan already.")
)

// readSchedule fills in what a subscription's schedule changes next: the
// first phase that starts after now.
func (s *service) readSchedule(ctx context.Context, r *subRow) error {
	params := &stripe.SubscriptionScheduleRetrieveParams{}
	params.AddExpand("phases.items.price")
	sch, err := s.sc.V1SubscriptionSchedules.Retrieve(ctx, r.ScheduleID, params)
	if isMissing(err) {
		r.ScheduleID = ""
		return nil
	} else if err != nil {
		return err
	}
	if string(sch.Status) != "active" && string(sch.Status) != "not_started" {
		r.ScheduleID = ""
		return nil
	}
	now := s.now().Unix()
	for _, ph := range sch.Phases {
		if ph == nil || ph.StartDate <= now || len(ph.Items) == 0 || ph.Items[0].Price == nil {
			continue
		}
		pr := ph.Items[0].Price
		if pr.Product != nil {
			r.ScheduledPlan = s.cfg.planOfProduct(pr.Product.ID)
		}
		if pr.Recurring != nil {
			r.ScheduledInterval = string(pr.Recurring.Interval)
		}
		r.ScheduledAt = ph.StartDate * 1000
		if r.ScheduledPlan == r.Plan && r.ScheduledInterval == r.Interval {
			r.ScheduledPlan, r.ScheduledInterval, r.ScheduledAt = "", "", 0 // nothing changes
		}
		break
	}
	return nil
}

// current is the account's customer and its subscription that entitles,
// freshly read from Stripe.
func (s *service) current(ctx context.Context, uid int64) (*customerRow, *subRow, error) {
	cust, err := s.customerOfUser(ctx, uid)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil, errNoSubscription
	} else if err != nil {
		return nil, nil, err
	}
	s.syncMu.Lock()
	err = s.syncCustomer(ctx, cust.CustomerID)
	s.syncMu.Unlock()
	if err != nil {
		s.log.Warn("billing: sync", "err", stripeErr(err))
		return nil, nil, errUnavailable
	}
	subs, err := s.subscriptions(ctx, uid)
	if err != nil {
		return nil, nil, err
	}
	if len(subs) == 0 || !entitles(subs[0].Status) || subs[0].Plan == "" || subs[0].ItemID == "" {
		return nil, nil, errNoSubscription
	}
	return cust, &subs[0], nil
}

// direction tells how a change is made: "now" for an upgrade (a higher
// plan, or the same plan for a longer interval), "period_end" otherwise.
func (s *service) direction(cur *subRow, plan, interval string) string {
	switch rc, rn := s.cfg.rank(cur.Plan), s.cfg.rank(plan); {
	case rn > rc:
		return "now"
	case rn < rc:
		return "period_end"
	case interval == IntervalYear && cur.Interval == IntervalMonth:
		return "now"
	}
	return "period_end"
}

type changeInput struct {
	Plan     string `json:"plan"`
	Interval string `json:"interval"`
}

func (s *service) readChange(w http.ResponseWriter, r *http.Request) (*changeInput, error) {
	var in changeInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return nil, err
	}
	fields := map[string]string{}
	if _, _, ok := s.cfg.plan(in.Plan); !ok {
		fields["plan"] = "Unknown plan."
	}
	if in.Interval != IntervalMonth && in.Interval != IntervalYear {
		fields["interval"] = `Use "month" or "year".`
	}
	if len(fields) > 0 {
		return nil, httpapi.Invalid(fields)
	}
	u := httpapi.UserFrom(r.Context())
	if _, ok := s.a.Auth.Take("billing:manage:"+strconv.FormatInt(u.ID, 10), manageLimit); !ok {
		return nil, &auth.RateLimitedError{RetryAfter: manageLimit.Window}
	}
	return &in, nil
}

// PreviewDTO is POST /api/billing/preview.
type PreviewDTO struct {
	When        string     `json:"when"`      // now | period_end
	AmountDue   int64      `json:"amountDue"` // now: charged at once (prorated); period_end: the next renewal
	Currency    string     `json:"currency"`
	EffectiveAt *time.Time `json:"effectiveAt"`
	Amount      int64      `json:"amount"` // the new price per interval
	Interval    string     `json:"interval"`
}

func (s *service) preview(w http.ResponseWriter, r *http.Request) error {
	in, err := s.readChange(w, r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	cust, cur, err := s.current(ctx, u.ID)
	if err != nil {
		return err
	}
	if in.Plan == cur.Plan && in.Interval == cur.Interval {
		return errSamePlan
	}
	price, ok, err := s.priceFor(ctx, cur, in.Plan, in.Interval)
	if err != nil {
		return errUnavailable
	} else if !ok {
		return httpapi.Invalid(map[string]string{"interval": "This plan is not offered for this interval."})
	}
	out := PreviewDTO{When: s.direction(cur, in.Plan, in.Interval), Currency: price.Currency, Amount: price.Amount, Interval: in.Interval}
	if out.When == "period_end" {
		out.AmountDue, out.EffectiveAt = price.Amount, msPtr(cur.CurrentPeriodEnd)
		httpapi.JSON(w, http.StatusOK, out)
		return nil
	}
	inv, err := s.sc.V1Invoices.CreatePreview(ctx, &stripe.InvoiceCreatePreviewParams{
		Customer: stripe.String(cust.CustomerID), Subscription: stripe.String(cur.ID),
		SubscriptionDetails: &stripe.InvoiceCreatePreviewSubscriptionDetailsParams{
			Items:             []*stripe.InvoiceCreatePreviewSubscriptionDetailsItemParams{{ID: stripe.String(cur.ItemID), Price: stripe.String(price.ID)}},
			ProrationBehavior: stripe.String("always_invoice"),
			ProrationDate:     stripe.Int64(s.now().Unix()),
		}})
	if err != nil {
		s.log.Warn("billing: preview", "err", stripeErr(err))
		return errUnavailable
	}
	out.AmountDue, out.Currency = inv.AmountDue, string(inv.Currency)
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

func (s *service) change(w http.ResponseWriter, r *http.Request) error {
	in, err := s.readChange(w, r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	_, cur, err := s.current(ctx, u.ID)
	if err != nil {
		return err
	}
	same := in.Plan == cur.Plan && in.Interval == cur.Interval
	if same && cur.ScheduleID == "" {
		return errSamePlan
	}
	price, ok, err := s.priceFor(ctx, cur, in.Plan, in.Interval)
	if err != nil {
		return errUnavailable
	} else if !ok {
		return httpapi.Invalid(map[string]string{"interval": "This plan is not offered for this interval."})
	}
	when := s.direction(cur, in.Plan, in.Interval)
	if err := s.applyChange(ctx, cur, price, same, when); err != nil {
		return err
	}
	s.auditUser(ctx, u, "billing.change", map[string]any{"from": cur.Plan + "/" + cur.Interval, "to": in.Plan + "/" + in.Interval, "when": when})
	return s.answerState(ctx, w, u.ID)
}

func (s *service) applyChange(ctx context.Context, cur *subRow, price planPrice, same bool, when string) error {
	// A change replaces whatever was scheduled before.
	if cur.ScheduleID != "" {
		if _, err := s.sc.V1SubscriptionSchedules.Release(ctx, cur.ScheduleID, nil); err != nil && !isMissing(err) {
			s.log.Warn("billing: release schedule", "err", stripeErr(err))
			return errUnavailable
		}
		if same {
			return nil // back to the current plan: nothing else to do
		}
	}
	if when == "now" {
		params := &stripe.SubscriptionUpdateParams{
			Items:             []*stripe.SubscriptionUpdateItemParams{{ID: stripe.String(cur.ItemID), Price: stripe.String(price.ID)}},
			ProrationBehavior: stripe.String("always_invoice"),
			// The new plan only once the prorated invoice is paid.
			PaymentBehavior: stripe.String("pending_if_incomplete"),
		}
		if _, err := s.sc.V1Subscriptions.Update(ctx, cur.ID, params); err != nil {
			s.log.Warn("billing: upgrade", "err", stripeErr(err))
			return errUnavailable
		}
		return nil
	}
	// At the period end; a new yearly term is again one year, then monthly
	// (yearly.go, § 309 Nr. 9 BGB).
	var after []string
	if price.Interval == IntervalYear {
		m, ok, err := s.cat.price(ctx, price.Plan, IntervalMonth)
		if isFoundingKey(price.LookupKey) {
			m, ok, err = s.cat.foundingPrice(ctx, IntervalMonth)
		}
		if err != nil || !ok {
			return errUnavailable
		}
		after = append(after, m.ID)
	}
	if _, err := s.scheduleTail(ctx, cur.ID, cur.PriceID, price.ID, price.Interval, after...); err != nil {
		s.log.Warn("billing: schedule change", "err", stripeErr(err))
		return errUnavailable
	}
	return nil
}

func (s *service) cancel(w http.ResponseWriter, r *http.Request) error {
	return s.setCancel(w, r, true)
}

func (s *service) resume(w http.ResponseWriter, r *http.Request) error {
	return s.setCancel(w, r, false)
}

// setCancel cancels at the period end or takes that back. A scheduled
// change is dropped first: Stripe does not cancel a scheduled subscription.
func (s *service) setCancel(w http.ResponseWriter, r *http.Request, cancel bool) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	if _, ok := s.a.Auth.Take("billing:manage:"+strconv.FormatInt(u.ID, 10), manageLimit); !ok {
		return &auth.RateLimitedError{RetryAfter: manageLimit.Window}
	}
	_, cur, err := s.current(ctx, u.ID)
	if err != nil {
		return err
	}
	if cur.ScheduleID != "" {
		if _, err := s.sc.V1SubscriptionSchedules.Release(ctx, cur.ScheduleID, nil); err != nil && !isMissing(err) {
			s.log.Warn("billing: release schedule", "err", stripeErr(err))
			return errUnavailable
		}
	}
	if _, err := s.sc.V1Subscriptions.Update(ctx, cur.ID, &stripe.SubscriptionUpdateParams{CancelAtPeriodEnd: stripe.Bool(cancel)}); err != nil {
		s.log.Warn("billing: cancel", "err", stripeErr(err))
		return errUnavailable
	}
	action := "billing.resume"
	if cancel {
		action = "billing.cancel"
	}
	s.auditUser(ctx, u, action, map[string]any{"plan": cur.Plan})
	return s.answerState(ctx, w, u.ID)
}

// answerState reads the subscription again (the change went through
// Stripe) and answers GET /api/billing's shape.
func (s *service) answerState(ctx context.Context, w http.ResponseWriter, uid int64) error {
	if cust, err := s.customerOfUser(ctx, uid); err == nil {
		s.syncMu.Lock()
		err = s.syncCustomer(ctx, cust.CustomerID)
		s.syncMu.Unlock()
		if err != nil {
			s.log.Warn("billing: sync after a change", "err", stripeErr(err))
		}
	}
	st, err := s.stateOf(ctx, uid)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, st)
	return nil
}

func (s *service) auditUser(ctx context.Context, u *store.User, action string, detail map[string]any) {
	if err := s.st.Audit(ctx, store.AuditEntry{UserID: u.ID, Actor: "web", Action: action, Target: u.Email, Detail: detail}); err != nil {
		s.log.Warn("billing: audit", "err", err)
	}
}

// InvoiceDTO is one invoice (Stripe's hosted page and PDF links).
type InvoiceDTO struct {
	ID         string    `json:"id"`
	Number     string    `json:"number"`
	CreatedAt  time.Time `json:"createdAt"`
	Total      int64     `json:"total"`
	AmountPaid int64     `json:"amountPaid"`
	Currency   string    `json:"currency"`
	Status     string    `json:"status"`
	HostedURL  string    `json:"hostedUrl"`
	PDFURL     string    `json:"pdfUrl"`
}

// customerOrConflict is the account's Stripe customer, or 409 no_customer.
func (s *service) customerOrConflict(ctx context.Context, uid int64) (*customerRow, error) {
	cust, err := s.customerOfUser(ctx, uid)
	if errors.Is(err, store.ErrNotFound) {
		return nil, errNoCustomer
	}
	return cust, err
}

func (s *service) readLimit(r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	if _, ok := s.a.Auth.Take("billing:read:"+strconv.FormatInt(u.ID, 10), stateLimit); !ok {
		return &auth.RateLimitedError{RetryAfter: time.Minute}
	}
	return nil
}

func (s *service) invoices(w http.ResponseWriter, r *http.Request) error {
	if err := s.readLimit(r); err != nil {
		return err
	}
	ctx := r.Context()
	cust, err := s.customerOfUser(ctx, httpapi.UserFrom(ctx).ID)
	out := struct {
		Items []InvoiceDTO `json:"items"`
	}{Items: []InvoiceDTO{}}
	if errors.Is(err, store.ErrNotFound) {
		httpapi.JSON(w, http.StatusOK, out)
		return nil
	} else if err != nil {
		return err
	}
	params := &stripe.InvoiceListParams{Customer: stripe.String(cust.CustomerID)}
	params.Limit = stripe.Int64(24)
	params.Single = true
	for inv, err := range s.sc.V1Invoices.List(ctx, params).All(ctx) {
		if err != nil {
			s.log.Warn("billing: invoices", "err", stripeErr(err))
			return errUnavailable
		}
		if inv == nil || inv.Status == "draft" {
			continue
		}
		out.Items = append(out.Items, InvoiceDTO{ID: inv.ID, Number: inv.Number, CreatedAt: time.Unix(inv.Created, 0).UTC(),
			Total: inv.Total, AmountPaid: inv.AmountPaid, Currency: string(inv.Currency), Status: string(inv.Status),
			HostedURL: inv.HostedInvoiceURL, PDFURL: inv.InvoicePDF})
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

// PaymentMethodDTO is what the settings page shows of a payment method;
// read from Stripe each time, never stored.
type PaymentMethodDTO struct {
	Type     string `json:"type"`
	Brand    string `json:"brand"`
	Last4    string `json:"last4"`
	ExpMonth int64  `json:"expMonth"`
	ExpYear  int64  `json:"expYear"`
}

func pmDTO(pm *stripe.PaymentMethod) *PaymentMethodDTO {
	if pm == nil || pm.ID == "" {
		return nil
	}
	out := &PaymentMethodDTO{Type: string(pm.Type)}
	switch {
	case pm.Card != nil:
		out.Brand, out.Last4, out.ExpMonth, out.ExpYear = string(pm.Card.Brand), pm.Card.Last4, pm.Card.ExpMonth, pm.Card.ExpYear
	case pm.SEPADebit != nil:
		out.Last4 = pm.SEPADebit.Last4
	}
	return out
}

func (s *service) paymentMethod(w http.ResponseWriter, r *http.Request) error {
	if err := s.readLimit(r); err != nil {
		return err
	}
	ctx := r.Context()
	uid := httpapi.UserFrom(ctx).ID
	out := struct {
		PaymentMethod *PaymentMethodDTO `json:"paymentMethod"`
	}{}
	cust, err := s.customerOfUser(ctx, uid)
	if errors.Is(err, store.ErrNotFound) {
		httpapi.JSON(w, http.StatusOK, out)
		return nil
	} else if err != nil {
		return err
	}
	// The subscription's own method wins over the customer's default.
	if subs, err := s.subscriptions(ctx, uid); err == nil && len(subs) > 0 && entitles(subs[0].Status) {
		params := &stripe.SubscriptionRetrieveParams{}
		params.AddExpand("default_payment_method")
		if sub, err := s.sc.V1Subscriptions.Retrieve(ctx, subs[0].ID, params); err == nil {
			out.PaymentMethod = pmDTO(sub.DefaultPaymentMethod)
		} else if !isMissing(err) {
			s.log.Warn("billing: payment method", "err", stripeErr(err))
			return errUnavailable
		}
	}
	if out.PaymentMethod == nil {
		params := &stripe.CustomerRetrieveParams{}
		params.AddExpand("invoice_settings.default_payment_method")
		c, err := s.sc.V1Customers.Retrieve(ctx, cust.CustomerID, params)
		if err != nil {
			s.log.Warn("billing: payment method", "err", stripeErr(err))
			return errUnavailable
		}
		if c.InvoiceSettings != nil {
			out.PaymentMethod = pmDTO(c.InvoiceSettings.DefaultPaymentMethod)
		}
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

// setDefaultPaymentMethod makes pm the customer's default and that of its
// running subscriptions (after a setup-mode Checkout).
func (s *service) setDefaultPaymentMethod(ctx context.Context, customerID, pm string) error {
	if _, err := s.sc.V1Customers.Update(ctx, customerID, &stripe.CustomerUpdateParams{
		InvoiceSettings: &stripe.CustomerUpdateInvoiceSettingsParams{DefaultPaymentMethod: stripe.String(pm)}}); err != nil {
		return err
	}
	params := &stripe.SubscriptionListParams{Customer: stripe.String(customerID), Status: stripe.String("all")}
	params.Limit = stripe.Int64(100)
	for sub, err := range s.sc.V1Subscriptions.List(ctx, params).All(ctx) {
		if err != nil {
			return err
		}
		if sub == nil || !entitles(string(sub.Status)) && string(sub.Status) != statusUnpaid && string(sub.Status) != statusIncomplete {
			continue
		}
		if _, err := s.sc.V1Subscriptions.Update(ctx, sub.ID, &stripe.SubscriptionUpdateParams{DefaultPaymentMethod: stripe.String(pm)}); err != nil {
			return err
		}
	}
	return nil
}

// AddressDTO is a billing address.
type AddressDTO struct {
	Line1      string `json:"line1"`
	Line2      string `json:"line2"`
	PostalCode string `json:"postalCode"`
	City       string `json:"city"`
	State      string `json:"state"`
	Country    string `json:"country"` // ISO 3166-1 alpha-2
}

// TaxIDDTO is a VAT id or another tax id.
type TaxIDDTO struct {
	Type  string `json:"type"` // Stripe's type, e.g. eu_vat
	Value string `json:"value"`
}

// CustomerDTO is GET/PUT /api/billing/customer: the details on invoices,
// kept at Stripe only.
type CustomerDTO struct {
	Name         string     `json:"name"`
	BusinessName string     `json:"businessName"`
	Email        string     `json:"email"`
	Address      AddressDTO `json:"address"`
	TaxID        *TaxIDDTO  `json:"taxId"`
}

func (s *service) customerDTO(ctx context.Context, customerID string) (*CustomerDTO, error) {
	params := &stripe.CustomerRetrieveParams{}
	params.AddExpand("tax_ids")
	c, err := s.sc.V1Customers.Retrieve(ctx, customerID, params)
	if err != nil {
		return nil, err
	}
	out := &CustomerDTO{Name: c.Name, BusinessName: c.BusinessName, Email: c.Email}
	if a := c.Address; a != nil {
		out.Address = AddressDTO{Line1: a.Line1, Line2: a.Line2, PostalCode: a.PostalCode, City: a.City, State: a.State, Country: a.Country}
	}
	if c.TaxIDs != nil {
		for _, t := range c.TaxIDs.Data {
			if t != nil {
				out.TaxID = &TaxIDDTO{Type: string(t.Type), Value: t.Value}
				break
			}
		}
	}
	return out, nil
}

func (s *service) customer(w http.ResponseWriter, r *http.Request) error {
	if err := s.readLimit(r); err != nil {
		return err
	}
	ctx := r.Context()
	cust, err := s.customerOrConflict(ctx, httpapi.UserFrom(ctx).ID)
	if err != nil {
		return err
	}
	out, err := s.customerDTO(ctx, cust.CustomerID)
	if err != nil {
		s.log.Warn("billing: read customer", "err", stripeErr(err))
		return errUnavailable
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

var (
	countryRe = regexp.MustCompile(`^[A-Z]{2}$`)
	taxTypeRe = regexp.MustCompile(`^[a-z]{2,3}_[a-z]{2,6}$`)
	taxValRe  = regexp.MustCompile(`^[A-Za-z0-9 .\-/]{2,40}$`)
)

func (s *service) updateCustomer(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	var in CustomerDTO
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if _, ok := s.a.Auth.Take("billing:manage:"+strconv.FormatInt(u.ID, 10), manageLimit); !ok {
		return &auth.RateLimitedError{RetryAfter: manageLimit.Window}
	}
	trim := func(p *string, max int) bool {
		*p = strings.TrimSpace(*p)
		return len(*p) <= max && !strings.ContainsAny(*p, "\r\n\x00")
	}
	fields := map[string]string{}
	for name, f := range map[string]*string{"name": &in.Name, "businessName": &in.BusinessName, "address.line1": &in.Address.Line1,
		"address.line2": &in.Address.Line2, "address.city": &in.Address.City, "address.state": &in.Address.State} {
		if !trim(f, 200) {
			fields[name] = "At most 200 characters on one line."
		}
	}
	if !trim(&in.Address.PostalCode, 20) {
		fields["address.postalCode"] = "Too long."
	}
	if !trim(&in.Email, 254) || in.Email != "" && (!strings.Contains(in.Email, "@") || strings.ContainsAny(in.Email, " <>,;")) {
		fields["email"] = "email_invalid"
	}
	in.Address.Country = strings.ToUpper(strings.TrimSpace(in.Address.Country))
	if in.Address.Country != "" && !countryRe.MatchString(in.Address.Country) {
		fields["address.country"] = "country_invalid"
	}
	if in.TaxID != nil {
		in.TaxID.Type, in.TaxID.Value = strings.TrimSpace(in.TaxID.Type), strings.TrimSpace(in.TaxID.Value)
		if in.TaxID.Value == "" {
			in.TaxID = nil
		} else if !taxTypeRe.MatchString(in.TaxID.Type) || !taxValRe.MatchString(in.TaxID.Value) {
			fields["taxId"] = "tax_id_invalid"
		}
	}
	if len(fields) > 0 {
		return httpapi.Invalid(fields)
	}
	cust, err := s.customerOrConflict(ctx, u.ID)
	if err != nil {
		return err
	}
	params := &stripe.CustomerUpdateParams{Name: stripe.String(in.Name), BusinessName: stripe.String(in.BusinessName),
		Address: &stripe.AddressParams{Line1: stripe.String(in.Address.Line1), Line2: stripe.String(in.Address.Line2),
			PostalCode: stripe.String(in.Address.PostalCode), City: stripe.String(in.Address.City), State: stripe.String(in.Address.State),
			Country: stripe.String(in.Address.Country)}}
	if in.Email != "" {
		params.Email = stripe.String(in.Email)
	}
	if _, err := s.sc.V1Customers.Update(ctx, cust.CustomerID, params); err != nil {
		return s.stripeInvalid(err, "address")
	}
	// The tax id: replace what is there when it changed.
	cur, err := s.customerDTO(ctx, cust.CustomerID)
	if err != nil {
		s.log.Warn("billing: read customer", "err", stripeErr(err))
		return errUnavailable
	}
	if !sameTaxID(cur.TaxID, in.TaxID) {
		lp := &stripe.TaxIDListParams{Customer: stripe.String(cust.CustomerID)}
		lp.Limit = stripe.Int64(20)
		lp.Single = true
		for t, err := range s.sc.V1TaxIDs.List(ctx, lp).All(ctx) {
			if err != nil {
				return s.stripeInvalid(err, "taxId")
			}
			if t == nil {
				continue
			}
			if _, err := s.sc.V1TaxIDs.Delete(ctx, t.ID, &stripe.TaxIDDeleteParams{Customer: stripe.String(cust.CustomerID)}); err != nil && !isMissing(err) {
				return s.stripeInvalid(err, "taxId")
			}
		}
		if in.TaxID != nil {
			if _, err := s.sc.V1TaxIDs.Create(ctx, &stripe.TaxIDCreateParams{Customer: stripe.String(cust.CustomerID),
				Type: stripe.String(in.TaxID.Type), Value: stripe.String(in.TaxID.Value)}); err != nil {
				return s.stripeInvalid(err, "taxId")
			}
		}
	}
	// Which fields changed, never their values.
	s.auditUser(ctx, u, "billing.details", map[string]any{"taxId": in.TaxID != nil})
	out, err := s.customerDTO(ctx, cust.CustomerID)
	if err != nil {
		s.log.Warn("billing: read customer", "err", stripeErr(err))
		return errUnavailable
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

func sameTaxID(a, b *TaxIDDTO) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Type == b.Type && strings.EqualFold(strings.ReplaceAll(a.Value, " ", ""), strings.ReplaceAll(b.Value, " ", ""))
}

// stripeInvalid turns Stripe's refusal of what the customer typed (a VAT id
// in the wrong format, an unknown country) into a field error; anything else
// is "unavailable".
func (s *service) stripeInvalid(err error, field string) error {
	var se *stripe.Error
	if errors.As(err, &se) && se.Type == stripe.ErrorTypeInvalidRequest && se.HTTPStatusCode == http.StatusBadRequest {
		if strings.HasPrefix(se.Param, "address") {
			field = "address"
		}
		// Stripe's English text never reaches the user: our own field code
		// (translated by the web app); Stripe's wording only at debug level.
		s.log.Debug("billing: stripe rejected a customer field", "field", field, "err", stripeErr(err), "param", se.Param)
		code := "value_invalid"
		switch {
		case field == "address":
			code = "address_invalid"
		case field == "taxId" || strings.Contains(se.Param, "tax_id") || se.Code == stripe.ErrorCodeTaxIDInvalid:
			field, code = "taxId", "tax_id_invalid"
		}
		return httpapi.Invalid(map[string]string{field: code})
	}
	s.log.Warn("billing: update customer", "err", stripeErr(err))
	return errUnavailable
}
