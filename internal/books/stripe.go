package books

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/stripe/stripe-go/v87"
)

// Kinds of a journal entry (column "Art").
const (
	KindIncome          = "Einnahme"
	KindRefund          = "Erstattung"
	KindRefundReversed  = "Erstattung storniert"
	KindDispute         = "Rückbuchung"
	KindDisputeReversal = "Rückbuchung zurück"
	KindStripeFee       = "Stripe-Gebühr (separat)"
	KindPayout          = "Auszahlung"
	KindPayoutReturned  = "Auszahlung zurückgebucht"
	KindOther           = "Sonstiges"
)

// Categories (column "Kategorie").
const (
	CatRevenue = "Umsatzerlöse (§ 19 UStG)"
	CatSupport = "Freiwillige Unterstützung (nicht steuerbar, kein Umsatz)"
	CatExpense = "Betriebsausgabe"
	CatTransit = "Geldtransit"
)

// unknownProduct names a payment whose product could not be found.
const unknownProduct = "unbekannt"

// entry is one balance transaction, as the journal shows it. It holds
// nothing personal: Stripe's ids, amounts and dates, the product's name and
// the invoice number.
type entry struct {
	ID          string // txn_…
	Created     time.Time
	Type        string // Stripe's type
	Source      string // the source object's id (ch_…, re_…, du_…, po_…)
	Amount      int64  // gross, in cents (negative = money out)
	Fee         int64
	Net         int64
	Currency    string
	AvailableOn time.Time
	Kind        string
	Product     string // product name ("" for fees, payouts and the rest)
	ProductID   string
	Category    string
	Invoice     string // the invoice number, if any
}

// beleg is the journal's voucher: the source object (the charge, refund,
// dispute or payout) when there is one, else the balance transaction.
func (e *entry) beleg() string {
	if e.Source != "" {
		return e.Source
	}
	return e.ID
}

// resolution is what a charge paid for (cached per run).
type resolution struct {
	ProductID, Product, Category, Invoice string
}

// resolver looks up the products behind charges. One per run: the caches
// keep each object read once.
type resolver struct {
	s        *service
	charges  map[string]resolution
	products map[string]string
}

func (s *service) newResolver() *resolver {
	return &resolver{s: s, charges: map[string]resolution{}, products: map[string]string{}}
}

func isMissing(err error) bool {
	var se *stripe.Error
	return errors.As(err, &se) && (se.Code == stripe.ErrorCodeResourceMissing || se.HTTPStatusCode == http.StatusNotFound)
}

// stripeErr describes a Stripe error without anything from the request.
func stripeErr(err error) error {
	var se *stripe.Error
	if errors.As(err, &se) {
		parts := []string{"stripe"}
		for _, v := range []string{string(se.Type), string(se.Code), http.StatusText(se.HTTPStatusCode), se.RequestID} {
			if v != "" {
				parts = append(parts, v)
			}
		}
		return errors.New(strings.Join(parts, " "))
	}
	return err
}

// transactions reads every balance transaction created in [from, to) and
// classifies it. Any Stripe error fails the whole read (no half reports).
func (s *service) transactions(ctx context.Context, r *resolver, from, to time.Time) ([]*entry, error) {
	params := &stripe.BalanceTransactionListParams{CreatedRange: &stripe.RangeQueryParams{
		GreaterThanOrEqual: from.Unix(), LesserThan: to.Unix()}}
	params.Limit = stripe.Int64(100)
	var out []*entry
	for bt, err := range s.sc.V1BalanceTransactions.List(ctx, params).All(ctx) {
		if err != nil {
			return nil, fmt.Errorf("balance transactions: %w", stripeErr(err))
		}
		e, err := r.classify(ctx, bt)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	// Stripe lists the newest first; the journal runs forward.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

func (r *resolver) classify(ctx context.Context, bt *stripe.BalanceTransaction) (*entry, error) {
	e := &entry{ID: bt.ID, Created: time.Unix(bt.Created, 0).In(berlin), Type: string(bt.Type), Amount: bt.Amount, Fee: bt.Fee,
		Net: bt.Net, Currency: strings.ToLower(string(bt.Currency)), AvailableOn: time.Unix(bt.AvailableOn, 0).In(berlin)}
	if bt.Source != nil {
		e.Source = bt.Source.ID
	}
	switch bt.Type {
	case "charge", "payment":
		e.Kind = KindIncome
	case "refund", "payment_refund":
		e.Kind = KindRefund
	case "refund_failure", "payment_reversal", "payment_failure_refund":
		// A refund that did not happen (or a reversed refund): the money is
		// back, in the category of the refunded charge.
		e.Kind = KindRefundReversed
	case "adjustment":
		switch {
		case bt.ReportingCategory == stripe.BalanceTransactionReportingCategoryDispute:
			e.Kind = KindDispute
		case bt.ReportingCategory == stripe.BalanceTransactionReportingCategoryDisputeReversal:
			e.Kind = KindDisputeReversal
		case isDisputeID(e.Source) && bt.Amount < 0:
			e.Kind = KindDispute
		case isDisputeID(e.Source):
			e.Kind = KindDisputeReversal
		default:
			e.Kind = KindOther + " (adjustment)"
		}
	case "stripe_fee", "stripe_fx_fee", "tax_fee":
		// Stripe's own text ("Billing - Usage Fee (…)"): about Stripe's
		// service, never about a customer.
		e.Kind, e.Category, e.Product = KindStripeFee, CatExpense, strings.TrimSpace(bt.Description)
	case "payout":
		e.Kind, e.Category = KindPayout, CatTransit
	case "payout_cancel", "payout_failure":
		e.Kind, e.Category = KindPayoutReturned, CatTransit
	default:
		e.Kind = KindOther + " (" + string(bt.Type) + ")"
	}
	if paymentKind(e.Kind) {
		res, err := r.source(ctx, e.Source)
		if err != nil {
			return nil, err
		}
		e.ProductID, e.Product, e.Category, e.Invoice = res.ProductID, res.Product, res.Category, res.Invoice
	}
	return e, nil
}

// paymentKind: the kinds that carry the product and category of a charge.
func paymentKind(k string) bool {
	switch k {
	case KindIncome, KindRefund, KindRefundReversed, KindDispute, KindDisputeReversal:
		return true
	}
	return false
}

func isDisputeID(id string) bool { return strings.HasPrefix(id, "du_") || strings.HasPrefix(id, "dp_") }

func isRefundID(id string) bool { return strings.HasPrefix(id, "re_") || strings.HasPrefix(id, "pyr_") }

// source resolves the charge behind a balance transaction's source (the
// charge itself, a refund or a dispute), across requests through the LRU:
// what an object paid for never changes.
func (r *resolver) source(ctx context.Context, id string) (resolution, error) {
	if id == "" {
		return resolution{Product: unknownProduct, Category: CatRevenue}, nil
	}
	if res, ok := r.s.resolved.get(id); ok {
		return res, nil
	}
	charge := id
	var err error
	switch {
	case isRefundID(id):
		charge, err = r.chargeOfRefund(ctx, id)
	case isDisputeID(id):
		charge, err = r.chargeOfDispute(ctx, id)
	}
	if err != nil {
		return resolution{}, err
	}
	res, err := r.charge(ctx, charge)
	if err != nil {
		return resolution{}, err
	}
	r.s.resolved.put(id, res)
	return res, nil
}

func (r *resolver) chargeOfRefund(ctx context.Context, id string) (string, error) {
	re, err := r.s.sc.V1Refunds.Retrieve(ctx, id, nil)
	if isMissing(err) {
		return "", nil
	} else if err != nil {
		return "", fmt.Errorf("refund %s: %w", id, stripeErr(err))
	}
	if re.Charge != nil {
		return re.Charge.ID, nil
	}
	return "", nil
}

func (r *resolver) chargeOfDispute(ctx context.Context, id string) (string, error) {
	d, err := r.s.sc.V1Disputes.Retrieve(ctx, id, nil)
	if isMissing(err) {
		return "", nil
	} else if err != nil {
		return "", fmt.Errorf("dispute %s: %w", id, stripeErr(err))
	}
	if d.Charge != nil {
		return d.Charge.ID, nil
	}
	return "", nil
}

// charge finds what the charge paid for: an invoice (subscriptions and
// invoices: invoice payment → invoice → its lines' product) or a one-off
// Checkout Session (→ its line items' product); else "unbekannt".
// Support: billing's support product, or the PaymentIntent's (or the
// session's) metadata purpose=support; never while billing has support off
// by an invalid product id.
func (r *resolver) charge(ctx context.Context, id string) (resolution, error) {
	if res, ok := r.charges[id]; ok {
		return res, nil
	}
	res := resolution{Product: unknownProduct, Category: CatRevenue}
	if id == "" {
		return res, nil
	}
	params := &stripe.ChargeRetrieveParams{}
	params.AddExpand("payment_intent")
	ch, err := r.s.sc.V1Charges.Retrieve(ctx, id, params)
	if isMissing(err) {
		r.charges[id] = res
		return res, nil
	} else if err != nil {
		return res, fmt.Errorf("charge %s: %w", id, stripeErr(err))
	}
	support := false
	if pi := ch.PaymentIntent; pi != nil && pi.ID != "" {
		support = pi.Metadata["purpose"] == "support"
		var meta map[string]string
		if res.ProductID, res.Invoice, err = r.invoiceProduct(ctx, pi.ID); err == nil && res.ProductID == "" && res.Invoice == "" {
			res.ProductID, meta, err = r.sessionProduct(ctx, pi.ID)
			support = support || meta["purpose"] == "support"
		}
		if err != nil {
			return res, err
		}
	}
	if res.ProductID != "" {
		if res.Product, err = r.productName(ctx, res.ProductID); err != nil {
			return res, err
		}
	}
	sp := r.s.cfg.supportProduct
	if sp != "" && (support || res.ProductID == sp) {
		res.Category = CatSupport
	}
	r.charges[id] = res
	return res, nil
}

// invoiceProduct: the invoice paid by the PaymentIntent, its number and the
// product of its first line with one.
func (r *resolver) invoiceProduct(ctx context.Context, pi string) (product, number string, err error) {
	params := &stripe.InvoicePaymentListParams{Payment: &stripe.InvoicePaymentListPaymentParams{
		Type: stripe.String("payment_intent"), PaymentIntent: stripe.String(pi)}}
	params.Limit = stripe.Int64(1)
	params.Single = true
	var invID string
	for ip, err := range r.s.sc.V1InvoicePayments.List(ctx, params).All(ctx) {
		if err != nil {
			return "", "", fmt.Errorf("invoice payments of %s: %w", pi, stripeErr(err))
		}
		if ip != nil && ip.Invoice != nil {
			invID = ip.Invoice.ID
		}
		break
	}
	if invID == "" {
		return "", "", nil
	}
	inv, err := r.s.sc.V1Invoices.Retrieve(ctx, invID, nil)
	if isMissing(err) {
		return "", "", nil
	} else if err != nil {
		return "", "", fmt.Errorf("invoice %s: %w", invID, stripeErr(err))
	}
	if inv.Lines != nil {
		for _, l := range inv.Lines.Data {
			if l != nil && l.Pricing != nil && l.Pricing.PriceDetails != nil && l.Pricing.PriceDetails.Product != "" {
				return l.Pricing.PriceDetails.Product, inv.Number, nil
			}
		}
	}
	return "", inv.Number, nil
}

// sessionProduct: the Checkout Session of the PaymentIntent (one-off
// payments) and the product of its first line item.
func (r *resolver) sessionProduct(ctx context.Context, pi string) (string, map[string]string, error) {
	params := &stripe.CheckoutSessionListParams{PaymentIntent: stripe.String(pi)}
	params.Limit = stripe.Int64(1)
	params.Single = true
	var cs *stripe.CheckoutSession
	for x, err := range r.s.sc.V1CheckoutSessions.List(ctx, params).All(ctx) {
		if err != nil {
			return "", nil, fmt.Errorf("checkout sessions of %s: %w", pi, stripeErr(err))
		}
		cs = x
		break
	}
	if cs == nil || cs.ID == "" {
		return "", nil, nil
	}
	lp := &stripe.CheckoutSessionListLineItemsParams{Session: stripe.String(cs.ID)}
	lp.Limit = stripe.Int64(10)
	lp.Single = true
	for li, err := range r.s.sc.V1CheckoutSessions.ListLineItems(ctx, lp).All(ctx) {
		if isMissing(err) {
			break
		} else if err != nil {
			return "", nil, fmt.Errorf("line items of %s: %w", cs.ID, stripeErr(err))
		}
		if li != nil && li.Price != nil && li.Price.Product != nil && li.Price.Product.ID != "" {
			return li.Price.Product.ID, cs.Metadata, nil
		}
	}
	return "", cs.Metadata, nil
}

func (r *resolver) productName(ctx context.Context, id string) (string, error) {
	if n, ok := r.products[id]; ok {
		return n, nil
	}
	p, err := r.s.sc.V1Products.Retrieve(ctx, id, nil)
	name := id
	switch {
	case isMissing(err):
	case err != nil:
		return "", fmt.Errorf("product %s: %w", id, stripeErr(err))
	case strings.TrimSpace(p.Name) != "":
		name = strings.TrimSpace(p.Name)
	}
	r.products[id] = name
	return name, nil
}
