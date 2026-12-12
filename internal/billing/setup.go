package billing

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/stripe/stripe-go/v87"
)

// StatementDescriptor is what the plans show on a card or bank statement.
const StatementDescriptor = "UPLANCE MAIL"

// CatalogPlan is a product of "uplancemail billing setup-catalog": one
// Stripe Product per plan (type service, metadata tier=<key>), a monthly
// and a yearly Price (EUR, final: § 19 UStG, no VAT is added). The ids and
// lookup keys are the ones the sandbox catalog was made with, so a run
// finds them there and makes the same catalog in live mode.
type CatalogPlan struct {
	Key       string // tier name and plan key
	ProductID string // our own product id, the same in a sandbox and live
	Name      string // shown on Checkout, invoices and the portal
	Monthly   int64  // cents
	Yearly    int64
	// FoundingMonthly and FoundingYearly (cents, 0 = none) are the founding
	// prices (founding.go) on the same product, lookup keys
	// uplance_<plan>_founding_monthly|yearly. Only FoundingPlan has them.
	FoundingMonthly int64
	FoundingYearly  int64
}

// DefaultCatalog is the owner's price list (docs/BILLING.md).
var DefaultCatalog = []CatalogPlan{
	{Key: "business", ProductID: "uplance_business", Name: "Uplance Mail Business", Monthly: 2500, Yearly: 25000,
		FoundingMonthly: 1500, FoundingYearly: 15000},
	{Key: "business_pro", ProductID: "uplance_business_pro", Name: "Uplance Mail Business Pro", Monthly: 6900, Yearly: 69000},
}

// SetupOptions tune SetupCatalog.
type SetupOptions struct {
	// ReplacePrices makes a new Price when one with our lookup key has
	// another amount, moving the lookup key to it (existing subscriptions
	// keep their old price until changed in the portal or the Dashboard).
	ReplacePrices bool
}

// SetupCatalog creates the plans' Products and Prices at Stripe if they are
// missing (idempotent: products by id, prices by lookup key) and returns
// the UPLANCEMAIL_BILLING_PLANS line. It reports each step on out.
func SetupCatalog(ctx context.Context, sc *stripe.Client, plans []CatalogPlan, opt SetupOptions, out io.Writer) (string, error) {
	var pairs []string
	for _, p := range plans {
		prod, err := sc.V1Products.Retrieve(ctx, p.ProductID, nil)
		switch {
		case isMissing(err):
			params := &stripe.ProductCreateParams{ID: stripe.String(p.ProductID), Name: stripe.String(p.Name),
				Type: stripe.String("service"), StatementDescriptor: stripe.String(StatementDescriptor)}
			params.AddMetadata("tier", p.Key)
			params.SetIdempotencyKey("uplance-product-" + p.ProductID)
			if prod, err = sc.V1Products.Create(ctx, params); err != nil {
				return "", fmt.Errorf("create product %s: %s", p.ProductID, stripeErr(err))
			}
			fmt.Fprintf(out, "product %s: created\n", prod.ID)
		case err != nil:
			return "", fmt.Errorf("read product %s: %s", p.ProductID, stripeErr(err))
		case !prod.Active:
			if _, err := sc.V1Products.Update(ctx, p.ProductID, &stripe.ProductUpdateParams{Active: stripe.Bool(true)}); err != nil {
				return "", fmt.Errorf("reactivate product %s: %s", p.ProductID, stripeErr(err))
			}
			fmt.Fprintf(out, "product %s: reactivated\n", prod.ID)
		default:
			fmt.Fprintf(out, "product %s: exists\n", prod.ID)
		}
		for _, iv := range []struct {
			interval string
			amount   int64
		}{{IntervalMonth, p.Monthly}, {IntervalYear, p.Yearly}} {
			if err := setupPrice(ctx, sc, p, LookupKey(p.Key, iv.interval), p.Name, iv.interval, iv.amount, opt, out); err != nil {
				return "", err
			}
		}
		// The founding prices: a key of their own, never a plan's normal price.
		for _, iv := range []struct {
			interval string
			amount   int64
		}{{IntervalMonth, p.FoundingMonthly}, {IntervalYear, p.FoundingYearly}} {
			if iv.amount <= 0 || p.Key != FoundingPlan {
				continue
			}
			if err := setupPrice(ctx, sc, p, FoundingLookupKey(iv.interval), p.Name+" Founding", iv.interval, iv.amount, opt, out); err != nil {
				return "", err
			}
		}
		pairs = append(pairs, p.Key+"="+p.ProductID)
	}
	return EnvPlans + "=" + strings.Join(pairs, ";"), nil
}

func setupPrice(ctx context.Context, sc *stripe.Client, p CatalogPlan, lk, name, interval string, amount int64, opt SetupOptions, out io.Writer) error {
	params := &stripe.PriceListParams{LookupKeys: []*string{stripe.String(lk)}, Active: stripe.Bool(true)}
	params.Limit = stripe.Int64(10)
	params.Single = true
	var found *stripe.Price
	for pr, err := range sc.V1Prices.List(ctx, params).All(ctx) {
		if err != nil {
			return fmt.Errorf("read price %s: %s", lk, stripeErr(err))
		}
		if pr != nil {
			found = pr
			break
		}
	}
	if found != nil {
		prodID := ""
		if found.Product != nil {
			prodID = found.Product.ID
		}
		same := prodID == p.ProductID && found.UnitAmount == amount && string(found.Currency) == "eur" &&
			found.Recurring != nil && string(found.Recurring.Interval) == interval && found.Recurring.IntervalCount <= 1
		if same {
			fmt.Fprintf(out, "price %s: exists (%s)\n", lk, found.ID)
			return nil
		}
		if !opt.ReplacePrices {
			return fmt.Errorf("price %s (%s) differs from %d.%02d EUR per %s on %s: change it in the Dashboard or run again with -replace-prices",
				lk, found.ID, amount/100, amount%100, interval, p.ProductID)
		}
	}
	cp := &stripe.PriceCreateParams{
		Product: stripe.String(p.ProductID), Currency: stripe.String("eur"), UnitAmount: stripe.Int64(amount),
		Recurring: &stripe.PriceCreateRecurringParams{Interval: stripe.String(interval)},
		LookupKey: stripe.String(lk),
		Nickname:  stripe.String(name + " (" + interval + "ly)"),
		// tax_behavior stays unspecified, as in the sandbox: no tax is
		// collected (§ 19 UStG). Stripe lets it be set once later, should
		// Stripe Tax ever be switched on.
	}
	if found != nil {
		cp.TransferLookupKey = stripe.Bool(true)
	}
	cp.SetIdempotencyKey(fmt.Sprintf("uplance-price-%s-%d", lk, amount))
	pr, err := sc.V1Prices.Create(ctx, cp)
	if err != nil {
		return fmt.Errorf("create price %s: %s", lk, stripeErr(err))
	}
	fmt.Fprintf(out, "price %s: created (%s, %d.%02d EUR per %s)\n", lk, pr.ID, amount/100, amount%100, interval)
	return nil
}
