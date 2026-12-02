package main

import (
	"flag"
	"fmt"
	"strings"

	"uplancemail/internal/billing"
)

// EnvStripeSetupKey is the key "billing setup-catalog" uses: a restricted
// key with Products and Prices write access, made for this one run and
// deleted afterwards (the server's own key needs only read access to them).
const EnvStripeSetupKey = "UPLANCEMAIL_STRIPE_SETUP_KEY"

// newCatalogClient is replaced in tests by a client of a fake Stripe.
var newCatalogClient = billing.NewCLIClient

// `uplancemail billing setup-catalog`: the Stripe products and prices of
// the paid plans (docs/BILLING.md). The key is read from the environment,
// never from a flag (it would end up in the shell history and the process
// list).
func (c *cli) billingSetupCatalog(args []string) error {
	var replace bool
	if err := c.parse("billing setup-catalog", args, func(fs *flag.FlagSet) {
		fs.BoolVar(&replace, "replace-prices", false, "make a new price where one with our lookup key has another amount")
	}); err != nil {
		return err
	}
	if len(c.args) > 0 {
		fmt.Fprintf(c.errOut, "uplancemail billing setup-catalog: unexpected argument %q\n", c.args[0])
		return errUsage
	}
	key := strings.TrimSpace(c.getenv(EnvStripeSetupKey))
	if key == "" {
		key = strings.TrimSpace(c.getenv(billing.EnvAPIKey))
	}
	if key == "" {
		return fmt.Errorf("set %s (a restricted key with Products: Write and Prices: Write) in the environment", EnvStripeSetupKey)
	}
	mode := "live"
	if strings.Contains(key, "_test_") {
		mode = "test (sandbox)"
	}
	fmt.Fprintf(c.out, "Stripe mode: %s\n", mode)
	line, err := billing.SetupCatalog(c.ctx, newCatalogClient(key), billing.DefaultCatalog, billing.SetupOptions{ReplacePrices: replace}, c.out)
	if err != nil {
		return err
	}
	// The product of voluntary support payments (no prices: each payment
	// names its amount).
	support := strings.TrimSpace(c.getenv(billing.EnvSupport))
	if support == "" {
		support = billing.DefaultSupportProduct
	}
	if err := billing.SetupSupportProduct(c.ctx, newCatalogClient(key), support, c.out); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "\nSet on the server (quoted: the value contains ';'):\n%s='%s'\n", billing.EnvPlans, strings.TrimPrefix(line, billing.EnvPlans+"="))
	return nil
}
