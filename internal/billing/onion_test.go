package billing_test

import (
	"net/http"
	"testing"

	"uplancemail/internal/apptest"
)

// Nothing can be bought over the onion service; the same client on the
// clearnet host still can.
func TestOnionRefusesPurchases(t *testing.T) {
	e := start(t)
	e.c.Host = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefab.onion"
	checkout := map[string]string{"purpose": "checkout", "plan": "business", "interval": "month"}
	for _, path := range []string{"/api/billing/pay-link", "/api/billing/change", "/api/billing/resume", "/api/billing/portal"} {
		var errOut apptest.APIError
		if code := e.c.Do(http.MethodPost, path, checkout, nil, &errOut); code != http.StatusForbidden || errOut.Error.Code != "onion_not_supported" {
			t.Errorf("%s over Tor = %d %s, want 403 onion_not_supported", path, code, errOut.Error.Code)
		}
	}
	if n := e.count(`SELECT count(*) FROM billing_pay_tokens`); n != 0 {
		t.Fatalf("%d pay tokens made over Tor", n)
	}
	// Reading the plan stays possible.
	if code := e.c.Get("/api/billing", nil); code != http.StatusOK {
		t.Errorf("GET /api/billing over Tor = %d", code)
	}
	e.c.Host = ""
	e.payLink(e.c, checkout)
}
