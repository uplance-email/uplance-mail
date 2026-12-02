package billing_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/billing"
)

// The free-text check: links, bare domains, phone numbers, also in
// full-width characters; ordinary text, dates and amounts pass.
func TestDeclarationTextCheck(t *testing.T) {
	for _, bad := range []string{
		"https://evil.example/login", "www.evil.example", "evil-bank.example/verify", "Hotline +49 30 1234567",
		"Ruf an: 030 123 45 67", "ｈｔｔｐｓ：／／evil.example", "support@evil.example",
	} {
		if !billing.HasLink(bad) {
			t.Errorf("%q passed", bad)
		}
	}
	for _, ok := range []string{
		"Uplance-Mail-Abo", "Business Pro, jährlich", "Dienst seit 01.11.2026 nicht erreichbar", "Ann Müller", "19 € pro Monat",
		"z.B. wegen Umzug", "Vertrag Nr. 4711",
	} {
		if billing.HasLink(ok) {
			t.Errorf("%q refused", ok)
		}
	}
}

// Nobody locks the signed-in holder out of the forms: a full limit for
// everyone else does not count against the holder's own declaration. And
// the extra address of a declaration by someone else gets a fixed text,
// nothing the sender typed.
func TestDeclarationLimitsAndFixedReceipt(t *testing.T) {
	e := start(t)
	defer billing.SetGlobalDeclarationLimit(1)()
	_, _, sub := e.purchase(e.c, "business", prodBiz, "month", true)
	anon := e.Client()
	post := func(c *apptest.Client, body map[string]string) int {
		t.Helper()
		var errOut apptest.APIError
		return c.Do(http.MethodPost, "/api/billing/cancellation", body, nil, &errOut)
	}
	if code := post(anon, map[string]string{"identity": "ann@uplance.test", "name": "Ann", "contract": "Konto gesperrt, bitte Kundendienst anrufen",
		"confirmTo": "victim@example.org", "lang": "de"}); code != http.StatusOK {
		t.Fatalf("first anonymous = %d", code)
	}
	if code := post(e.Client(), map[string]string{"identity": "nobody@uplance.test"}); code != http.StatusTooManyRequests {
		t.Errorf("global limit for anyone else = %d", code)
	}
	if code := post(e.c, map[string]string{"identity": "ann@uplance.test", "lang": "de"}); code != http.StatusOK {
		t.Errorf("the signed-in holder is locked out: %d", code)
	}
	if !e.f.subs[sub].CancelAtPeriodEnd {
		t.Error("the holder's own cancellation was not processed")
	}
	billing.ProcessDeclarations(e.App)
	ext := e.out.to("victim@example.org", "Eingangsbestätigung")
	if len(ext) != 1 || strings.Contains(ext[0].Body, "Kundendienst") || strings.Contains(ext[0].Body, "Ann") || !strings.Contains(ext[0].Body, "Referenz: K-") {
		t.Errorf("extra receipt must be the fixed text: %+v", ext)
	}
	var errOut apptest.APIError
	if code := anon.Do(http.MethodPost, "/api/billing/withdrawal", map[string]string{"identity": "https://evil.example/login"}, nil, &errOut); code != http.StatusUnprocessableEntity ||
		errOut.Error.Fields["identity"] == "" {
		t.Errorf("a link as the account = %d %v", code, errOut.Error.Fields)
	}
}

// No plan is sold while the provider's details for the contract
// confirmation are missing; the admin overview says why.
func TestNoSaleWithoutOperator(t *testing.T) {
	e := start(t)
	if err := e.App.Store.SetSetting(context.Background(), "legal.operator", `{"name":"Test Operator"}`); err != nil {
		t.Fatal(err)
	}
	var errOut apptest.APIError
	if code := e.c.Do(http.MethodPost, "/api/billing/pay-link", map[string]string{"purpose": "checkout", "plan": "business", "interval": "month"}, nil, &errOut); code != http.StatusConflict ||
		errOut.Error.Code != "billing_not_ready" {
		t.Errorf("pay-link without operator data = %d %s", code, errOut.Error.Code)
	}
	e.Admin("root@uplance.test", pw)
	var ov struct{ Problems []string }
	if code := e.Login("root@uplance.test", pw).Get("/api/admin/billing", &ov); code != http.StatusOK || len(ov.Problems) == 0 ||
		!strings.Contains(strings.Join(ov.Problems, " "), "operator data") {
		t.Errorf("overview %d %v", code, ov.Problems)
	}
}
