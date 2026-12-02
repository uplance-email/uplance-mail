package billing_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/billing"
)

const prodSupport = billing.DefaultSupportProduct

// withSupportProduct adds the support product to the fake Stripe.
func (e *tenv) withSupportProduct() {
	e.f.mu.Lock()
	e.f.products[prodSupport] = map[string]any{"id": prodSupport, "object": "product", "active": true, "name": billing.SupportProductName}
	e.f.mu.Unlock()
}

// supportLink asks for a support pay link; it returns the HTTP status, the
// token (on success) and the error code.
func (e *tenv) supportLink(c *apptest.Client, amount any) (int, string, string) {
	e.t.Helper()
	var out struct {
		URL string `json:"url"`
	}
	var errOut apptest.APIError
	code := c.Do(http.MethodPost, "/api/billing/pay-link", map[string]any{"purpose": "support", "amount": amount}, &out, &errOut)
	if code != http.StatusOK {
		return code, "", errOut.Error.Code
	}
	u, err := url.Parse(out.URL)
	if err != nil || u.Scheme+"://"+u.Host != payOrigin || u.Path != "/checkout" {
		e.t.Fatalf("support pay link %q", out.URL)
	}
	frag, _ := url.ParseQuery(u.Fragment)
	return code, frag.Get("t"), ""
}

// support goes the whole way to a support Checkout Session.
func (e *tenv) support(c *apptest.Client, amount int64) (*fakeSession, map[string]any) {
	e.t.Helper()
	code, tok, errCode := e.supportLink(c, amount)
	if code != http.StatusOK {
		e.t.Fatalf("support pay-link %d: HTTP %d %s", amount, code, errCode)
	}
	code, _, b := e.payReq(http.MethodPost, "/api/pay/session", map[string]string{"token": tok, "lang": "de"}, nil)
	if code != http.StatusOK {
		e.t.Fatalf("support pay session: HTTP %d %s", code, b)
	}
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return e.f.lastSession(), out
}

func TestSupportPayLinkAmounts(t *testing.T) {
	e := start(t)
	for _, bad := range []any{0, 99, 100, 200, 150, -100, 50100, 60000, 1000.5} {
		if code, _, errCode := e.supportLink(e.c, bad); code != http.StatusUnprocessableEntity && code != http.StatusBadRequest {
			t.Errorf("amount %v = %d %s, want 422", bad, code, errCode)
		}
	}
	if code, _, _ := e.supportLink(e.c, "500"); code == http.StatusOK {
		t.Errorf("an amount as text was taken")
	}
	if n := e.count(`SELECT count(*) FROM billing_pay_tokens`); n != 0 {
		t.Fatalf("%d tokens for invalid amounts", n)
	}
	for _, ok := range []int64{300, 2500, 50000} {
		if code, tok, errCode := e.supportLink(e.c, ok); code != http.StatusOK || tok == "" {
			t.Errorf("amount %d = %d %s", ok, code, errCode)
		}
	}
	if n := e.count(`SELECT count(*) FROM billing_pay_tokens WHERE user_id = ? AND purpose = 'support' AND amount IN (300, 2500, 50000) AND plan = ''`, e.ann.ID); n != 3 {
		t.Errorf("%d support tokens stored", n)
	}
	// Three support links a day per account (card testing).
	if code, _, _ := e.supportLink(e.c, 500); code != http.StatusTooManyRequests {
		t.Errorf("fourth support link today = %d, want 429", code)
	}
}

// Only signed in, never over Tor, not without the operator's details, and
// not while the product is missing at Stripe (the plans keep working).
func TestSupportRefused(t *testing.T) {
	e := start(t)
	e.f.mu.Lock()
	delete(e.f.products, prodSupport)
	e.f.mu.Unlock()
	if code, _, errCode := e.supportLink(e.c, 500); code != http.StatusConflict || errCode != "support_unavailable" {
		t.Errorf("without the product = %d %s", code, errCode)
	}
	e.payLink(e.c, map[string]string{"purpose": "checkout", "plan": "business", "interval": "month"})
	e.Admin("root@uplance.test", pw)
	root := e.Login("root@uplance.test", pw)
	var ov struct {
		Problems []string
		Support  struct {
			Available bool
			ProductID string
		}
	}
	if code := root.Get("/api/admin/billing?refresh=1", &ov); code != http.StatusOK || ov.Support.Available || ov.Support.ProductID != prodSupport ||
		!strings.Contains(strings.Join(ov.Problems, " "), "support product "+prodSupport) {
		t.Errorf("overview without the product: %d %+v", code, ov)
	}

	e.withSupportProduct()
	root.Get("/api/admin/billing?refresh=1", nil) // forget the cached answer
	if code, _, errCode := e.supportLink(e.Client(), 500); code != http.StatusUnauthorized {
		t.Errorf("signed out = %d %s, want 401", code, errCode)
	}
	onion := e.Login("ann@uplance.test", pw)
	onion.Host = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefab.onion"
	if code, _, errCode := e.supportLink(onion, 500); code != http.StatusForbidden || errCode != "onion_not_supported" {
		t.Errorf("over Tor = %d %s", code, errCode)
	}
	if err := e.App.Store.SetSetting(context.Background(), "legal.operator", `{"name":"Test Operator"}`); err != nil {
		t.Fatal(err)
	}
	if code, _, errCode := e.supportLink(e.c, 500); code != http.StatusConflict || errCode != "billing_not_ready" {
		t.Errorf("without operator data = %d %s", code, errCode)
	}
	if n := e.count(`SELECT count(*) FROM billing_pay_tokens WHERE purpose = 'support'`); n != 0 {
		t.Errorf("%d support tokens made", n)
	}
}

// The session: a one-time payment of the chosen amount on the support
// product, no subscription data, no consent, no donation wording.
func TestSupportSession(t *testing.T) {
	e := start(t)
	s, out := e.support(e.c, 2500)
	f := s.Form
	want := map[string]string{
		"mode": "payment", "ui_mode": "elements", "line_items[0][price_data][unit_amount]": "2500",
		"line_items[0][price_data][currency]": "eur", "line_items[0][price_data][product]": prodSupport, "line_items[0][quantity]": "1",
		"customer_creation": "if_required", "managed_payments[enabled]": "false", "metadata[purpose]": "support",
	}
	for k, v := range want {
		if f.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, f.Get(k), v)
		}
	}
	for k := range f {
		if strings.HasPrefix(k, "subscription_data") || strings.HasPrefix(k, "consent_collection") || k == "submit_type" ||
			k == "line_items[0][price]" || k == "allow_promotion_codes" || k == "customer" || k == "billing_address_collection" {
			t.Errorf("unexpected param %s=%q", k, f.Get(k))
		}
	}
	if !strings.HasPrefix(f.Get("return_url"), payOrigin+"/done?session_id=") || f.Get("client_reference_id") == "" {
		t.Errorf("return %q ref %q", f.Get("return_url"), f.Get("client_reference_id"))
	}
	sup, _ := out["support"].(map[string]any)
	if out["purpose"] != "support" || out["uiMode"] != "elements" || sup == nil || sup["amount"] != float64(2500) || sup["currency"] != "eur" ||
		out["consent"] != nil || out["summary"] != nil || (out["checkout"] != nil && out["checkout"] != "") {
		t.Errorf("pay session %v", out)
	}
	if n := e.count(`SELECT count(*) FROM billing_checkouts WHERE token = ? AND purpose = 'support' AND session_id = ?`, f.Get("client_reference_id"), s.ID); n != 1 {
		t.Errorf("checkout row %d", n)
	}
	// Nothing here calls it a donation.
	_, _, page := e.payReq(http.MethodGet, "/pay.js", nil, nil)
	words := strings.ToLower(strings.ReplaceAll(string(page), "Keine Spende im steuerlichen Sinn, keine Spendenquittung", ""))
	words = strings.ReplaceAll(words, "not a donation for tax purposes, no donation receipt", "")
	for _, w := range []string{"spende", "donat"} {
		if strings.Contains(words, w) {
			t.Errorf("pay.js says %q", w)
		}
	}
	// A subscriber's customer is used again.
	customer, _ := e.upgrade("business", prodBiz)
	s, _ = e.support(e.c, 500)
	if s.Form.Get("customer") != customer || s.Form.Get("customer_creation") != "" || s.Form.Get("mode") != "payment" {
		t.Errorf("subscriber's support session %v", s.Form)
	}
	if e.tier(e.ann).Name != "business" {
		t.Errorf("tier %s", e.tier(e.ann).Name)
	}
}

func TestSupportWebhook(t *testing.T) {
	e := start(t)
	before := e.tier(e.ann)
	s, _ := e.support(e.c, 1000)

	// A delayed payment method: completed but not paid yet → nothing.
	e.f.setSession(s.ID, func(fs *fakeSession) {
		fs.Status, fs.PaymentStatus, fs.PaymentIntent = "complete", "unpaid", "pi_"+fs.ID
	})
	if code := e.sessionEvent("checkout.session.completed", s); code != http.StatusOK {
		t.Fatalf("completed: HTTP %d", code)
	}
	if n := e.count(`SELECT count(*) FROM billing_support`); n != 0 {
		t.Fatalf("unpaid support recorded")
	}
	pi := e.f.completePayment(s.ID, "paid")
	for _, typ := range []string{"checkout.session.async_payment_succeeded", "checkout.session.completed"} {
		if code := e.sessionEvent(typ, s); code != http.StatusOK {
			t.Fatalf("%s: HTTP %d", typ, code)
		}
	}
	if n := e.count(`SELECT count(*) FROM billing_support WHERE user_id = ? AND amount = 1000 AND currency = 'eur' AND session_id = ? AND payment_intent = ?`,
		e.ann.ID, s.ID, pi); n != 1 {
		t.Fatalf("support rows %d", n)
	}
	if n := e.count(`SELECT count(*) FROM billing_support`); n != 1 || e.audits("billing.support") != 1 {
		t.Errorf("%d rows, %d audits: recorded more than once", n, e.audits("billing.support"))
	}
	// No plan, no customer link, no mail.
	if tr := e.tier(e.ann); tr.ID != before.ID || e.count(`SELECT count(*) FROM billing_customers`) != 0 {
		t.Errorf("tier %s, customers %d", tr.Name, e.count(`SELECT count(*) FROM billing_customers`))
	}
	if st := e.state(e.c); st.Plan != "free" || st.Subscription != nil || st.HasCustomer {
		t.Errorf("state after support %+v", st)
	}
	if n := len(e.out.to("ann@uplance.test", "")); n != 0 {
		t.Errorf("%d mails sent for a support payment", n)
	}
	// The done page knows it is support.
	if code, _, b := e.payReq(http.MethodGet, "/api/pay/status?session_id="+s.ID, nil, nil); code != http.StatusOK || !strings.Contains(string(b), `"purpose":"support"`) {
		t.Errorf("status %d %s", code, b)
	}

	// Other payment-mode sessions are not ours: no reference, a foreign
	// reference, or one of ours that is not support. Also not a payment
	// link of the account's other products that carries one of our
	// references (anyone can add ?client_reference_id= to a payment link).
	f := s.Form
	if pi := f.Get("payment_intent_data[metadata][purpose]"); pi != "support" || f.Get("payment_intent_data[description]") == "" {
		t.Errorf("payment intent marks: purpose %q description %q", pi, f.Get("payment_intent_data[description]"))
	}
	e.f.mu.Lock()
	e.f.sessions["cs_foreign_link"] = &fakeSession{ID: "cs_foreign_link", Mode: "payment", ClientRef: f.Get("client_reference_id"), Status: "complete",
		PaymentStatus: "paid", PaymentIntent: "pi_link", Form: url.Values{"line_items[0][price_data][unit_amount]": {"4900"},
			"line_items[0][price_data][currency]": {"eur"}, "payment_link": {"plink_other"}}}
	e.f.mu.Unlock()
	e.f.mu.Lock()
	fl := e.f.sessions["cs_foreign_link"]
	e.f.mu.Unlock()
	if code := e.sessionEvent("checkout.session.completed", fl); code != http.StatusOK {
		t.Fatalf("payment link session: HTTP %d", code)
	}
	e.f.mu.Lock()
	e.f.sessions["cs_foreign_1"] = &fakeSession{ID: "cs_foreign_1", Mode: "payment", Status: "complete", PaymentStatus: "paid", PaymentIntent: "pi_f1",
		Form: url.Values{"line_items[0][price_data][unit_amount]": {"700"}, "line_items[0][price_data][currency]": {"eur"}}}
	e.f.sessions["cs_foreign_2"] = &fakeSession{ID: "cs_foreign_2", Mode: "payment", ClientRef: "order-4711", Status: "complete", PaymentStatus: "paid",
		PaymentIntent: "pi_f2", Form: url.Values{"line_items[0][price_data][unit_amount]": {"700"}, "metadata[purpose]": {"support"}}}
	e.f.mu.Unlock()
	for _, id := range []string{"cs_foreign_1", "cs_foreign_2"} {
		e.f.mu.Lock()
		fs := e.f.sessions[id]
		e.f.mu.Unlock()
		if code := e.sessionEvent("checkout.session.completed", fs); code != http.StatusOK {
			t.Fatalf("%s: HTTP %d", id, code)
		}
	}
	if n := e.count(`SELECT count(*) FROM billing_support`); n != 1 {
		t.Errorf("foreign payments recorded: %d rows", n)
	}

	// A refund of the support payment (no customer) is ours; another
	// product's refund without a customer is not.
	for _, ch := range []map[string]any{
		{"id": "ch_sup", "object": "charge", "payment_intent": pi, "amount": 1000, "currency": "eur", "amount_refunded": 1000, "refunded": true},
		{"id": "ch_foreign", "object": "charge", "payment_intent": "pi_f1", "amount": 700, "currency": "eur", "amount_refunded": 700, "refunded": true},
	} {
		if code := e.event("", "charge.refunded", ch); code != http.StatusOK {
			t.Fatalf("refund %s: HTTP %d", ch["id"], code)
		}
	}
	if n := e.count(`SELECT count(*) FROM billing_risks WHERE object_id = 'ch_sup' AND user_id = ? AND kind = 'refund'`, e.ann.ID); n != 1 {
		t.Errorf("support refund not recorded")
	}
	if n := e.count(`SELECT count(*) FROM billing_risks WHERE object_id = 'ch_foreign'`); n != 0 {
		t.Errorf("a foreign refund was recorded")
	}
	if e.tier(e.ann).ID != before.ID {
		t.Errorf("a refund changed the tier")
	}

	// The admin overview: count and sum of the last 30 days.
	e.Admin("root@uplance.test", pw)
	var ov struct {
		Support struct {
			Available bool
			Count     int64
			Sum       int64
			Currency  string
		}
	}
	if code := e.Login("root@uplance.test", pw).Get("/api/admin/billing", &ov); code != http.StatusOK || !ov.Support.Available ||
		ov.Support.Count != 1 || ov.Support.Sum != 1000 || ov.Support.Currency != "eur" {
		t.Errorf("overview %d %+v", code, ov.Support)
	}
}

// The account deleted while its support session was open: the payment is
// still recorded (without the account) and the row loses the account when
// it is deleted afterwards; rows go after two years.
func TestSupportDeletedAccountAndPruning(t *testing.T) {
	e := start(t)
	s, _ := e.support(e.c, 300)
	e.f.completePayment(s.ID, "paid")
	if code := e.sessionEvent("checkout.session.completed", s); code != http.StatusOK {
		t.Fatalf("completed: HTTP %d", code)
	}
	bob := e.User("bob@uplance.test", pw)
	bc := e.Login("bob@uplance.test", pw)
	s2, _ := e.support(bc, 700)
	if err := e.App.Store.DeleteUser(context.Background(), bob.ID); err != nil {
		t.Fatal(err)
	}
	e.f.completePayment(s2.ID, "paid")
	if code := e.sessionEvent("checkout.session.completed", s2); code != http.StatusOK {
		t.Fatalf("completed after deletion: HTTP %d", code)
	}
	if n := e.count(`SELECT count(*) FROM billing_support WHERE session_id = ? AND user_id IS NULL AND amount = 700`, s2.ID); n != 1 {
		t.Errorf("support of a deleted account: %d rows", n)
	}
	if err := e.App.Store.DeleteUser(context.Background(), e.ann.ID); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM billing_support WHERE user_id IS NULL`); n != 2 {
		t.Errorf("rows without the account: %d", n)
	}
	billing.Advance(e.App, 2*365*24*time.Hour-time.Hour)
	if err := billing.Prune(e.App); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM billing_support`); n != 2 {
		t.Errorf("pruned too early: %d left", n)
	}
	billing.Advance(e.App, 2*time.Hour)
	if err := billing.Prune(e.App); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM billing_support`); n != 0 {
		t.Errorf("%d rows after two years", n)
	}
}
