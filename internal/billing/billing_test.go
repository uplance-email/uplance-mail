package billing_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stripe/stripe-go/v87"

	_ "uplancemail/internal/admin"
	"uplancemail/internal/apptest"
	"uplancemail/internal/billing"
	"uplancemail/internal/config"
	"uplancemail/internal/httpapi"
	_ "uplancemail/internal/notify"
	"uplancemail/internal/store"
)

// Made-up credentials: shaped like the real ones, valid nowhere.
const (
	testKey    = "rk_test_fakeRestrictedKeyForTestsOnly0123456789"
	testSecret = "whsec_fakeWebhookSecretForTestsOnly0123456789"
	publicURL  = "https://mail.uplance.test"
	pw         = "correct horse battery staple"
	prodBiz    = "uplance_business"
	prodPro    = "uplance_business_pro"
	payHost    = "pay.uplance.test"
	payOrigin  = "https://pay.uplance.test"
	testPK     = "pk_test_fakePublishableKeyForTestsOnly"
)

// baseEnv is a complete billing configuration (key, secret, publishable key,
// payment origin, public URL).
func baseEnv() []apptest.Option {
	return []apptest.Option{
		apptest.WithEnv(billing.EnvAPIKey, testKey),
		apptest.WithEnv(billing.EnvWebhookSecret, testSecret),
		apptest.WithEnv(billing.EnvPublishable, testPK),
		apptest.WithEnv(billing.EnvPayHost, payHost),
		apptest.WithConfig(func(c *config.Config) { c.PublicURL = publicURL }),
	}
}

type tenv struct {
	*apptest.Env
	t                 *testing.T
	f                 *fakeStripe
	ann               *store.User
	c                 *apptest.Client
	bizMonth, proYear string
	out               *outbox
}

// start runs a server with billing configured against a fake Stripe that
// sells both plans monthly and yearly.
func start(t *testing.T, extra ...apptest.Option) *tenv {
	t.Helper()
	return startWith(t, true, extra...)
}

// startWith: lookupKeys false makes the prices as if created by hand in
// the Dashboard (no lookup keys).
func startWith(t *testing.T, lookupKeys bool, extra ...apptest.Option) *tenv {
	t.Helper()
	f := newFakeStripe(t)
	t.Cleanup(billing.SetTestBackend(f.srv.URL))
	e := &tenv{t: t, f: f}
	lk := func(plan, iv string) string {
		if !lookupKeys {
			return ""
		}
		return billing.LookupKey(plan, iv)
	}
	e.bizMonth = f.addPrice(prodBiz, "month", 1900, lk("business", "month"))
	f.addPrice(prodBiz, "year", 19000, lk("business", "year"))
	f.addPrice(prodPro, "month", 4900, lk("business_pro", "month"))
	e.proYear = f.addPrice(prodPro, "year", 49000, lk("business_pro", "year"))
	e.withSupportProduct() // as setup-catalog makes it (support_test.go)
	opts := append(append(baseEnv(), apptest.WithEnv(billing.EnvPlans, "business="+prodBiz+";business_pro="+prodPro)), extra...)
	e.Env = apptest.Start(t, opts...)
	e.out = useOutbox(t, e.Env)
	e.Domain("uplance.test")
	// Plans are sold only with the provider's details (contract confirmation).
	if err := e.App.Store.SetSetting(context.Background(), "legal.operator",
		`{"name":"Test Operator","street":"Teststr. 1","postalCode":"10115","city":"Berlin","email":"kontakt@uplance.test"}`); err != nil {
		t.Fatal(err)
	}
	e.ann = e.User("ann@uplance.test", pw)
	e.c = e.Login("ann@uplance.test", pw)
	return e
}

func (e *tenv) tier(u *store.User) *store.Tier {
	e.t.Helper()
	ctx := context.Background()
	fresh, err := e.App.Store.UserByID(ctx, u.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	tr, err := e.App.Store.TierByID(ctx, fresh.TierID)
	if err != nil {
		e.t.Fatal(err)
	}
	return tr
}

func (e *tenv) quota(u *store.User) int64 {
	e.t.Helper()
	fresh, err := e.App.Store.UserByID(context.Background(), u.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return fresh.QuotaBytes
}

func (e *tenv) audits(action string) int {
	e.t.Helper()
	var n int
	if err := e.App.Store.Reader().QueryRow(`SELECT count(*) FROM audit_log WHERE action = ?`, action).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *tenv) count(q string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.App.Store.Reader().QueryRow(q, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// payLink asks the mail app for a pay link and returns its token.
func (e *tenv) payLink(c *apptest.Client, body map[string]string) string {
	e.t.Helper()
	var out struct {
		URL string `json:"url"`
	}
	var errOut apptest.APIError
	if code := c.Do(http.MethodPost, "/api/billing/pay-link", body, &out, &errOut); code != http.StatusOK {
		e.t.Fatalf("pay-link %v: HTTP %d %s", body, code, errOut.Error.Code)
	}
	u, err := url.Parse(out.URL)
	if err != nil {
		e.t.Fatalf("pay link %q: %v", out.URL, err)
	}
	frag, _ := url.ParseQuery(u.Fragment)
	if u.Scheme+"://"+u.Host != payOrigin || u.Path != "/checkout" || frag.Get("t") == "" || u.Query().Get("t") != "" {
		e.t.Fatalf("pay link %q", out.URL)
	}
	return frag.Get("t")
}

// payReq is a request to the payment origin (Host pay.uplance.test), as
// the payment page sends it.
func (e *tenv) payReq(method, path string, body any, hdr map[string]string) (int, http.Header, []byte) {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.URL+path, rd)
	req.Host = payHost
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method == http.MethodPost {
		req.Header.Set("Origin", payOrigin)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	for k, v := range hdr {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, b
}

type paySessionDTO struct {
	ClientSecret   string `json:"clientSecret"`
	PublishableKey string `json:"publishableKey"`
	Purpose        string `json:"purpose"`
	Plan           string `json:"plan"`
	Interval       string `json:"interval"`
}

// paySession consumes a token on the payment origin.
func (e *tenv) paySession(token string) (int, paySessionDTO, string) {
	e.t.Helper()
	code, _, b := e.payReq(http.MethodPost, "/api/pay/session", map[string]string{"token": token, "lang": "de"}, nil)
	var out paySessionDTO
	var errOut apptest.APIError
	if code == http.StatusOK {
		_ = json.Unmarshal(b, &out)
	} else {
		_ = json.Unmarshal(b, &errOut)
	}
	return code, out, errOut.Error.Code
}

// buy goes the whole way to an embedded Checkout Session as c (pay link,
// payment page) and returns the fake's session.
func (e *tenv) buy(c *apptest.Client, plan, interval string) *fakeSession {
	e.t.Helper()
	tok := e.payLink(c, map[string]string{"purpose": "checkout", "plan": plan, "interval": interval})
	code, out, errCode := e.paySession(tok)
	if code != http.StatusOK {
		e.t.Fatalf("pay session %s/%s: HTTP %d %s", plan, interval, code, errCode)
	}
	s := e.f.lastSession()
	if s == nil || out.ClientSecret != s.ID+"_secret_fake" || out.PublishableKey != testPK || out.Purpose != "checkout" {
		e.t.Fatalf("pay session %+v, fake session %+v", out, s)
	}
	return s
}

var evSeq int

// event signs and posts one webhook event; it returns the HTTP status.
func (e *tenv) event(id, typ string, obj any) int {
	e.t.Helper()
	return e.post(eventBody(id, typ, obj, false), time.Now(), testSecret)
}

func eventBody(id, typ string, obj any, live bool) []byte {
	if id == "" {
		evSeq++
		id = fmt.Sprintf("evt_test_%d_%d", time.Now().UnixNano(), evSeq)
	}
	b, _ := json.Marshal(map[string]any{"id": id, "object": "event", "api_version": stripe.APIVersion, "type": typ,
		"livemode": live, "created": time.Now().Unix(), "data": map[string]any{"object": obj}})
	return b
}

func (e *tenv) post(body []byte, ts time.Time, secret string) int {
	e.t.Helper()
	sp := stripe.GenerateTestSignedPayload(&stripe.UnsignedPayload{Payload: body, Secret: secret, Timestamp: ts})
	return e.postRaw(body, sp.Header)
}

func (e *tenv) postRaw(body []byte, sig string) int {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.URL+"/api/stripe/webhook", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	if sig != "" {
		req.Header.Set("Stripe-Signature", sig)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

func (e *tenv) sessionEvent(typ string, s *fakeSession) int {
	e.t.Helper()
	return e.event("", typ, e.f.sessionJSON(s, nil))
}

func (e *tenv) subEvent(typ, subID string) int {
	e.t.Helper()
	e.f.mu.Lock()
	obj := e.f.subJSON(e.f.subs[subID], nil)
	e.f.mu.Unlock()
	return e.event("", typ, obj)
}

// upgrade buys plan for ann and completes it (paid, active).
func (e *tenv) upgrade(plan, product string) (customer, sub string) {
	e.t.Helper()
	s := e.buy(e.c, plan, "month")
	customer, sub = e.f.complete(s.ID, "paid", "active", product, "month")
	if code := e.sessionEvent("checkout.session.completed", s); code != http.StatusOK {
		e.t.Fatalf("checkout.session.completed: HTTP %d", code)
	}
	return customer, sub
}

type stateDTO struct {
	Plan          string `json:"plan"`
	FoundingPrice bool   `json:"foundingPrice"`
	FoundingLater bool   `json:"foundingLater"`
	Managed       bool   `json:"managed"`
	TeamSet       bool   `json:"teamSet"`
	HasCustomer   bool   `json:"hasCustomer"`
	CanCheckout   bool   `json:"canCheckout"`
	Subscription  *struct {
		Plan              string     `json:"plan"`
		Status            string     `json:"status"`
		Interval          string     `json:"interval"`
		CurrentPeriodEnd  *time.Time `json:"currentPeriodEnd"`
		CancelAtPeriodEnd bool       `json:"cancelAtPeriodEnd"`
	} `json:"subscription"`
	Checkout *struct {
		State string `json:"state"`
		Plan  string `json:"plan"`
	} `json:"checkout"`
}

func (e *tenv) state(c *apptest.Client) stateDTO {
	e.t.Helper()
	var st stateDTO
	if code := c.Get("/api/billing", &st); code != http.StatusOK {
		e.t.Fatalf("GET /api/billing: HTTP %d", code)
	}
	return st
}

// ---------------------------------------------------------------- tests

func TestDisabledWhenUnconfigured(t *testing.T) {
	for name, opts := range map[string][]apptest.Option{
		"nothing set": nil,
		"no webhook secret": {apptest.WithEnv(billing.EnvAPIKey, testKey), apptest.WithEnv(billing.EnvPlans, "business="+prodBiz),
			apptest.WithConfig(func(c *config.Config) { c.PublicURL = publicURL })},
		"not a key":                            append(baseEnv(), apptest.WithEnv(billing.EnvAPIKey, "pk_test_123")),
		"no payment origin":                    append(baseEnv(), apptest.WithEnv(billing.EnvPayHost, "")),
		"no publishable key":                   append(baseEnv(), apptest.WithEnv(billing.EnvPublishable, "")),
		"live publishable key with a test key": append(baseEnv(), apptest.WithEnv(billing.EnvPublishable, "pk_live_abc")),
		// The payment origin must never take the mail app's own host.
		"pay host = mail host": append(baseEnv(), apptest.WithEnv(billing.EnvPayHost, "mail.uplance.test")),
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeStripe(t)
			t.Cleanup(billing.SetTestBackend(f.srv.URL))
			env := apptest.Start(t, opts...)
			env.Domain("uplance.test")
			env.User("ann@uplance.test", pw)
			env.Admin("root@uplance.test", pw)
			c := env.Login("ann@uplance.test", pw)
			root := env.Login("root@uplance.test", pw)

			var plans struct {
				Enabled bool `json:"enabled"`
				Plans   []struct {
					ID     string `json:"id"`
					Limits struct {
						QuotaBytes int64 `json:"quotaBytes"`
					} `json:"limits"`
				} `json:"plans"`
			}
			if code := env.Client().Get("/api/billing/plans", &plans); code != http.StatusOK {
				t.Fatalf("plans: HTTP %d", code)
			}
			if plans.Enabled || len(plans.Plans) != 1 || plans.Plans[0].ID != "free" || plans.Plans[0].Limits.QuotaBytes != 5<<30 {
				t.Fatalf("plans while off = %+v", plans)
			}
			for _, r := range []struct {
				c            *apptest.Client
				method, path string
				body         any
			}{
				{c, http.MethodGet, "/api/billing", nil},
				{c, http.MethodPost, "/api/billing/pay-link", map[string]string{"plan": "business", "interval": "month"}},
				{c, http.MethodPost, "/api/billing/portal", map[string]string{}},
				{c, http.MethodPost, "/api/billing/change", map[string]string{"plan": "business", "interval": "month"}},
				{c, http.MethodGet, "/api/billing/invoices", nil},
				{c, http.MethodGet, "/api/billing/customer", nil},
				{root, http.MethodGet, "/api/admin/billing", nil},
				{root, http.MethodGet, "/api/admin/users/1/billing", nil},
			} {
				if r.method == http.MethodGet && (r.path == "/api/admin/billing" || r.path == "/api/admin/users/1/billing" || r.path == "/api/billing") {
					var q struct {
						Enabled bool   `json:"enabled"`
						Code    string `json:"code"`
					}
					if code := r.c.Do(r.method, r.path, nil, &q, nil); code != http.StatusOK || q.Enabled || q.Code != "billing_not_configured" {
						t.Errorf("%s %s = %d %+v, want 200 enabled:false", r.method, r.path, code, q)
					}
					continue
				}
				var e apptest.APIError
				if code := r.c.Do(r.method, r.path, r.body, nil, &e); code != http.StatusNotFound || e.Error.Code != "billing_not_configured" {
					t.Errorf("%s %s = %d %q, want 404 billing_not_configured", r.method, r.path, code, e.Error.Code)
				}
			}
			te := &tenv{Env: env, t: t, f: f}
			if code := te.event("", "invoice.paid", map[string]any{"id": "in_1", "customer": "cus_1"}); code != http.StatusNotFound {
				t.Errorf("webhook while off = %d, want 404", code)
			}
			if n := f.count(""); n != 0 {
				t.Errorf("%d Stripe calls while off", n)
			}
			// The mail app stays on its own host, whatever the payment origin says.
			req, _ := http.NewRequest(http.MethodGet, env.URL+"/api/health", nil)
			req.Host = "mail.uplance.test"
			if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != http.StatusOK {
				t.Errorf("mail host health: %v %v", resp, err)
			} else {
				resp.Body.Close()
			}
		})
	}
}

func TestPlansAndPriceCache(t *testing.T) {
	e := start(t)
	type plansDTO struct {
		Enabled         bool   `json:"enabled"`
		Currency        string `json:"currency"`
		PricesAvailable bool   `json:"pricesAvailable"`
		Plans           []struct {
			ID           string `json:"id"`
			Paid         bool   `json:"paid"`
			BulkEligible bool   `json:"bulkEligible"`
			Limits       struct {
				QuotaBytes  int64 `json:"quotaBytes"`
				SendPerHour int64 `json:"sendPerHour"`
				SendPerDay  int64 `json:"sendPerDay"`
				MaxRcpts    int64 `json:"maxRcpts"`
				MaxDomains  int64 `json:"maxDomains"`
				MaxAliases  int64 `json:"maxAliases"`
				// Team mailboxes on own domains (domains 0007_business_mailboxes.sql).
				MaxMailboxes int64 `json:"maxMailboxes"`
				// Booking pages (booking 0001_init.sql).
				MaxBookingPages int64 `json:"maxBookingPages"`
			} `json:"limits"`
			Prices []struct {
				Interval string `json:"interval"`
				Amount   int64  `json:"amount"`
				Currency string `json:"currency"`
			} `json:"prices"`
		} `json:"plans"`
	}
	get := func() plansDTO {
		t.Helper()
		var p plansDTO
		if code := e.Client().Get("/api/billing/plans", &p); code != http.StatusOK {
			t.Fatalf("plans: HTTP %d", code)
		}
		return p
	}
	p := get()
	if !p.Enabled || !p.PricesAvailable || p.Currency != "eur" || len(p.Plans) != 3 {
		t.Fatalf("plans = %+v", p)
	}
	free, biz, pro := p.Plans[0], p.Plans[1], p.Plans[2]
	if free.ID != "free" || free.Paid || len(free.Prices) != 0 || free.Limits.MaxDomains != 3 || free.Limits.MaxMailboxes != 10 ||
		free.Limits.MaxBookingPages != 1 {
		t.Errorf("free = %+v", free)
	}
	if biz.ID != "business" || !biz.Paid || biz.BulkEligible || biz.Limits.QuotaBytes != 100<<30 || biz.Limits.MaxDomains != 25 ||
		biz.Limits.MaxAliases != 500 || biz.Limits.SendPerHour != 500 || biz.Limits.SendPerDay != 5000 || biz.Limits.MaxRcpts != 100 ||
		biz.Limits.MaxMailboxes != 25 || biz.Limits.MaxBookingPages != 10 {
		t.Errorf("business = %+v", biz)
	}
	if pro.ID != "business_pro" || !pro.BulkEligible || pro.Limits.QuotaBytes != 250<<30 || pro.Limits.MaxMailboxes != -1 ||
		pro.Limits.MaxBookingPages != -1 {
		t.Errorf("business_pro = %+v", pro)
	}
	if len(biz.Prices) != 2 || biz.Prices[0].Interval != "month" || biz.Prices[0].Amount != 1900 || biz.Prices[1].Amount != 19000 ||
		len(pro.Prices) != 2 || pro.Prices[0].Amount != 4900 || pro.Prices[1].Amount != 49000 {
		t.Errorf("prices = %+v / %+v", biz.Prices, pro.Prices)
	}
	// The tier of the business_pro plan has no pool: the owner assigns one.
	if tr, err := e.App.Store.TierByName(context.Background(), "business_pro"); err != nil || tr.SendPool != "" {
		t.Errorf("business_pro tier = %+v, %v", tr, err)
	}

	// Cached for 10 minutes: one listing (by lookup key).
	calls := e.f.count("GET /v1/prices")
	get()
	get()
	if n := e.f.count("GET /v1/prices"); n != calls || calls != 1 {
		t.Errorf("price listings = %d then %d, want 1 (by lookup key) and no more", calls, n)
	}
	billing.Advance(e.App, 11*time.Minute)
	get()
	if n := e.f.count("GET /v1/prices"); n != calls+1 {
		t.Errorf("after 11 min: %d listings, want %d", n, calls+1)
	}
	// Stripe down: the last answer is still shown (up to a day), and Stripe
	// is not asked again within a minute.
	e.f.fail("GET /v1/prices", http.StatusInternalServerError)
	billing.Advance(e.App, 11*time.Minute)
	if p := get(); !p.PricesAvailable || len(p.Plans[1].Prices) != 2 {
		t.Errorf("stale answer while Stripe fails = %+v", p)
	}
	failed := e.f.count("GET /v1/prices")
	get()
	if n := e.f.count("GET /v1/prices"); n != failed {
		t.Errorf("asked Stripe again within a minute of a failure (%d → %d)", failed, n)
	}
	billing.Advance(e.App, 25*time.Hour)
	if p := get(); p.PricesAvailable || len(p.Plans) != 3 || len(p.Plans[1].Prices) != 0 {
		t.Errorf("after a day of failures = %+v", p)
	}
	e.f.fail("GET /v1/prices", 0)
	billing.Advance(e.App, 2*time.Minute)
	if p := get(); !p.PricesAvailable {
		t.Errorf("Stripe back: %+v", p)
	}
}

var identifierRe = regexp.MustCompile(`^uplance-plans-[a-z]{8}$`)

// A purchase: the mail app gives a single-use link to the payment origin,
// whose page turns it into an embedded Checkout Session.
func TestPayLinkAndEmbeddedSession(t *testing.T) {
	e := start(t)
	for _, bad := range []map[string]string{{"plan": "enterprise", "interval": "month"}, {"plan": "business", "interval": "week"},
		{"plan": "free", "interval": "month"}, {"purpose": "refund"}} {
		var errOut apptest.APIError
		if code := e.c.Do(http.MethodPost, "/api/billing/pay-link", bad, nil, &errOut); code != http.StatusUnprocessableEntity {
			t.Errorf("pay-link %v = %d, want 422", bad, code)
		}
	}
	// A payment method needs a customer first.
	var errOut apptest.APIError
	if code := e.c.Do(http.MethodPost, "/api/billing/pay-link", map[string]string{"purpose": "payment_method"}, nil, &errOut); code != http.StatusConflict || errOut.Error.Code != "no_customer" {
		t.Errorf("payment method link without customer = %d %s", code, errOut.Error.Code)
	}
	// Only the token's hash is stored.
	tok := e.payLink(e.c, map[string]string{"purpose": "checkout", "plan": "business", "interval": "month"})
	if n := e.count(`SELECT count(*) FROM billing_pay_tokens WHERE token_hash = ?`, tok); n != 0 {
		t.Error("the token itself is stored")
	}
	if n := e.count(`SELECT count(*) FROM billing_pay_tokens WHERE user_id = ? AND purpose = 'checkout' AND plan = 'business' AND lookup_key = ?`,
		e.ann.ID, billing.LookupKey("business", "month")); n != 1 {
		t.Errorf("token rows = %d", n)
	}
	// The payment API answers only the payment pages' own origin.
	for name, hdr := range map[string]map[string]string{
		"no origin":          {"Origin": ""},
		"mail origin":        {"Origin": publicURL},
		"another site":       {"Origin": "https://evil.test", "Sec-Fetch-Site": "cross-site"},
		"same site, not us":  {"Sec-Fetch-Site": "same-site"},
		"spoofed json-ish":   {"Content-Type": "text/plain"},
		"origin with a path": {"Origin": payOrigin + "/x"},
	} {
		code, _, _ := e.payReq(http.MethodPost, "/api/pay/session", map[string]string{"token": tok}, hdr)
		if code == http.StatusOK {
			t.Errorf("%s: session created", name)
		}
	}
	if n := e.f.count("POST /v1/checkout/sessions"); n != 0 {
		t.Fatalf("%d sessions created by refused requests", n)
	}
	code, out, _ := e.paySession(tok)
	if code != http.StatusOK || out.Plan != "business" || out.Interval != "month" || out.PublishableKey != testPK {
		t.Fatalf("pay session = %d %+v", code, out)
	}
	first := e.f.lastSession()
	want := map[string]string{
		"mode":                                  "subscription",
		"ui_mode":                               "elements",
		"return_url":                            payOrigin + "/done?session_id={CHECKOUT_SESSION_ID}&lang=de",
		"line_items[0][price]":                  e.bizMonth,
		"line_items[0][quantity]":               "1",
		"allow_promotion_codes":                 "", // off unless UPLANCEMAIL_BILLING_PROMOTION_CODES=1,
		"tax_id_collection[enabled]":            "", // VAT ids: billing details in the settings
		"billing_address_collection":            "required",
		"locale":                                "de",
		"subscription_data[billing_mode][type]": "flexible",
		"integration_identifier":                billing.IntegrationIdentifier,
		"managed_payments[enabled]":             "false",
		"success_url":                           "",
		"cancel_url":                            "",
		"customer":                              "",
		"customer_email":                        "",
		"consent_collection[terms_of_service]":  "",
	}
	for k, v := range want {
		if got := first.Form.Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if !identifierRe.MatchString(billing.IntegrationIdentifier) {
		t.Errorf("integration_identifier %q", billing.IntegrationIdentifier)
	}
	for k := range first.Form {
		if strings.HasPrefix(k, "payment_method_types") || strings.HasPrefix(k, "automatic_tax") || strings.HasPrefix(k, "customer_email") ||
			strings.HasPrefix(k, "metadata") {
			t.Errorf("checkout sends %s", k)
		}
	}
	// client_reference_id is the opaque token of our row (bound to ann),
	// not the account and not the pay link's token.
	ref := first.Form.Get("client_reference_id")
	if len(ref) < 30 || ref == tok {
		t.Errorf("client_reference_id %q", ref)
	}
	if n := e.count(`SELECT count(*) FROM billing_checkouts WHERE token = ? AND user_id = ? AND session_id = ? AND purpose = 'checkout'`,
		ref, e.ann.ID, first.ID); n != 1 {
		t.Errorf("checkout row for %q: %d", ref, n)
	}
	if st := e.state(e.c); st.Checkout == nil || st.Checkout.State != "pending" || st.Plan != "free" || !st.CanCheckout || st.HasCustomer {
		t.Errorf("state = %+v", st)
	}
	// Single use: the same token again is refused, and nothing is created.
	if code, _, c := e.paySession(tok); code != http.StatusGone || c != "token_invalid" {
		t.Errorf("token reused: %d %s", code, c)
	}
	// 15 minutes.
	old := e.payLink(e.c, map[string]string{"plan": "business", "interval": "year"})
	billing.Advance(e.App, 16*time.Minute)
	if code, _, c := e.paySession(old); code != http.StatusGone || c != "token_invalid" {
		t.Errorf("expired token: %d %s", code, c)
	}
	if code, _, c := e.paySession("nonsense-token-that-was-never-issued"); code != http.StatusGone || c != "token_invalid" {
		t.Errorf("unknown token: %d %s", code, c)
	}
	// A second purchase expires the first open session.
	second := e.buy(e.c, "business_pro", "year")
	if second.Form.Get("line_items[0][price]") != e.proYear {
		t.Errorf("pro yearly price = %q", second.Form.Get("line_items[0][price]"))
	}
	if first := e.f.sessions[first.ID]; first.Status != "expired" {
		t.Errorf("first session %s", first.Status)
	}
	// A suspended account's link is dead.
	susp := e.payLink(e.c, map[string]string{"plan": "business", "interval": "month"})
	if err := e.App.Store.UpdateUser(context.Background(), e.ann.ID, store.UserUpdate{Status: ptr(store.UserSuspended)}); err != nil {
		t.Fatal(err)
	}
	if code, _, c := e.paySession(susp); code != http.StatusGone || c != "token_invalid" {
		t.Errorf("suspended account's token: %d %s", code, c)
	}
	// The portal is off unless configured.
	e2 := start(t)
	if code := e2.c.Do(http.MethodPost, "/api/billing/portal", map[string]string{}, nil, &errOut); code != http.StatusNotFound || errOut.Error.Code != "portal_disabled" {
		t.Errorf("portal = %d %s", code, errOut.Error.Code)
	}
	if s := e2.buy(e2.c, "business", "year"); s.Form.Get("consent_collection[terms_of_service]") != "" || s.Form.Get("ui_mode") != "elements" {
		t.Errorf("purchase session: %v", s.Form)
	}
	// Stripe failing: 503.
	e2.f.fail("POST /v1/checkout/sessions", http.StatusInternalServerError)
	tok = e2.payLink(e2.c, map[string]string{"plan": "business", "interval": "month"})
	if code, _, c := e2.paySession(tok); code != http.StatusServiceUnavailable || c != "stripe_unavailable" {
		t.Errorf("session while Stripe fails = %d %s", code, c)
	}
}

func ptr[T any](v T) *T { return &v }

// The payment origin serves its own small page set with its own policy and
// nothing of the mail app; the mail app does not serve the payment pages.
func TestPayHostRoutingAndCSP(t *testing.T) {
	e := start(t)
	code, h, body := e.payReq(http.MethodGet, "/checkout?t=abc&lang=en", nil, nil)
	csp := h.Get("Content-Security-Policy")
	if code != http.StatusOK || !strings.HasPrefix(h.Get("Content-Type"), "text/html") || !strings.Contains(string(body), `lang="en"`) ||
		!strings.Contains(string(body), `content="`+publicURL+`/settings/plan"`) || strings.Contains(string(body), "__BACK_URL__") {
		t.Fatalf("checkout page: %d %v\n%s", code, h, body)
	}
	for _, want := range []string{"script-src 'self' https://js.stripe.com", "frame-src https://js.stripe.com", "https://hooks.stripe.com",
		"connect-src 'self' https://api.stripe.com", "frame-ancestors 'none'", "default-src 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("pay CSP lacks %q: %s", want, csp)
		}
	}
	if strings.Contains(csp, "trusted-types") || strings.Contains(csp, "unsafe-eval") || h.Get("X-Frame-Options") != "DENY" ||
		h.Get("Cache-Control") != "no-store" || h.Get("Onion-Location") != "" {
		t.Errorf("pay page headers: %v", h)
	}
	if code, _, body := e.payReq(http.MethodGet, "/done?session_id=cs_x", nil, nil); code != http.StatusOK || !strings.Contains(string(body), `lang="de"`) {
		t.Errorf("done page: %d", code)
	}
	if code, h, _ := e.payReq(http.MethodGet, "/pay.js", nil, nil); code != http.StatusOK || !strings.Contains(h.Get("Content-Type"), "javascript") {
		t.Errorf("pay.js: %d %v", code, h)
	}
	// Nothing of the mail app on the payment origin.
	for _, p := range []string{"/", "/login", "/settings/plan", "/api/me", "/api/health", "/api/billing", "/index.html", "/assets/x.js",
		"/payweb/checkout.html", "/checkout.html", "/../go.mod"} {
		code, h, body := e.payReq(http.MethodGet, p, nil, nil)
		if code != http.StatusNotFound || strings.Contains(string(body), "<div id=\"root\"") {
			t.Errorf("pay host %s: %d %s", p, code, body)
		}
		if strings.Contains(h.Get("Content-Security-Policy"), "trusted-types") {
			t.Errorf("pay host %s answered by the mail app", p)
		}
	}
	if code, _, _ := e.payReq(http.MethodPost, "/api/auth/login", map[string]string{"email": "ann@uplance.test", "password": pw}, nil); code != http.StatusNotFound {
		t.Errorf("login on the pay host: %d", code)
	}
	// Without an ACME route nothing under the challenge path reaches the app:
	// the payment origin answers (a plain 404), never the mail app's pages.
	for _, p := range []string{"/.well-known/acme-challenge/tok", "/.well-known/acme-challenge/%2e%2e/%2e%2e/index.html", "/.well-known/acme-challenge/../../"} {
		if code, h, body := e.payReq(http.MethodGet, p, nil, nil); code != http.StatusNotFound || strings.Contains(h.Get("Content-Security-Policy"), "trusted-types") || strings.Contains(string(body), "<html") {
			t.Errorf("pay host %s: %d %v", p, code, h)
		}
	}
	// Stripe.js is not in the page: pay.js loads it after taking the token
	// out of the address bar.
	if _, _, body := e.payReq(http.MethodGet, "/checkout?t=abc", nil, nil); strings.Contains(string(body), "js.stripe.com") {
		t.Error("checkout.html loads Stripe.js before pay.js removed the token")
	}
	if _, _, body := e.payReq(http.MethodGet, "/pay.js", nil, nil); !strings.Contains(string(body), "https://js.stripe.com/endive/stripe.js") || !strings.Contains(string(body), "replaceState") {
		t.Error("pay.js does not load Stripe.js")
	}
	// The mail app's host never shows the payment pages.
	resp, err := http.Get(e.URL + "/checkout?t=abc")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(resp.Header.Get("Content-Security-Policy"), "js.stripe.com") || strings.Contains(string(b), "js.stripe.com") {
		t.Error("the mail host serves the payment page")
	}
	// Status of one of our sessions only.
	s := e.buy(e.c, "business", "month")
	code, _, body = e.payReq(http.MethodGet, "/api/pay/status?session_id="+s.ID, nil, nil)
	var st struct {
		Status, PaymentStatus, Purpose string
	}
	_ = json.Unmarshal(body, &st)
	if code != http.StatusOK || st.Status != "open" || st.Purpose != "checkout" {
		t.Errorf("status = %d %s", code, body)
	}
	for _, id := range []string{"cs_test_unknown123", "bogus", ""} {
		if code, _, _ := e.payReq(http.MethodGet, "/api/pay/status?session_id="+id, nil, nil); code != http.StatusNotFound {
			t.Errorf("status of %q = %d", id, code)
		}
	}
}

// The mail app's session is useless on the payment origin: the cookie is
// host-only, and state-changing mail API requests from that origin (the
// same site, not the same origin) are refused.
func TestOriginIsolation(t *testing.T) {
	e := start(t)
	resp, err := http.Post(e.URL+"/api/auth/login", "application/json", strings.NewReader(`{"email":"ann@uplance.test","password":"`+pw+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	cookies := resp.Header.Values("Set-Cookie")
	if len(cookies) == 0 {
		t.Fatal("no session cookie")
	}
	for _, c := range cookies {
		if strings.Contains(strings.ToLower(c), "domain=") {
			t.Errorf("cookie with a Domain attribute (sent to every subdomain): %s", c)
		}
	}
	for name, hdr := range map[string]map[string]string{
		"fetch metadata": {"Origin": payOrigin, "Sec-Fetch-Site": "same-site"},
		"origin only":    {"Origin": payOrigin},
	} {
		req, _ := http.NewRequest(http.MethodPost, e.URL+"/api/billing/pay-link", strings.NewReader(`{"plan":"business","interval":"month"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", e.c.CSRF)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := e.c.HTTP.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var errOut apptest.APIError
		_ = json.NewDecoder(resp.Body).Decode(&errOut)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || errOut.Error.Code != "cross_origin" {
			t.Errorf("%s: %d %s, want 403 cross_origin", name, resp.StatusCode, errOut.Error.Code)
		}
	}
	if n := e.count(`SELECT count(*) FROM billing_pay_tokens`); n != 0 {
		t.Errorf("%d pay links made from the payment origin", n)
	}
}

func TestWebhookSignatureAndIdempotency(t *testing.T) {
	e := start(t)
	s := e.buy(e.c, "business", "month")
	e.f.complete(s.ID, "paid", "active", prodBiz, "month")
	body := eventBody("evt_test_sig_1", "checkout.session.completed", e.f.sessionJSON(s, nil), false)

	tampered := bytes.Replace(body, []byte(`"paid"`), []byte(`"unpaid"`), 1)
	sp := stripe.GenerateTestSignedPayload(&stripe.UnsignedPayload{Payload: body, Secret: testSecret, Timestamp: time.Now()})
	for name, code := range map[string]int{
		"no signature":   e.postRaw(body, ""),
		"garbage header": e.postRaw(body, "nonsense"),
		"wrong secret":   e.post(body, time.Now(), "whsec_someoneElsesSecret"),
		"tampered body":  e.postRaw(tampered, sp.Header),
		"too old":        e.post(body, time.Now().Add(-10*time.Minute), testSecret),
		"live event":     e.post(eventBody("evt_test_live", "checkout.session.completed", e.f.sessionJSON(s, nil), true), time.Now(), testSecret),
	} {
		if code != http.StatusBadRequest {
			t.Errorf("%s: HTTP %d, want 400", name, code)
		}
	}
	if n := e.f.count("GET /v1/checkout/sessions/"); n != 0 || e.tier(e.ann).Name != "free" {
		t.Fatalf("a refused event was acted on (%d session reads, tier %s)", n, e.tier(e.ann).Name)
	}
	if code := e.post(body, time.Now(), testSecret); code != http.StatusOK {
		t.Fatalf("valid event: HTTP %d", code)
	}
	if e.tier(e.ann).Name != "business" {
		t.Fatalf("tier after checkout = %s", e.tier(e.ann).Name)
	}
	reads := e.f.count("GET /v1/checkout/sessions/")
	// The same event again (Stripe's retry, or a replay within the
	// tolerance): acknowledged, not handled twice.
	for range 2 {
		if code := e.post(body, time.Now(), testSecret); code != http.StatusOK {
			t.Fatalf("replay: HTTP %d", code)
		}
	}
	if n := e.f.count("GET /v1/checkout/sessions/"); n != reads {
		t.Errorf("replay handled again: %d → %d session reads", reads, n)
	}
	if n := e.audits("billing.tier"); n != 1 {
		t.Errorf("billing.tier audits = %d", n)
	}
	// An event of another API version (`stripe listen`, an endpoint on the
	// account's default version) is accepted: only ids are read from it.
	other := bytes.Replace(eventBody("", "invoice.paid", map[string]any{"id": "in_2", "object": "invoice", "customer": s.Customer}, false),
		[]byte(stripe.APIVersion), []byte("2025-03-31.basil"), 1)
	if code := e.post(other, time.Now(), testSecret); code != http.StatusOK {
		t.Errorf("event of another API version: HTTP %d", code)
	}
	// Handling failed (Stripe down): 500 and not recorded, so Stripe's
	// retry is handled.
	e.f.fail("GET /v1/subscriptions", http.StatusInternalServerError)
	failing := eventBody("evt_test_retry", "invoice.paid", map[string]any{"id": "in_1", "object": "invoice", "customer": s.Customer}, false)
	if code := e.post(failing, time.Now(), testSecret); code != http.StatusServiceUnavailable {
		t.Errorf("event while Stripe fails: HTTP %d, want 503", code)
	}
	e.f.fail("GET /v1/subscriptions", 0)
	if code := e.post(failing, time.Now(), testSecret); code != http.StatusOK {
		t.Errorf("retried event: HTTP %d", code)
	}
	if n := e.count(`SELECT count(*) FROM billing_events WHERE event_id IN ('evt_test_sig_1', 'evt_test_retry')`); n != 2 {
		t.Errorf("recorded events = %d", n)
	}
	// Event ids are kept 30 days.
	billing.Advance(e.App, 31*24*time.Hour)
	if err := billing.Prune(e.App); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM billing_events`); n != 0 {
		t.Errorf("%d event ids after 31 days", n)
	}
}

func TestUpgradeAndReturningCustomer(t *testing.T) {
	e := start(t)
	customer, sub := e.upgrade("business", prodBiz)
	if tr := e.tier(e.ann); tr.Name != "business" || e.quota(e.ann) != 100<<30 {
		t.Fatalf("tier %s quota %d", tr.Name, e.quota(e.ann))
	}
	var actor string
	if err := e.App.Store.Reader().QueryRow(`SELECT actor FROM audit_log WHERE action = 'billing.tier'`).Scan(&actor); err != nil || actor != "stripe" {
		t.Errorf("billing.tier audit actor %q, %v", actor, err)
	}
	if e.audits("billing.link") != 1 || e.audits("billing.checkout") != 1 {
		t.Errorf("audits link %d checkout %d", e.audits("billing.link"), e.audits("billing.checkout"))
	}
	st := e.state(e.c)
	if st.Plan != "business" || !st.Managed || st.TeamSet || !st.HasCustomer || st.CanCheckout || st.Subscription == nil ||
		st.Subscription.Status != "active" || st.Subscription.Plan != "business" || st.Subscription.Interval != "month" ||
		st.Subscription.CurrentPeriodEnd == nil || st.Checkout == nil || st.Checkout.State != "completed" {
		t.Errorf("state = %+v", st)
	}
	var errOut apptest.APIError
	if code := e.c.Do(http.MethodPost, "/api/billing/pay-link", map[string]string{"plan": "business_pro", "interval": "month"}, nil, &errOut); code != http.StatusConflict || errOut.Error.Code != "already_subscribed" {
		t.Errorf("second subscription = %d %s", code, errOut.Error.Code)
	}
	// Cancelled (in the Dashboard) at the period end: still the plan, the date shows.
	e.f.setSub(sub, func(s *fakeSub) { s.CancelAtPeriodEnd = true })
	e.subEvent("customer.subscription.updated", sub)
	if st := e.state(e.c); st.Subscription == nil || !st.Subscription.CancelAtPeriodEnd || st.Plan != "business" {
		t.Errorf("after cancel at period end: %+v", st)
	}
	// A plan change in the Dashboard (same subscription, other product).
	e.f.setSub(sub, func(s *fakeSub) { s.Product, s.Price, s.CancelAtPeriodEnd = prodPro, e.proYear, false })
	e.subEvent("customer.subscription.updated", sub)
	if tr := e.tier(e.ann); tr.Name != "business_pro" || e.quota(e.ann) != 250<<30 {
		t.Errorf("after a plan change: %s %d", tr.Name, e.quota(e.ann))
	}
	// A new checkout of a subscribed customer reuses the customer.
	e.f.setSub(sub, func(s *fakeSub) { s.Status = "canceled" })
	e.subEvent("customer.subscription.deleted", sub)
	if tr := e.tier(e.ann); tr.Name != "free" || e.quota(e.ann) != 5<<30 {
		t.Fatalf("after cancellation: %s %d", tr.Name, e.quota(e.ann))
	}
	again := e.buy(e.c, "business", "year")
	if again.Form.Get("customer") != customer || again.Form.Get("customer_update[name]") != "auto" || again.Form.Get("customer_update[address]") != "auto" {
		t.Errorf("returning customer: %v", again.Form)
	}
}

func TestAsyncPaymentIsGated(t *testing.T) {
	e := start(t)
	s := e.buy(e.c, "business", "month")
	_, sub := e.f.complete(s.ID, "unpaid", "incomplete", prodBiz, "month")
	if code := e.sessionEvent("checkout.session.completed", s); code != http.StatusOK {
		t.Fatalf("HTTP %d", code)
	}
	if tr := e.tier(e.ann); tr.Name != "free" {
		t.Fatalf("unpaid checkout gave the plan: %s", tr.Name)
	}
	if st := e.state(e.c); !st.HasCustomer || st.Checkout == nil || st.Checkout.State != "pending" {
		t.Errorf("state after an unpaid completion = %+v", st)
	}
	e.f.setSession(s.ID, func(fs *fakeSession) { fs.PaymentStatus = "paid" })
	e.f.setSub(sub, func(fs *fakeSub) { fs.Status = "active" })
	if code := e.sessionEvent("checkout.session.async_payment_succeeded", e.f.sessions[s.ID]); code != http.StatusOK {
		t.Fatalf("HTTP %d", code)
	}
	if tr := e.tier(e.ann); tr.Name != "business" {
		t.Errorf("after async_payment_succeeded: %s", tr.Name)
	}
	if st := e.state(e.c); st.Checkout == nil || st.Checkout.State != "completed" {
		t.Errorf("checkout state = %+v", st.Checkout)
	}
}

func TestSubscriptionStates(t *testing.T) {
	e := start(t)
	_, sub := e.upgrade("business", prodBiz)
	for _, c := range []struct {
		status, event, tier string
	}{
		{"past_due", "invoice.payment_failed", "business"}, // Stripe retries: keep the plan
		{"active", "invoice.paid", "business"},
		{"unpaid", "customer.subscription.updated", "free"}, // retries exhausted: back at once
		{"active", "customer.subscription.updated", "business"},
		{"trialing", "customer.subscription.updated", "business"},
		{"paused", "customer.subscription.updated", "free"},
		{"active", "customer.subscription.updated", "business"},
		{"incomplete_expired", "customer.subscription.updated", "free"},
		{"active", "customer.subscription.updated", "business"},
		{"canceled", "customer.subscription.deleted", "free"},
	} {
		e.f.setSub(sub, func(s *fakeSub) { s.Status = c.status })
		var code int
		if strings.HasPrefix(c.event, "invoice.") {
			code = e.event("", c.event, map[string]any{"id": "in_x", "object": "invoice", "customer": e.f.subs[sub].Customer})
		} else {
			code = e.subEvent(c.event, sub)
		}
		if code != http.StatusOK {
			t.Fatalf("%s: HTTP %d", c.event, code)
		}
		if tr := e.tier(e.ann); tr.Name != c.tier {
			t.Errorf("%s (%s): tier %s, want %s", c.status, c.event, tr.Name, c.tier)
		}
	}
	// Nothing is deleted on the way down: only the quota changes.
	if e.count(`SELECT count(*) FROM users WHERE id = ?`, e.ann.ID) != 1 {
		t.Error("account gone")
	}
}

func TestOutOfOrderEvents(t *testing.T) {
	e := start(t)
	s := e.buy(e.c, "business", "month")
	_, sub := e.f.complete(s.ID, "paid", "active", prodBiz, "month")
	// The subscription's events come before checkout.session.completed: the
	// account is found through the customer's Checkout Session.
	if code := e.subEvent("customer.subscription.created", sub); code != http.StatusOK {
		t.Fatalf("HTTP %d", code)
	}
	if tr := e.tier(e.ann); tr.Name != "business" {
		t.Fatalf("tier %s", tr.Name)
	}
	if code := e.sessionEvent("checkout.session.completed", s); code != http.StatusOK || e.tier(e.ann).Name != "business" || e.audits("billing.tier") != 1 {
		t.Errorf("late checkout event: HTTP %d, tier %s, %d tier changes", code, e.tier(e.ann).Name, e.audits("billing.tier"))
	}
	// A stale event (its payload says active) after the cancellation: the
	// state is read from Stripe, so the account stays on the free tier.
	e.f.mu.Lock()
	stale := e.f.subJSON(e.f.subs[sub], nil)
	e.f.subs[sub].Status = "canceled"
	e.f.mu.Unlock()
	e.subEvent("customer.subscription.deleted", sub)
	if code := e.event("", "customer.subscription.updated", stale); code != http.StatusOK {
		t.Fatalf("HTTP %d", code)
	}
	if tr := e.tier(e.ann); tr.Name != "free" {
		t.Errorf("a stale event put the plan back: %s", tr.Name)
	}
	// Events of a customer we do not know are acknowledged and change nothing.
	if code := e.event("", "invoice.paid", map[string]any{"id": "in_9", "object": "invoice", "customer": "cus_someone_else"}); code != http.StatusOK {
		t.Errorf("unknown customer: HTTP %d", code)
	}
}

func TestManualTierPrecedence(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	root := e.Admin("root@uplance.test", pw)
	_ = root
	rc := e.Login("root@uplance.test", pw)
	partner := &store.Tier{Name: "partner", QuotaBytes: 1 << 40, SendPerHour: -1, SendPerDay: -1, MaxRcpts: -1, MaxDomains: -1, MaxAliases: -1}
	if err := e.App.Store.SaveTier(ctx, partner); err != nil {
		t.Fatal(err)
	}
	_, sub := e.upgrade("business", prodBiz)

	// An administrator moves the account by hand: billing lets go, audited.
	if code := rc.Patch("/api/admin/users/"+strconv.FormatInt(e.ann.ID, 10), map[string]any{"tierId": partner.ID}, nil); code != http.StatusOK {
		t.Fatalf("PATCH tier: HTTP %d", code)
	}
	if e.audits("billing.unmanaged") != 1 {
		t.Errorf("billing.unmanaged audits = %d", e.audits("billing.unmanaged"))
	}
	for range 2 {
		e.f.setSub(sub, func(s *fakeSub) { s.Status = "unpaid" })
		e.subEvent("customer.subscription.updated", sub)
	}
	if tr := e.tier(e.ann); tr.Name != "partner" {
		t.Fatalf("billing overwrote a manual tier: %s", tr.Name)
	}
	if n := e.audits("billing.tier_skipped"); n != 1 {
		t.Errorf("tier_skipped audits = %d, want 1 (once per wanted tier)", n)
	}
	if st := e.state(e.c); st.Managed || !st.TeamSet || st.Plan != "partner" {
		t.Errorf("state = %+v", st)
	}
	// Handing it back: the subscription decides again, at once.
	e.f.setSub(sub, func(s *fakeSub) { s.Status = "active" })
	var dto struct {
		Managed bool `json:"managed"`
	}
	if code := rc.Put("/api/admin/users/"+strconv.FormatInt(e.ann.ID, 10)+"/billing", map[string]bool{"managed": true}, &dto); code != http.StatusOK || !dto.Managed {
		t.Fatalf("PUT managed: HTTP %d %+v", code, dto)
	}
	if tr := e.tier(e.ann); tr.Name != "business" || e.audits("billing.managed") != 1 {
		t.Errorf("after handing back: %s, %d billing.managed", tr.Name, e.audits("billing.managed"))
	}
	// A change outside the admin page (the CLI, the store) is noticed at
	// the next event and wins as well.
	if err := e.App.Store.SetUserTier(ctx, e.ann.ID, partner.ID, false); err != nil {
		t.Fatal(err)
	}
	e.f.setSub(sub, func(s *fakeSub) { s.Status = "canceled" })
	e.subEvent("customer.subscription.deleted", sub)
	if tr := e.tier(e.ann); tr.Name != "partner" || e.audits("billing.unmanaged") != 2 {
		t.Errorf("after a change on the side: %s, %d unmanaged", tr.Name, e.audits("billing.unmanaged"))
	}

	// An account on a hand-set tier that subscribes keeps it (unmanaged
	// from the start); the admins are told.
	e.User("bob@uplance.test", pw)
	bob, _ := e.App.Store.UserByEmail(ctx, "bob@uplance.test")
	if err := e.App.Store.SetUserTier(ctx, bob.ID, partner.ID, false); err != nil {
		t.Fatal(err)
	}
	bc := e.Login("bob@uplance.test", pw)
	// Before: a plan the team set, no checkout offered.
	if st := e.state(bc); !st.TeamSet || st.CanCheckout || st.Subscription != nil {
		t.Errorf("bob before subscribing: %+v", st)
	}
	s := e.buy(bc, "business", "month")
	e.f.complete(s.ID, "paid", "active", prodBiz, "month")
	e.sessionEvent("checkout.session.completed", s)
	if tr := e.tier(bob); tr.Name != "partner" {
		t.Errorf("bob's tier %s", tr.Name)
	}
	if st := e.state(bc); st.Managed || !st.TeamSet {
		t.Errorf("bob managed: %+v", st)
	}

	// Business assigned by hand, no customer and no subscription: billing
	// would take it over (managed), but nothing pays for it, so the plan
	// page shows it as set by the team, without checkout.
	e.User("cara@uplance.test", pw)
	cara, _ := e.App.Store.UserByEmail(ctx, "cara@uplance.test")
	cc := e.Login("cara@uplance.test", pw)
	if st := e.state(cc); st.TeamSet || !st.CanCheckout || st.Plan != "free" {
		t.Errorf("cara on the free tier: %+v", st)
	}
	biz, err := e.App.Store.TierByName(ctx, "business")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.App.Store.SetUserTier(ctx, cara.ID, biz.ID, false); err != nil {
		t.Fatal(err)
	}
	if st := e.state(cc); !st.TeamSet || st.CanCheckout || st.HasCustomer || st.Plan != "business" {
		t.Errorf("cara on a hand-set Business: %+v", st)
	}
}

func TestRiskEventsAreRecorded(t *testing.T) {
	e := start(t)
	e.Admin("root@uplance.test", pw)
	customer, sub := e.upgrade("business", prodBiz)
	e.f.mu.Lock()
	e.f.charges["ch_1"] = map[string]any{"id": "ch_1", "object": "charge", "customer": customer, "payment_intent": "pi_1",
		"amount": 1900, "currency": "eur", "amount_refunded": 0}
	e.f.invPays["pi_1"] = "in_1"
	e.f.invoices["in_1"] = map[string]any{"id": "in_1", "object": "invoice", "customer": customer,
		"parent": map[string]any{"type": "subscription_details", "subscription_details": map[string]any{"subscription": sub}}}
	e.f.mu.Unlock()

	for _, ev := range []struct {
		typ string
		obj map[string]any
	}{
		{"charge.dispute.created", map[string]any{"id": "du_1", "object": "dispute", "charge": "ch_1", "amount": 1900, "currency": "eur", "reason": "fraudulent"}},
		{"charge.refunded", map[string]any{"id": "ch_1", "object": "charge", "customer": customer, "payment_intent": "pi_1", "amount": 1900, "currency": "eur", "amount_refunded": 1900, "refunded": true}},
		{"radar.early_fraud_warning.created", map[string]any{"id": "issfr_1", "object": "radar.early_fraud_warning", "charge": "ch_1", "fraud_type": "made_with_stolen_card"}},
	} {
		if code := e.event("", ev.typ, ev.obj); code != http.StatusOK {
			t.Fatalf("%s: HTTP %d", ev.typ, code)
		}
	}
	rows, err := e.App.Store.Reader().Query(`SELECT kind, object_id, user_id, subscription_id, amount, reason FROM billing_risks ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for rows.Next() {
		var kind, obj, subID, reason string
		var uid, amount int64
		if err := rows.Scan(&kind, &obj, &uid, &subID, &amount, &reason); err != nil {
			t.Fatal(err)
		}
		if uid != e.ann.ID || subID != sub {
			t.Errorf("%s %s: user %d sub %q", kind, obj, uid, subID)
		}
		got = append(got, fmt.Sprintf("%s:%s:%d:%s", kind, obj, amount, reason))
	}
	rows.Close()
	want := "dispute:du_1:1900:fraudulent refund:ch_1:1900: fraud_warning:issfr_1:1900:made_with_stolen_card"
	if strings.Join(got, " ") != want {
		t.Errorf("risks = %v, want %s", got, want)
	}
	// Another product of the same Stripe account (a customer we do not know,
	// a subscription to a product that is not one of our plans): not ours,
	// nothing recorded.
	e.f.mu.Lock()
	e.f.subs["sub_other"] = &fakeSub{ID: "sub_other", Customer: "cus_other", Status: "active", Product: "prod_monitoring", Interval: "month"}
	e.f.invPays["pi_other"] = "in_other"
	e.f.invoices["in_other"] = map[string]any{"id": "in_other", "object": "invoice", "customer": "cus_other",
		"parent": map[string]any{"type": "subscription_details", "subscription_details": map[string]any{"subscription": "sub_other"}}}
	e.f.mu.Unlock()
	if code := e.event("", "charge.refunded", map[string]any{"id": "ch_other", "object": "charge", "customer": "cus_other", "payment_intent": "pi_other",
		"amount": 900, "currency": "eur", "amount_refunded": 900, "refunded": true}); code != http.StatusOK {
		t.Fatalf("foreign refund: HTTP %d", code)
	}
	if n := e.count(`SELECT count(*) FROM billing_risks WHERE object_id = 'ch_other'`); n != 0 {
		t.Errorf("a refund of another product was recorded")
	}
	// Recorded and reported, nothing done: the plan stays.
	if e.tier(e.ann).Name != "business" || e.audits("billing.risk") != 3 {
		t.Errorf("tier %s, %d risk audits", e.tier(e.ann).Name, e.audits("billing.risk"))
	}
	deadline := time.Now().Add(5 * time.Second)
	for e.count(`SELECT count(*) FROM notify_alerts WHERE kind = 'billing.risk'`) < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("admin alerts = %d, want 3", e.count(`SELECT count(*) FROM notify_alerts WHERE kind = 'billing.risk'`))
		}
		time.Sleep(20 * time.Millisecond)
	}
	var title, body string
	if err := e.App.Store.Reader().QueryRow(`SELECT title, body FROM notify_alerts WHERE kind = 'billing.risk' ORDER BY id LIMIT 1`).Scan(&title, &body); err != nil ||
		!strings.Contains(title, "Dispute") || !strings.Contains(title, "ann@uplance.test") || !strings.Contains(body, "19.00 EUR") {
		t.Errorf("alert %q / %q (%v)", title, body, err)
	}
}

func TestAdminViewsAndRanks(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	owner := e.Admin("owner@uplance.test", pw)
	admin := e.Admin("admin@uplance.test", pw)
	sup := e.User("sup@uplance.test", pw)
	for u, role := range map[*store.User]string{owner: store.RoleOwner, sup: store.RoleSupport} {
		if _, err := e.App.Store.SetStaffRole(ctx, u.ID, role); err != nil {
			t.Fatal(err)
		}
	}
	customer, _ := e.upgrade("business", prodBiz)
	ac, sc := e.Login("admin@uplance.test", pw), e.Login("sup@uplance.test", pw)
	path := func(u *store.User) string { return "/api/admin/users/" + strconv.FormatInt(u.ID, 10) + "/billing" }

	type view struct {
		CustomerID    string `json:"customerId"`
		DashboardURL  string `json:"dashboardUrl"`
		Managed       bool   `json:"managed"`
		AppliedTier   string `json:"appliedTier"`
		CanManage     bool   `json:"canManage"`
		Subscriptions []struct {
			Status string `json:"status"`
			Plan   string `json:"plan"`
		} `json:"subscriptions"`
	}
	var v view
	if code := sc.Get(path(e.ann), &v); code != http.StatusOK || v.CustomerID != customer || v.CanManage ||
		len(v.Subscriptions) != 1 || v.Subscriptions[0].Status != "active" || v.AppliedTier != "business" {
		t.Errorf("support's view = %d %+v", code, v)
	}
	if v.DashboardURL != "https://dashboard.stripe.com/test/customers/"+customer {
		t.Errorf("dashboard url %q", v.DashboardURL)
	}
	if code := ac.Get(path(e.ann), &v); code != http.StatusOK || !v.CanManage {
		t.Errorf("admin's view = %d %+v", code, v)
	}
	for _, c := range []struct {
		name   string
		c      *apptest.Client
		method string
		path   string
		status int
		code   string
	}{
		{"support on an admin", sc, http.MethodGet, path(admin), http.StatusForbidden, "rank"},
		{"support on the owner", sc, http.MethodGet, path(owner), http.StatusForbidden, "rank"},
		{"support switches", sc, http.MethodPut, path(e.ann), http.StatusForbidden, ""},
		{"admin on the owner", ac, http.MethodPut, path(owner), http.StatusForbidden, "rank"},
		{"admin on the owner's view", ac, http.MethodGet, path(owner), http.StatusForbidden, "rank"},
		{"customer", e.c, http.MethodGet, path(e.ann), http.StatusForbidden, ""},
		{"customer overview", e.c, http.MethodGet, "/api/admin/billing", http.StatusForbidden, ""},
		{"support overview", sc, http.MethodGet, "/api/admin/billing", http.StatusForbidden, ""},
		{"no such account", ac, http.MethodGet, "/api/admin/users/999999/billing", http.StatusNotFound, ""},
	} {
		var errOut apptest.APIError
		var body any
		if c.method == http.MethodPut {
			body = map[string]bool{"managed": false}
		}
		if got := c.c.Do(c.method, c.path, body, nil, &errOut); got != c.status || (c.code != "" && errOut.Error.Code != c.code) {
			t.Errorf("%s: %d %s, want %d %s", c.name, got, errOut.Error.Code, c.status, c.code)
		}
	}
	// Own account: viewable; no customer → 409 on the switch.
	if code := sc.Get(path(sup), &v); code != http.StatusOK || v.CustomerID != "" {
		t.Errorf("own view = %d %+v", code, v)
	}
	var errOut apptest.APIError
	if code := ac.Do(http.MethodPut, path(admin), map[string]bool{"managed": true}, nil, &errOut); code != http.StatusConflict || errOut.Error.Code != "no_customer" {
		t.Errorf("own switch without customer = %d %s", code, errOut.Error.Code)
	}
	if code := ac.Put(path(e.ann), map[string]bool{"managed": false}, &v); code != http.StatusOK || v.Managed {
		t.Errorf("admin switches off = %d %+v", code, v)
	}
	var ov struct {
		Configured bool   `json:"configured"`
		Mode       string `json:"mode"`
		Plans      []struct {
			Plan       string `json:"plan"`
			TierExists bool   `json:"tierExists"`
			Prices     []any  `json:"prices"`
		} `json:"plans"`
		Subscriptions struct {
			Active int `json:"active"`
		} `json:"subscriptions"`
		LastEventAt *time.Time `json:"lastEventAt"`
		Problems    []string   `json:"problems"`
	}
	if code := ac.Get("/api/admin/billing", &ov); code != http.StatusOK || !ov.Configured || ov.Mode != "test" || len(ov.Plans) != 2 ||
		!ov.Plans[0].TierExists || len(ov.Plans[1].Prices) != 2 || ov.Subscriptions.Active != 1 || ov.LastEventAt == nil || len(ov.Problems) != 0 {
		t.Errorf("overview = %d %+v", code, ov)
	}
}

func TestDeletedAccountCancelsSubscription(t *testing.T) {
	e := start(t)
	_, sub := e.upgrade("business", prodBiz)
	if err := e.App.Store.DeleteUser(context.Background(), e.ann.ID); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM billing_orphans`); n != 1 {
		t.Fatalf("orphans = %d", n)
	}
	billing.ProcessOrphans(e.App)
	if st := e.f.subs[sub].Status; st != "canceled" {
		t.Errorf("subscription of a deleted account: %s", st)
	}
	if n := e.count(`SELECT count(*) FROM billing_orphans`); n != 0 || e.audits("billing.canceled_deleted") != 1 {
		t.Errorf("orphans %d, audits %d", n, e.audits("billing.canceled_deleted"))
	}
	if n := e.count(`SELECT count(*) FROM billing_subscriptions`) + e.count(`SELECT count(*) FROM billing_customers`); n != 0 {
		t.Errorf("%d billing rows left of a deleted account", n)
	}
}

func TestOrphanRetriesWithBackoff(t *testing.T) {
	e := start(t)
	_, sub := e.upgrade("business", prodBiz)
	if err := e.App.Store.DeleteUser(context.Background(), e.ann.ID); err != nil {
		t.Fatal(err)
	}
	e.f.fail("GET /v1/subscriptions", http.StatusInternalServerError)
	billing.ProcessOrphans(e.App)
	calls := e.f.count("GET /v1/subscriptions")
	billing.ProcessOrphans(e.App) // not due yet
	if n := e.f.count("GET /v1/subscriptions"); n != calls {
		t.Errorf("retried before the back-off: %d → %d", calls, n)
	}
	e.f.fail("GET /v1/subscriptions", 0)
	billing.Advance(e.App, 2*time.Minute)
	billing.ProcessOrphans(e.App)
	if st := e.f.subs[sub].Status; st != "canceled" || e.count(`SELECT count(*) FROM billing_orphans`) != 0 {
		t.Errorf("after the back-off: %s", st)
	}
}

func TestSetupCatalog(t *testing.T) {
	f := newFakeStripe(t)
	t.Cleanup(billing.SetTestBackend(f.srv.URL))
	sc := billing.NewCLIClient(testKey)
	var out bytes.Buffer
	line, err := billing.SetupCatalog(context.Background(), sc, billing.DefaultCatalog, billing.SetupOptions{}, &out)
	if err != nil {
		t.Fatal(err)
	}
	if line != billing.EnvPlans+"=business=uplance_business;business_pro=uplance_business_pro" {
		t.Errorf("line %q", line)
	}
	if f.count("POST /v1/products") != 2 || f.count("POST /v1/prices") != 6 {
		t.Fatalf("created %d products %d prices\n%s", f.count("POST /v1/products"), f.count("POST /v1/prices"), out.String())
	}
	for _, c := range f.callsTo("POST /v1/products") {
		if c.Form.Get("type") != "service" || c.Form.Get("statement_descriptor") != "UPLANCE MAIL" || c.Form.Get("metadata[tier]") == "" {
			t.Errorf("product params %v", c.Form)
		}
	}
	for _, c := range f.callsTo("POST /v1/prices") {
		if c.Form.Get("currency") != "eur" || c.Form.Get("tax_behavior") != "" || !strings.HasPrefix(c.Form.Get("lookup_key"), "uplance_business") {
			t.Errorf("price params %v", c.Form)
		}
	}
	amounts := map[string]string{}
	for _, c := range f.callsTo("POST /v1/prices") {
		amounts[c.Form.Get("lookup_key")] = c.Form.Get("unit_amount") + "/" + c.Form.Get("recurring[interval]")
	}
	if fmt.Sprint(amounts) != "map[uplance_business_founding_monthly:1500/month uplance_business_founding_yearly:15000/year uplance_business_monthly:2500/month uplance_business_pro_monthly:6900/month uplance_business_pro_yearly:69000/year uplance_business_yearly:25000/year]" {
		t.Errorf("amounts %v", amounts)
	}
	// Idempotent.
	out.Reset()
	if _, err := billing.SetupCatalog(context.Background(), sc, billing.DefaultCatalog, billing.SetupOptions{}, &out); err != nil {
		t.Fatal(err)
	}
	if f.count("POST /v1/products") != 2 || f.count("POST /v1/prices") != 6 {
		t.Errorf("second run created more:\n%s", out.String())
	}
	// A changed price is refused unless replacing is asked for.
	changed := append([]billing.CatalogPlan(nil), billing.DefaultCatalog...)
	changed[0].Monthly = 2400
	if _, err := billing.SetupCatalog(context.Background(), sc, changed, billing.SetupOptions{}, &out); err == nil || !strings.Contains(err.Error(), "-replace-prices") {
		t.Errorf("changed price: %v", err)
	}
	if _, err := billing.SetupCatalog(context.Background(), sc, changed, billing.SetupOptions{ReplacePrices: true}, &out); err != nil {
		t.Fatal(err)
	}
	last := f.callsTo("POST /v1/prices")
	if l := last[len(last)-1]; l.Form.Get("unit_amount") != "2400" || l.Form.Get("transfer_lookup_key") != "true" {
		t.Errorf("replacement %v", l.Form)
	}
}

func TestParsePlansConfig(t *testing.T) {
	for v, ok := range map[string]bool{
		"business=prod_A;business_pro=prod_B":  true,
		"":                                     true,
		";;":                                   false,
		"business=prod_A, business_pro=prod_B": true,
		"business=prod_A;business=prod_B":      false,
		"business=prod_A;business_pro=prod_A":  false,
		"free=prod_A":                          false,
		"Business Plan=prod_A":                 false,
		"business=":                            false,
		"business=prod A":                      false,
	} {
		f := newFakeStripe(t)
		restore := billing.SetTestBackend(f.srv.URL)
		env := apptest.Start(t, append(baseEnv(), apptest.WithEnv(billing.EnvPlans, v))...)
		var p struct {
			Enabled bool `json:"enabled"`
		}
		env.Client().Get("/api/billing/plans", &p)
		if p.Enabled != ok {
			t.Errorf("%q: enabled %v, want %v", v, p.Enabled, ok)
		}
		restore()
	}
}

// Prices made by hand in the Dashboard (no lookup keys) are found through
// their products; checkout uses them.
func TestPricesWithoutLookupKeys(t *testing.T) {
	e := startWith(t, false)
	var p struct {
		PricesAvailable bool `json:"pricesAvailable"`
		Plans           []struct {
			ID     string `json:"id"`
			Prices []struct {
				Amount int64 `json:"amount"`
			} `json:"prices"`
		} `json:"plans"`
	}
	if code := e.Client().Get("/api/billing/plans", &p); code != http.StatusOK || !p.PricesAvailable || len(p.Plans) != 3 ||
		len(p.Plans[1].Prices) != 2 || p.Plans[2].Prices[1].Amount != 49000 {
		t.Fatalf("plans = %d %+v", code, p)
	}
	if n := e.f.count("GET /v1/prices"); n != 3 {
		t.Errorf("price listings = %d, want 1 by lookup key + 1 per product", n)
	}
	if s := e.buy(e.c, "business", "month"); s.Form.Get("line_items[0][price]") != e.bizMonth {
		t.Errorf("price %q", s.Form.Get("line_items[0][price]"))
	}
}

// Unset, the plans are the catalog's products; a portal configuration can
// be chosen.
func TestDefaultPlansAndPortalConfig(t *testing.T) {
	f := newFakeStripe(t)
	t.Cleanup(billing.SetTestBackend(f.srv.URL))
	f.addPrice(prodBiz, "month", 1900, billing.LookupKey("business", "month"))
	f.addPrice(prodBiz, "year", 19000, billing.LookupKey("business", "year"))
	f.addPrice(prodPro, "month", 4900, billing.LookupKey("business_pro", "month"))
	f.addPrice(prodPro, "year", 49000, billing.LookupKey("business_pro", "year"))
	env := apptest.Start(t, append(baseEnv(), apptest.WithEnv(billing.EnvPortalConfig, "bpc_test1234"))...)
	env.Domain("uplance.test")
	if err := env.App.Store.SetSetting(context.Background(), "legal.operator",
		`{"name":"Test Operator","street":"Teststr. 1","postalCode":"10115","city":"Berlin","email":"kontakt@uplance.test"}`); err != nil {
		t.Fatal(err)
	}
	ann := env.User("ann@uplance.test", pw)
	e := &tenv{Env: env, t: t, f: f, ann: ann, c: env.Login("ann@uplance.test", pw), out: useOutbox(t, env)}
	var p struct {
		Enabled bool `json:"enabled"`
		Plans   []struct {
			ID string `json:"id"`
		} `json:"plans"`
	}
	if code := e.Client().Get("/api/billing/plans", &p); code != http.StatusOK || !p.Enabled || len(p.Plans) != 3 ||
		p.Plans[1].ID != "business" || p.Plans[2].ID != "business_pro" {
		t.Fatalf("default plans = %d %+v", code, p)
	}
	e.upgrade("business", prodBiz)
	if e.tier(ann).Name != "business" {
		t.Fatalf("tier %s", e.tier(ann).Name)
	}
	if code := e.c.Post("/api/billing/portal", map[string]string{}, nil); code != http.StatusOK {
		t.Fatalf("portal: HTTP %d", code)
	}
	if calls := f.callsTo("POST /v1/billing_portal/sessions"); len(calls) != 1 || calls[0].Form.Get("configuration") != "bpc_test1234" {
		t.Errorf("portal call %+v", calls)
	}
}

// The catalog made by hand in the sandbox (the same ids and lookup keys,
// tax_behavior unspecified) is found, not duplicated.
func TestSetupCatalogFindsExistingCatalog(t *testing.T) {
	f := newFakeStripe(t)
	t.Cleanup(billing.SetTestBackend(f.srv.URL))
	f.mu.Lock()
	for _, p := range billing.DefaultCatalog {
		f.products[p.ProductID] = map[string]any{"id": p.ProductID, "object": "product", "active": true, "name": p.Name,
			"type": "service", "statement_descriptor": billing.StatementDescriptor, "metadata": map[string]any{"tier": p.Key}}
	}
	f.mu.Unlock()
	for _, p := range billing.DefaultCatalog {
		f.addPrice(p.ProductID, "month", p.Monthly, billing.LookupKey(p.Key, "month"))
		f.addPrice(p.ProductID, "year", p.Yearly, billing.LookupKey(p.Key, "year"))
	}
	var out bytes.Buffer
	if _, err := billing.SetupCatalog(context.Background(), billing.NewCLIClient(testKey), billing.DefaultCatalog, billing.SetupOptions{}, &out); err != nil {
		t.Fatal(err)
	}
	// The live catalog of v1.13 has no founding prices yet: exactly those
	// two are made, on the Business product, with their own lookup keys.
	posts := f.callsTo("POST ")
	if len(posts) != 2 {
		t.Fatalf("%d writes against an existing catalog:\n%s", len(posts), out.String())
	}
	for i, iv := range []string{"month", "year"} {
		c := posts[i]
		if c.Path != "/v1/prices" || c.Form.Get("product") != "uplance_business" || c.Form.Get("lookup_key") != billing.FoundingLookupKey(iv) ||
			c.Form.Get("recurring[interval]") != iv || c.Form.Get("unit_amount") != map[string]string{"month": "1500", "year": "15000"}[iv] {
			t.Errorf("founding price %s: %v", iv, c.Form)
		}
	}
	// Idempotent: a second run finds everything.
	out.Reset()
	if _, err := billing.SetupCatalog(context.Background(), billing.NewCLIClient(testKey), billing.DefaultCatalog, billing.SetupOptions{}, &out); err != nil {
		t.Fatal(err)
	}
	if n := f.count("POST "); n != 2 {
		t.Errorf("second run wrote again:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "product uplance_business_pro: exists") || strings.Count(out.String(), ": exists") != 8 {
		t.Errorf("output:\n%s", out.String())
	}
}

type fullState struct {
	Plan          string `json:"plan"`
	FoundingPrice bool   `json:"foundingPrice"`
	FoundingLater bool   `json:"foundingLater"`
	PayOrigin     string `json:"payOrigin"`
	Subscription  *struct {
		Plan              string `json:"plan"`
		Interval          string `json:"interval"`
		Amount            int64  `json:"amount"`
		Currency          string `json:"currency"`
		CancelAtPeriodEnd bool   `json:"cancelAtPeriodEnd"`
		PendingUpdate     bool   `json:"pendingUpdate"`
		Founding          bool   `json:"founding"`
		Scheduled         *struct {
			Plan     string    `json:"plan"`
			Interval string    `json:"interval"`
			At       time.Time `json:"at"`
		} `json:"scheduled"`
	} `json:"subscription"`
}

func (e *tenv) do(method, path string, body, out any) (int, string) {
	e.t.Helper()
	var errOut apptest.APIError
	code := e.c.Do(method, path, body, out, &errOut)
	return code, errOut.Error.Code
}

// Plan changes, cancellation, invoices and billing details in the mail app,
// all through Stripe's API.
func TestManageSubscription(t *testing.T) {
	e := start(t)
	// Nothing to manage before the first purchase.
	for _, r := range []struct{ method, path, code string }{
		{http.MethodPost, "/api/billing/preview", "no_subscription"},
		{http.MethodPost, "/api/billing/change", "no_subscription"},
		{http.MethodPost, "/api/billing/cancel", "no_subscription"},
		{http.MethodGet, "/api/billing/customer", "no_customer"},
	} {
		var body any
		if r.method == http.MethodPost {
			body = map[string]string{"plan": "business", "interval": "month"}
		}
		if code, c := e.do(r.method, r.path, body, nil); code != http.StatusConflict || c != r.code {
			t.Errorf("%s %s before buying = %d %s", r.method, r.path, code, c)
		}
	}
	customer, sub := e.upgrade("business", prodBiz)
	var st fullState
	if code := e.c.Get("/api/billing", &st); code != http.StatusOK || st.PayOrigin != payOrigin || st.Subscription == nil ||
		st.Subscription.Amount != 1900 || st.Subscription.Currency != "eur" {
		t.Fatalf("state = %d %+v", code, st)
	}
	if code, c := e.do(http.MethodPost, "/api/billing/preview", map[string]string{"plan": "business", "interval": "month"}, nil); code != http.StatusConflict || c != "same_plan" {
		t.Errorf("preview of the same plan = %d %s", code, c)
	}

	// Upgrade: previewed with proration, applied at once once paid.
	var pv struct {
		When        string     `json:"when"`
		AmountDue   int64      `json:"amountDue"`
		Currency    string     `json:"currency"`
		EffectiveAt *time.Time `json:"effectiveAt"`
		Amount      int64      `json:"amount"`
	}
	if code, _ := e.do(http.MethodPost, "/api/billing/preview", map[string]string{"plan": "business_pro", "interval": "month"}, &pv); code != http.StatusOK ||
		pv.When != "now" || pv.AmountDue != 1234 || pv.Amount != 4900 {
		t.Fatalf("upgrade preview = %d %+v", code, pv)
	}
	if c := e.f.callsTo("POST /v1/invoices/create_preview"); len(c) != 1 || c[0].Form.Get("subscription") != sub ||
		c[0].Form.Get("subscription_details[items][0][id]") != "si_"+sub || c[0].Form.Get("subscription_details[proration_behavior]") != "always_invoice" {
		t.Errorf("preview call %+v", c)
	}
	if code, _ := e.do(http.MethodPost, "/api/billing/change", map[string]string{"plan": "business_pro", "interval": "month"}, &st); code != http.StatusOK ||
		st.Plan != "business_pro" || st.Subscription.Plan != "business_pro" || st.Subscription.Amount != 4900 {
		t.Fatalf("upgrade = %d %+v", code, st)
	}
	if c := e.f.callsTo("POST /v1/subscriptions/" + sub); len(c) != 1 || c[0].Form.Get("proration_behavior") != "always_invoice" ||
		c[0].Form.Get("payment_behavior") != "pending_if_incomplete" {
		t.Errorf("upgrade call %+v", c)
	}
	if e.tier(e.ann).Name != "business_pro" || e.audits("billing.change") != 1 {
		t.Errorf("tier %s, %d change audits", e.tier(e.ann).Name, e.audits("billing.change"))
	}

	// Downgrade: at the period end through a schedule; the plan stays.
	if code, _ := e.do(http.MethodPost, "/api/billing/preview", map[string]string{"plan": "business", "interval": "month"}, &pv); code != http.StatusOK ||
		pv.When != "period_end" || pv.AmountDue != 1900 || pv.EffectiveAt == nil {
		t.Fatalf("downgrade preview = %d %+v", code, pv)
	}
	if code, _ := e.do(http.MethodPost, "/api/billing/change", map[string]string{"plan": "business", "interval": "month"}, &st); code != http.StatusOK ||
		st.Plan != "business_pro" || st.Subscription.Scheduled == nil || st.Subscription.Scheduled.Plan != "business" ||
		st.Subscription.Scheduled.Interval != "month" || st.Subscription.Scheduled.At.IsZero() {
		t.Fatalf("downgrade = %d %+v", code, st.Subscription)
	}
	sched := e.f.callsTo("POST /v1/subscription_schedules/")
	if len(sched) != 1 || sched[0].Form.Get("end_behavior") != "release" || sched[0].Form.Get("phases[1][items][0][price]") != e.bizMonth ||
		sched[0].Form.Get("phases[0][end_date]") == "" {
		t.Errorf("schedule update %+v", sched)
	}
	// Back to the current plan: the scheduled change is dropped.
	if code, _ := e.do(http.MethodPost, "/api/billing/change", map[string]string{"plan": "business_pro", "interval": "month"}, &st); code != http.StatusOK ||
		st.Subscription.Scheduled != nil || e.f.subs[sub].Schedule != "" {
		t.Errorf("cancel the scheduled change = %d %+v", code, st.Subscription)
	}
	if code, c := e.do(http.MethodPost, "/api/billing/change", map[string]string{"plan": "business_pro", "interval": "month"}, nil); code != http.StatusConflict || c != "same_plan" {
		t.Errorf("same plan = %d %s", code, c)
	}

	// Cancel at the period end (a scheduled change is released first), resume.
	e.do(http.MethodPost, "/api/billing/change", map[string]string{"plan": "business", "interval": "year"}, nil)
	if code, _ := e.do(http.MethodPost, "/api/billing/cancel", map[string]string{}, &st); code != http.StatusOK || !st.Subscription.CancelAtPeriodEnd ||
		st.Subscription.Scheduled != nil || st.Plan != "business_pro" {
		t.Errorf("cancel = %d %+v", code, st.Subscription)
	}
	if code, _ := e.do(http.MethodPost, "/api/billing/resume", map[string]string{}, &st); code != http.StatusOK || st.Subscription.CancelAtPeriodEnd {
		t.Errorf("resume = %d %+v", code, st.Subscription)
	}
	if e.audits("billing.cancel") != 1 || e.audits("billing.resume") != 1 {
		t.Errorf("cancel/resume audits %d %d", e.audits("billing.cancel"), e.audits("billing.resume"))
	}

	// An upgrade whose invoice is not paid stays pending; the plan does not change.
	e.f.mu.Lock()
	e.f.subs[sub].Price, e.f.subs[sub].Product, e.f.subs[sub].Schedule = e.bizMonth, prodBiz, ""
	e.f.failUpgrade = true
	e.f.mu.Unlock()
	e.subEvent("customer.subscription.updated", sub)
	if code, _ := e.do(http.MethodPost, "/api/billing/change", map[string]string{"plan": "business_pro", "interval": "year"}, &st); code != http.StatusOK ||
		!st.Subscription.PendingUpdate || st.Plan != "business" {
		t.Errorf("unpaid upgrade = %d %+v", code, st.Subscription)
	}

	// Invoices: Stripe's hosted page and PDF.
	e.f.mu.Lock()
	e.f.invoices["in_1"] = map[string]any{"id": "in_1", "object": "invoice", "customer": customer, "number": "UPL-0001", "created": 1764000000,
		"total": 1900, "amount_paid": 1900, "currency": "eur", "status": "paid", "hosted_invoice_url": "https://invoice.stripe.com/i/x",
		"invoice_pdf": "https://pay.stripe.com/invoice/x/pdf"}
	e.f.mu.Unlock()
	var invs struct {
		Items []struct {
			Number    string `json:"number"`
			Total     int64  `json:"total"`
			Status    string `json:"status"`
			HostedURL string `json:"hostedUrl"`
			PDFURL    string `json:"pdfUrl"`
		} `json:"items"`
	}
	if code := e.c.Get("/api/billing/invoices", &invs); code != http.StatusOK || len(invs.Items) != 1 || invs.Items[0].Number != "UPL-0001" ||
		invs.Items[0].HostedURL == "" || invs.Items[0].PDFURL == "" {
		t.Errorf("invoices = %d %+v", code, invs)
	}

	// Billing details: read from and written to Stripe, never stored here.
	type cdto struct {
		Name         string `json:"name"`
		BusinessName string `json:"businessName"`
		Email        string `json:"email"`
		Address      struct {
			Line1, Line2, PostalCode, City, State, Country string
		} `json:"address"`
		TaxID *struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"taxId"`
	}
	var cd cdto
	if code := e.c.Get("/api/billing/customer", &cd); code != http.StatusOK || cd.Name != "Test GmbH" || cd.Address.City != "Berlin" || cd.TaxID != nil {
		t.Errorf("customer = %d %+v", code, cd)
	}
	in := map[string]any{"name": "Muster GmbH", "businessName": "Muster GmbH", "email": "rechnung@muster.test",
		"address": map[string]string{"line1": "Hauptstr. 5", "postalCode": "80331", "city": "München", "country": "de"},
		"taxId":   map[string]string{"type": "eu_vat", "value": "DE123456789"}}
	if code, c := e.do(http.MethodPut, "/api/billing/customer", in, &cd); code != http.StatusOK || cd.Name != "Muster GmbH" || cd.Address.Country != "DE" ||
		cd.TaxID == nil || cd.TaxID.Value != "DE123456789" {
		t.Fatalf("update customer = %d %s %+v", code, c, cd)
	}
	if fc := e.f.customers[customer]; fc.Name != "Muster GmbH" || fc.Email != "rechnung@muster.test" || len(fc.TaxIDs) != 1 {
		t.Errorf("at Stripe: %+v", fc)
	}
	// Stripe refuses a VAT id: a field error.
	in["taxId"] = map[string]string{"type": "eu_vat", "value": "ATU12345678"}
	var errOut apptest.APIError
	if code := e.c.Do(http.MethodPut, "/api/billing/customer", in, nil, &errOut); code != http.StatusUnprocessableEntity || errOut.Error.Fields["taxId"] == "" {
		t.Errorf("refused VAT id = %d %+v", code, errOut)
	}
	in["address"] = map[string]string{"line1": "x", "country": "Deutschland"}
	if code := e.c.Do(http.MethodPut, "/api/billing/customer", in, nil, &errOut); code != http.StatusUnprocessableEntity || errOut.Error.Fields["address.country"] == "" {
		t.Errorf("bad country = %d %+v", code, errOut)
	}
	if n := e.count(`SELECT count(*) FROM audit_log WHERE detail LIKE '%DE123456789%' OR detail LIKE '%Muster%' OR detail LIKE '%Hauptstr%'`); n != 0 {
		t.Errorf("billing details in the audit log: %d", n)
	}
	// Every route acts on the signed-in account only.
	e.User("bob@uplance.test", pw)
	bob := e.Login("bob@uplance.test", pw)
	if code := bob.Do(http.MethodPost, "/api/billing/cancel", map[string]string{}, nil, &errOut); code != http.StatusConflict || errOut.Error.Code != "no_subscription" {
		t.Errorf("bob cancels = %d %s", code, errOut.Error.Code)
	}
	if code := bob.Do(http.MethodGet, "/api/billing/customer", nil, nil, &errOut); code != http.StatusConflict {
		t.Errorf("bob reads billing details = %d", code)
	}
}

// A new payment method: a setup-mode embedded Checkout on the payment
// origin; the webhook makes it the default of the customer and subscription.
func TestPaymentMethodChange(t *testing.T) {
	e := start(t)
	customer, sub := e.upgrade("business", prodBiz)
	var pm struct {
		PaymentMethod *struct {
			Type, Brand, Last4 string
			ExpYear            int64
		} `json:"paymentMethod"`
	}
	if code := e.c.Get("/api/billing/payment-method", &pm); code != http.StatusOK || pm.PaymentMethod != nil {
		t.Errorf("payment method before = %d %+v", code, pm)
	}
	tok := e.payLink(e.c, map[string]string{"purpose": "payment_method"})
	code, out, c := e.paySession(tok)
	if code != http.StatusOK || out.Purpose != "payment_method" || out.Plan != "" {
		t.Fatalf("setup session = %d %s %+v", code, c, out)
	}
	s := e.f.lastSession()
	for k, v := range map[string]string{"mode": "setup", "currency": "eur", "customer": customer, "ui_mode": "embedded_page",
		"line_items[0][price]": "", "subscription_data[billing_mode][type]": "", "allow_promotion_codes": "", "managed_payments[enabled]": "false"} {
		if got := s.Form.Get(k); got != v {
			t.Errorf("setup %s = %q, want %q", k, got, v)
		}
	}
	newPM := e.f.completeSetup(s.ID, "visa", "4242")
	if code := e.event("", "checkout.session.completed", e.f.sessionJSON(s, nil)); code != http.StatusOK {
		t.Fatalf("webhook: %d", code)
	}
	if e.f.customers[customer].DefaultPM != newPM || e.f.subs[sub].DefaultPM != newPM {
		t.Errorf("default payment method: customer %q, subscription %q", e.f.customers[customer].DefaultPM, e.f.subs[sub].DefaultPM)
	}
	if code := e.c.Get("/api/billing/payment-method", &pm); code != http.StatusOK || pm.PaymentMethod == nil ||
		pm.PaymentMethod.Brand != "visa" || pm.PaymentMethod.Last4 != "4242" || pm.PaymentMethod.ExpYear != 2030 {
		t.Errorf("payment method after = %d %+v", code, pm.PaymentMethod)
	}
	if e.audits("billing.payment_method") != 1 || e.tier(e.ann).Name != "business" {
		t.Errorf("audits %d, tier %s", e.audits("billing.payment_method"), e.tier(e.ann).Name)
	}
	// The status page of the payment origin knows it as a payment method change.
	code2, _, body := e.payReq(http.MethodGet, "/api/pay/status?session_id="+s.ID, nil, nil)
	if code2 != http.StatusOK || !strings.Contains(string(body), `"purpose":"payment_method"`) || !strings.Contains(string(body), `"status":"complete"`) {
		t.Errorf("status = %d %s", code2, body)
	}
	// The purpose is the token's: a payment method link never buys a plan.
	tok = e.payLink(e.c, map[string]string{"purpose": "payment_method", "plan": "business_pro", "interval": "year"})
	if _, out, _ := e.paySession(tok); out.Purpose != "payment_method" || out.Plan != "" {
		t.Errorf("payment method token: %+v", out)
	}
	if s := e.f.lastSession(); s.Form.Get("mode") != "setup" {
		t.Errorf("mode %q", s.Form.Get("mode"))
	}
}

// M1: bulk sending came with Business Pro: when the plan ends, the grants
// (own pool, trusted flag, pool limits) end too, also on the mailboxes of
// the customer's domains; the admins are told.
func TestDowngradeTakesBulkSendingBack(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	e.Admin("root@uplance.test", pw)
	_, sub := e.upgrade("business_pro", prodPro)
	if e.tier(e.ann).Name != "business_pro" {
		t.Fatalf("tier %s", e.tier(e.ann).Name)
	}
	dom, err := e.App.Store.CreateDomain(ctx, store.CreateDomainParams{Name: "kunde.test", Kind: store.DomainUser, OwnerUserID: e.ann.ID, Verified: true})
	if err != nil {
		t.Fatal(err)
	}
	_ = dom
	news := e.User("news@kunde.test", pw)
	pool, main := "bulk", ""
	hour, day := int64(5000), int64(50000)
	st := e.App.Store
	for _, err := range []error{st.SetUserSendPool(ctx, e.ann.ID, &pool), st.SetTrustedSender(ctx, e.ann.ID, true),
		st.SetUserPoolSendLimits(ctx, e.ann.ID, &hour, &day), st.SetUserSendPool(ctx, news.ID, &pool)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	other := e.User("bob@uplance.test", pw) // not ann's: untouched
	if err := st.SetUserSendPool(ctx, other.ID, &main); err != nil {
		t.Fatal(err)
	}
	if err := st.SetTrustedSender(ctx, other.ID, true); err != nil {
		t.Fatal(err)
	}
	// Still paid: nothing changes.
	e.subEvent("customer.subscription.updated", sub)
	if p, _ := st.SendPolicy(ctx, e.ann.ID); p.UserPool == nil || *p.UserPool != "bulk" || !p.Trusted {
		t.Fatalf("grants gone while paid: %+v", p)
	}
	e.f.setSub(sub, func(s *fakeSub) { s.Status = "canceled" })
	e.subEvent("customer.subscription.deleted", sub)
	if e.tier(e.ann).Name != "free" {
		t.Fatalf("tier %s", e.tier(e.ann).Name)
	}
	for _, u := range []*store.User{e.ann, news} {
		p, err := st.SendPolicy(ctx, u.ID)
		if err != nil || p.UserPool != nil || p.Trusted {
			t.Errorf("%s keeps bulk sending: %+v %v", u.Email, p, err)
		}
	}
	if pl, _ := st.PoolLimits(ctx, e.ann.ID); pl.OwnSendPerHour != nil || pl.OwnSendPerDay != nil {
		t.Errorf("pool limits kept: %+v", pl)
	}
	if p, _ := st.SendPolicy(ctx, other.ID); p.UserPool == nil || *p.UserPool != "" || !p.Trusted {
		t.Errorf("another account was touched: %+v", p)
	}
	var detail string
	if err := st.Reader().QueryRow(`SELECT detail FROM audit_log WHERE action = 'billing.bulk_cleared' AND actor = 'stripe'`).Scan(&detail); err != nil ||
		!strings.Contains(detail, `"accounts":2`) || !strings.Contains(detail, `"pools":2`) || !strings.Contains(detail, `"trusted":1`) {
		t.Errorf("audit %q %v", detail, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for e.count(`SELECT count(*) FROM notify_alerts WHERE kind = 'billing.attention' AND body LIKE '%bulk sending%'`) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no admin alert about the bulk sending grants")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// M2: an account deleted while its checkout is open: the open session is
// expired; one completed meanwhile is cancelled and refunded.
func TestDeletedAccountsCheckouts(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	// Open, then the account is deleted: the session is expired.
	s := e.buy(e.c, "business", "month")
	if err := e.App.Store.DeleteUser(ctx, e.ann.ID); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM billing_orphan_sessions WHERE session_id = ?`, s.ID); n != 1 {
		t.Fatalf("queued sessions = %d", n)
	}
	billing.ProcessOrphanSessions(e.App)
	if st := e.f.sessions[s.ID].Status; st != "expired" {
		t.Errorf("session of a deleted account: %s", st)
	}
	if n := e.count(`SELECT count(*) FROM billing_orphan_sessions`); n != 0 {
		t.Errorf("queue = %d", n)
	}

	// Completed after the deletion, the webhook first: cancelled and
	// refunded at once, the queue entry dropped.
	bob := e.User("bob@uplance.test", pw)
	bc := e.Login("bob@uplance.test", pw)
	s2 := e.buy(bc, "business", "month")
	if err := e.App.Store.DeleteUser(ctx, bob.ID); err != nil {
		t.Fatal(err)
	}
	_, sub := e.f.complete(s2.ID, "paid", "active", prodBiz, "month")
	e.f.mu.Lock()
	e.f.invoices["in_b"] = map[string]any{"id": "in_b", "object": "invoice", "amount_paid": 1900, "currency": "eur", "status": "paid", "x_pi": "pi_b"}
	e.f.subs[sub].LatestInvoice = "in_b"
	e.f.mu.Unlock()
	if code := e.sessionEvent("checkout.session.completed", e.f.sessions[s2.ID]); code != http.StatusOK {
		t.Fatalf("webhook: %d", code)
	}
	if st := e.f.subs[sub].Status; st != "canceled" {
		t.Errorf("subscription of a deleted account: %s", st)
	}
	if len(e.f.refunds) != 1 || e.f.refunds[0] != "pi_b" {
		t.Errorf("refunds %v", e.f.refunds)
	}
	if n := e.count(`SELECT count(*) FROM billing_orphan_sessions`); n != 0 || e.audits("billing.abandoned") != 1 {
		t.Errorf("queue %d, audits %d", n, e.audits("billing.abandoned"))
	}

	// Completed after the deletion, the worker first.
	cy := e.User("cy@uplance.test", pw)
	cc := e.Login("cy@uplance.test", pw)
	s3 := e.buy(cc, "business_pro", "year")
	if err := e.App.Store.DeleteUser(ctx, cy.ID); err != nil {
		t.Fatal(err)
	}
	_, sub3 := e.f.complete(s3.ID, "paid", "active", prodPro, "year")
	billing.ProcessOrphanSessions(e.App)
	if st := e.f.subs[sub3].Status; st != "canceled" {
		t.Errorf("worker: subscription %s", st)
	}
	// A completed session that is not ours (no integration identifier of
	// ours) is left alone.
	e.f.mu.Lock()
	foreign := &fakeSession{ID: e.f.next("cs"), Mode: "subscription", ClientRef: strings.Repeat("a", 32), Status: "complete",
		PaymentStatus: "paid", Customer: "cus_x", Form: url.Values{}}
	e.f.sessions[foreign.ID] = foreign
	e.f.subs["sub_foreign"] = &fakeSub{ID: "sub_foreign", Customer: "cus_x", Status: "active", Product: prodBiz}
	foreign.Subscription = "sub_foreign"
	e.f.mu.Unlock()
	e.sessionEvent("checkout.session.completed", foreign)
	if e.f.subs["sub_foreign"].Status != "active" {
		t.Error("a foreign subscription was cancelled")
	}
}

// M3: with Secure cookies the session cookie is __Host-um_session; a
// cookie of the plain name (which a sibling host could plant with
// Domain=uplance.cloud) is never used.
func TestHostOnlySessionCookie(t *testing.T) {
	e := start(t, apptest.WithConfig(func(c *config.Config) { c.CookieSecure = true }))
	resp, err := http.Post(e.URL+"/api/auth/login", "application/json", strings.NewReader(`{"email":"ann@uplance.test","password":"`+pw+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	var sess struct {
		CSRFToken string `json:"csrfToken"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&sess)
	resp.Body.Close()
	var token string
	for _, c := range resp.Cookies() {
		if c.Name == httpapi.SessionCookie {
			t.Errorf("plain session cookie set: %+v", c)
		}
		if c.Name == httpapi.SessionCookieSecure {
			token = c.Value
			if !c.Secure || !c.HttpOnly || c.Path != "/" || c.Domain != "" {
				t.Errorf("session cookie %+v", c)
			}
		}
	}
	if token == "" {
		t.Fatal("no __Host- session cookie")
	}
	get := func(cookies ...*http.Cookie) (int, http.Header) {
		req, _ := http.NewRequest(http.MethodGet, e.URL+"/api/me", nil)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode, resp.Header
	}
	if code, _ := get(&http.Cookie{Name: httpapi.SessionCookieSecure, Value: token}); code != http.StatusOK {
		t.Errorf("__Host- cookie: %d", code)
	}
	// The valid token under the plain name (as a tossed cookie would carry
	// an attacker's session) is ignored, and deleted.
	code, h := get(&http.Cookie{Name: httpapi.SessionCookie, Value: token})
	if code != http.StatusUnauthorized || !strings.Contains(strings.Join(h.Values("Set-Cookie"), "\n"), httpapi.SessionCookie+"=;") {
		t.Errorf("plain cookie: %d %v", code, h.Values("Set-Cookie"))
	}
	// Both: the __Host- one counts, whatever comes first.
	ok := &http.Cookie{Name: httpapi.SessionCookieSecure, Value: token}
	if code, _ := get(&http.Cookie{Name: httpapi.SessionCookie, Value: "tossed-session-token"}, ok); code != http.StatusOK {
		t.Errorf("both cookies: %d", code)
	}
}

// L6 and L7: the payment page names the account (masked); promotion codes
// only when switched on.
func TestPayPageAccountAndPromotionCodes(t *testing.T) {
	e := start(t)
	tok := e.payLink(e.c, map[string]string{"plan": "business", "interval": "month"})
	code, _, body := e.payReq(http.MethodPost, "/api/pay/session", map[string]string{"token": tok, "lang": "en"}, nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"account":"a…@uplance.test"`) || strings.Contains(string(body), "ann@") {
		t.Errorf("session = %d %s", code, body)
	}
	if s := e.f.lastSession(); s.Form.Get("allow_promotion_codes") != "" || s.Form.Get("locale") != "en" ||
		!strings.HasSuffix(s.Form.Get("return_url"), "&lang=en") {
		t.Errorf("session form %v", s.Form)
	}
	e2 := start(t, apptest.WithEnv(billing.EnvPromoCodes, "1"))
	if s := e2.buy(e2.c, "business", "month"); s.Form.Get("allow_promotion_codes") != "true" {
		t.Errorf("promotion codes switched on: %v", s.Form)
	}
}
