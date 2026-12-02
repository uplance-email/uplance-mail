package billing_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/billing"
	"uplancemail/internal/store"
)

// consent ticks the payment page's checkbox for a session the pay page got.
func (e *tenv) consent(checkout, version string) (int, string) {
	e.t.Helper()
	code, _, b := e.payReq(http.MethodPost, "/api/pay/consent", map[string]string{"checkout": checkout, "version": version}, nil)
	var errOut apptest.APIError
	_ = json.Unmarshal(b, &errOut)
	return code, errOut.Error.Code
}

type fullPaySession struct {
	UIMode   string `json:"uiMode"`
	Checkout string `json:"checkout"`
	Summary  *struct {
		Plan         string `json:"plan"`
		Interval     string `json:"interval"`
		Amount       int64  `json:"amount"`
		MonthlyAfter *struct {
			Amount int64 `json:"amount"`
		} `json:"monthlyAfter"`
		Limits struct {
			QuotaBytes int64 `json:"quotaBytes"`
		} `json:"limits"`
	} `json:"summary"`
	Links *struct {
		Terms, Withdrawal, Privacy string
	} `json:"links"`
	Consent *struct {
		Version, DE, EN string
	} `json:"consent"`
}

// purchase opens the payment page for plan/interval as c (optionally
// ticking the consent) and completes it at the fake Stripe.
func (e *tenv) purchase(c *apptest.Client, plan, product, interval string, consent bool) (fullPaySession, string, string) {
	e.t.Helper()
	tok := e.payLink(c, map[string]string{"plan": plan, "interval": interval})
	code, _, b := e.payReq(http.MethodPost, "/api/pay/session", map[string]string{"token": tok, "lang": "de"}, nil)
	if code != http.StatusOK {
		e.t.Fatalf("pay session: %d %s", code, b)
	}
	var ps fullPaySession
	_ = json.Unmarshal(b, &ps)
	if consent {
		if code, c := e.consent(ps.Checkout, ps.Consent.Version); code != http.StatusOK {
			e.t.Fatalf("consent: %d %s", code, c)
		}
	}
	s := e.f.lastSession()
	cus, sub := e.f.complete(s.ID, "paid", "active", product, interval)
	if code := e.sessionEvent("checkout.session.completed", s); code != http.StatusOK {
		e.t.Fatalf("checkout.session.completed: %d", code)
	}
	return ps, cus, sub
}

// paidInvoice records the subscription's first payment at the fake.
func (e *tenv) paidInvoice(cus, sub string, amount int64) {
	e.f.mu.Lock()
	defer e.f.mu.Unlock()
	id := "in_" + sub
	e.f.invoices[id] = map[string]any{"id": id, "object": "invoice", "customer": cus, "subscription": sub, "status": "paid",
		"amount_paid": amount, "currency": "eur", "x_pi": "pi_" + sub}
}

// A: the purchase runs in Checkout Elements with our own button; B: the
// consent is recorded before it, and a purchase without it is flagged.
func TestConsentAndOrderSummary(t *testing.T) {
	e := start(t)
	e.Admin("root@uplance.test", pw)
	tok := e.payLink(e.c, map[string]string{"plan": "business", "interval": "year"})
	code, _, b := e.payReq(http.MethodPost, "/api/pay/session", map[string]string{"token": tok, "lang": "de"}, nil)
	var ps fullPaySession
	_ = json.Unmarshal(b, &ps)
	if code != http.StatusOK || ps.UIMode != "elements" || len(ps.Checkout) != 32 || ps.Summary == nil || ps.Summary.Amount != 19000 ||
		ps.Summary.MonthlyAfter == nil || ps.Summary.MonthlyAfter.Amount != 1900 || ps.Summary.Limits.QuotaBytes != 100<<30 ||
		ps.Links == nil || ps.Links.Withdrawal != publicURL+"/widerruf" || ps.Consent == nil || ps.Consent.Version != billing.ConsentVersion ||
		!strings.Contains(ps.Consent.DE, "vor Ablauf der Widerrufsfrist") {
		t.Fatalf("pay session = %d %s", code, b)
	}
	if s := e.f.lastSession(); s.Form.Get("ui_mode") != "elements" || s.Form.Get("consent_collection[terms_of_service]") != "" {
		t.Errorf("session form %v", s.Form)
	}
	for _, c := range []struct {
		checkout, version string
		status            int
	}{
		{ps.Checkout, "old-text", http.StatusUnprocessableEntity},
		{strings.Repeat("a", 32), billing.ConsentVersion, http.StatusGone},
		{"short", billing.ConsentVersion, http.StatusGone},
	} {
		if code, _ := e.consent(c.checkout, c.version); code != c.status {
			t.Errorf("consent %q %q = %d, want %d", c.checkout, c.version, code, c.status)
		}
	}
	if code, _, _ := e.payReq(http.MethodPost, "/api/pay/consent", map[string]string{"checkout": ps.Checkout, "version": billing.ConsentVersion},
		map[string]string{"Origin": publicURL}); code != http.StatusForbidden {
		t.Errorf("consent from the mail origin = %d", code)
	}
	if code, _ := e.consent(ps.Checkout, billing.ConsentVersion); code != http.StatusOK {
		t.Fatalf("consent = %d", code)
	}
	if n := e.count(`SELECT count(*) FROM billing_checkouts WHERE token = ? AND consent_version = ? AND consent_at > 0`, ps.Checkout, billing.ConsentVersion); n != 1 {
		t.Errorf("consent not stored")
	}
	s := e.f.lastSession()
	e.f.complete(s.ID, "paid", "active", prodBiz, "year")
	e.sessionEvent("checkout.session.completed", s)
	if e.audits("billing.no_consent") != 0 || e.audits("billing.consent") != 1 {
		t.Errorf("audits: no_consent %d, consent %d", e.audits("billing.no_consent"), e.audits("billing.consent"))
	}
	// Without the checkbox (an old page, the Dashboard): flagged.
	e.User("bob@uplance.test", pw)
	e.purchase(e.Login("bob@uplance.test", pw), "business", prodBiz, "month", false)
	if e.audits("billing.no_consent") != 1 {
		t.Errorf("no_consent audits = %d", e.audits("billing.no_consent"))
	}
	deadline := time.Now().Add(5 * time.Second)
	for e.count(`SELECT count(*) FROM notify_alerts WHERE kind = 'billing.attention' AND body LIKE '%without the recorded consent%'`) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no admin alert about the missing consent")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// C: a yearly plan runs a year, then monthly (a schedule), also after a
// cancellation is taken back; a new yearly term chosen later is again one
// year, then monthly.
func TestYearlyContinuesMonthly(t *testing.T) {
	e := start(t)
	_, _, sub := e.purchase(e.c, "business", prodBiz, "year", true)
	sch := e.f.callsTo("POST /v1/subscription_schedules/")
	if len(sch) != 1 || sch[0].Form.Get("phases[1][items][0][price]") != e.bizMonth || sch[0].Form.Get("phases[1][duration][interval]") != "month" ||
		sch[0].Form.Get("end_behavior") != "release" || sch[0].Form.Get("phases[0][end_date]") == "" {
		t.Fatalf("schedule %+v", sch)
	}
	var st fullState
	e.c.Get("/api/billing", &st)
	if st.Subscription == nil || st.Subscription.Interval != "year" || st.Subscription.Scheduled == nil ||
		st.Subscription.Scheduled.Interval != "month" || st.Subscription.Scheduled.Plan != "business" {
		t.Fatalf("state %+v", st.Subscription)
	}
	if e.audits("billing.yearly_tail") != 1 {
		t.Errorf("yearly_tail audits %d", e.audits("billing.yearly_tail"))
	}
	// More events: no second schedule.
	e.subEvent("customer.subscription.updated", sub)
	if n := e.f.count("POST /v1/subscription_schedules"); n != 2 { // create + update
		t.Errorf("schedule calls %d", n)
	}
	// Cancel (the schedule goes), resume (it comes back).
	e.do(http.MethodPost, "/api/billing/cancel", map[string]string{}, &st)
	if st.Subscription.Scheduled != nil || !st.Subscription.CancelAtPeriodEnd {
		t.Errorf("after cancel %+v", st.Subscription)
	}
	e.do(http.MethodPost, "/api/billing/resume", map[string]string{}, &st)
	if st.Subscription.Scheduled == nil || st.Subscription.Scheduled.Interval != "month" {
		t.Errorf("after resume %+v", st.Subscription)
	}
	// A move to another yearly price at the period end: one year, then monthly.
	e.f.mu.Lock()
	e.f.subs[sub].Price, e.f.subs[sub].Product = e.proYear, prodPro
	e.f.subs[sub].Schedule = ""
	e.f.mu.Unlock()
	e.subEvent("customer.subscription.updated", sub) // now Business Pro yearly with a new tail
	before := len(e.f.callsTo("POST /v1/subscription_schedules/"))
	if code, c := e.do(http.MethodPost, "/api/billing/change", map[string]string{"plan": "business", "interval": "year"}, &st); code != http.StatusOK {
		t.Fatalf("change = %d %s", code, c)
	}
	sch = e.f.callsTo("POST /v1/subscription_schedules/")
	last := sch[len(sch)-1].Form
	if len(sch) == before || last.Get("phases[1][items][0][price]") == "" || last.Get("phases[1][duration][interval]") != "year" ||
		last.Get("phases[2][items][0][price]") != e.bizMonth || last.Get("phases[2][duration][interval]") != "month" {
		t.Errorf("yearly downgrade schedule %v", last)
	}
}

// D: the contract confirmation is in the account's mailbox once, before
// the plan, with the parties, the terms, the consent and the withdrawal
// instructions.
func TestContractConfirmation(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	op := `{"name":"Max Muster","street":"Hauptstr. 1","postalCode":"10115","city":"Berlin","email":"kontakt@uplance.test"}`
	if err := e.App.Store.SetSetting(ctx, "legal.operator", op); err != nil {
		t.Fatal(err)
	}
	_, _, sub := e.purchase(e.c, "business", prodBiz, "year", true)
	got := e.out.to("ann@uplance.test", "Vertragsbestätigung")
	if len(got) != 1 {
		t.Fatalf("confirmations %d (all: %d)", len(got), e.out.count())
	}
	body := got[0].Body
	for _, want := range []string{"Max Muster", "Hauptstr. 1", "10115 Berlin", "kontakt@uplance.test", "ann@uplance.test", "Business",
		"190,00 €", "MONATLICH", "19,00 €", "§ 19 UStG", "/kuendigen", "/nutzungsbedingungen", billing.ConsentDE,
		"Widerrufsbelehrung", "binnen vierzehn Tagen", "Haben Sie verlangt, dass die Dienstleistungen während der Widerrufsfrist beginnen sollen",
		"/widerrufen", "Muster-Widerrufsformular", "Unzutreffendes streichen", "100 GiB"} {
		if !strings.Contains(body, want) {
			t.Errorf("confirmation lacks %q", want)
		}
	}
	if e.tier(e.ann).Name != "business" || e.audits("billing.confirmation") != 1 {
		t.Errorf("tier %s, %d confirmation audits", e.tier(e.ann).Name, e.audits("billing.confirmation"))
	}
	e.subEvent("customer.subscription.updated", sub)
	if n := len(e.out.to("ann@uplance.test", "Vertragsbestätigung")); n != 1 {
		t.Errorf("confirmation sent %d times", n)
	}
	// English accounts get it in English.
	bob := e.User("bob@uplance.test", pw)
	if err := e.App.Store.SetUserSetting(ctx, bob.ID, "web.language", "en"); err != nil {
		t.Fatal(err)
	}
	e.purchase(e.Login("bob@uplance.test", pw), "business", prodBiz, "month", false)
	en := e.out.to("bob@uplance.test", "Contract confirmation")
	if len(en) != 1 || !strings.Contains(en[0].Body, "Withdrawal instructions") || !strings.Contains(en[0].Body, "We have no request from you to start") {
		t.Errorf("English confirmation %+v", en)
	}
}

// The subscription's events often arrive before (or while)
// checkout.session.completed is handled. The confirmation they trigger must
// still carry the consent given on the payment page (found in QA: it said
// "liegt uns nicht vor" although the box was ticked).
func TestConfirmationConsentWhenSubscriptionEventComesFirst(t *testing.T) {
	e := start(t)
	tok := e.payLink(e.c, map[string]string{"plan": "business", "interval": "month"})
	code, _, b := e.payReq(http.MethodPost, "/api/pay/session", map[string]string{"token": tok, "lang": "de"}, nil)
	if code != http.StatusOK {
		t.Fatalf("pay session: %d %s", code, b)
	}
	var ps fullPaySession
	_ = json.Unmarshal(b, &ps)
	if code, c := e.consent(ps.Checkout, ps.Consent.Version); code != http.StatusOK {
		t.Fatalf("consent: %d %s", code, c)
	}
	s := e.f.lastSession()
	_, sub := e.f.complete(s.ID, "paid", "active", prodBiz, "month")
	if code := e.subEvent("customer.subscription.created", sub); code != http.StatusOK {
		t.Fatalf("customer.subscription.created: HTTP %d", code)
	}
	got := e.out.to("ann@uplance.test", "Vertragsbestätigung")
	if len(got) != 1 {
		t.Fatalf("confirmations %d", len(got))
	}
	if !strings.Contains(got[0].Body, billing.ConsentDE) || strings.Contains(got[0].Body, "liegt uns nicht vor") {
		t.Errorf("confirmation lacks the consent given before the payment:\n%s", got[0].Body)
	}
	if code := e.sessionEvent("checkout.session.completed", s); code != http.StatusOK {
		t.Fatalf("checkout.session.completed: HTTP %d", code)
	}
	if n := len(e.out.to("ann@uplance.test", "Vertragsbestätigung")); n != 1 || e.audits("billing.no_consent") != 0 {
		t.Errorf("%d confirmations, %d no-consent flags", n, e.audits("billing.no_consent"))
	}
}

// F (§ 356a BGB): the withdrawal function, without signing in: the same
// answer for every account; nothing happens until the account holder
// confirms (anyone can type an address); then, within the period, the
// subscription ends and is refunded minus the days used as of the time of
// receipt; the receipts go to the mailbox and the extra address.
func TestWithdrawalFunction(t *testing.T) {
	e := start(t)
	ctx := context.Background()
	_, cus, sub := e.purchase(e.c, "business", prodBiz, "month", true)
	e.paidInvoice(cus, sub, 1900)
	var pv struct {
		Possible               bool
		Paid, Refund           int64
		DaysUsed, DaysInPeriod int
	}
	if code := e.c.Get("/api/billing/withdrawal", &pv); code != http.StatusOK || !pv.Possible || pv.Paid != 1900 || pv.Refund != 1900-63 || pv.DaysInPeriod != 30 {
		t.Fatalf("preview %d %+v", code, pv)
	}
	anon := e.Client()
	declare := func(c *apptest.Client, identity, confirmTo string) (int, map[string]any) {
		t.Helper()
		var out map[string]any
		var errOut apptest.APIError
		code := c.Do(http.MethodPost, "/api/billing/withdrawal", map[string]string{"name": "", "identity": identity, "confirmTo": confirmTo, "lang": "de"}, &out, &errOut)
		return code, out
	}
	// Unknown account and a real one, signed out: the same shape, no result.
	code1, unknown := declare(anon, "nobody@uplance.test", "")
	code2, known := declare(anon, "ann@uplance.test", "extern@example.org")
	if code1 != http.StatusOK || code2 != http.StatusOK || len(unknown) != len(known) || known["refund"] != nil ||
		!strings.Contains(known["declaration"].(string), "Hiermit widerrufe ich") || !strings.Contains(known["declaration"].(string), "Eingegangen am") {
		t.Fatalf("answers %v / %v", unknown, known)
	}
	// Links in the free text are refused (the receipts quote it).
	var linkErr apptest.APIError
	if code := anon.Do(http.MethodPost, "/api/billing/withdrawal", map[string]string{"identity": "ann@uplance.test",
		"name": "Konto gesperrt: www.evil.example/login"}, nil, &linkErr); code != http.StatusUnprocessableEntity || linkErr.Error.Fields["name"] == "" {
		t.Errorf("link in the name = %d %v", code, linkErr.Error.Fields)
	}
	billing.ProcessDeclarations(e.App)
	// Not from the signed-in holder: nothing changes yet, the holder is asked.
	if e.f.subs[sub].Status != "active" || e.tier(e.ann).Name != "business" || len(e.f.refunds) != 0 {
		t.Fatalf("a declaration by someone else acted: %s, tier %s, refunds %v", e.f.subs[sub].Status, e.tier(e.ann).Name, e.f.refunds)
	}
	ask := e.out.to("ann@uplance.test", "Eingangsbestätigung Ihres Widerrufs")
	if len(ask) != 1 || !strings.Contains(ask[0].Body, "Hiermit widerrufe ich") || !strings.Contains(ask[0].Body, "ohne bei Ihrem Konto angemeldet") ||
		strings.Contains(ask[0].Body, "18,37") {
		t.Errorf("mailbox notice %+v", ask)
	}
	ext := e.out.to("extern@example.org", "Eingangsbestätigung")
	if len(ext) != 1 || !strings.Contains(ext[0].Body, "Dieses Formular kann jeder nutzen") || strings.Contains(ext[0].Body, "18,37") ||
		strings.Contains(ext[0].Body, "beendet") {
		t.Errorf("extra receipt must hold the declaration and the note only: %+v", ext)
	}
	var st struct {
		Declarations []struct {
			Reference string
			Kind      string
			LapsesAt  *time.Time
		}
	}
	if code := e.c.Get("/api/billing", &st); code != http.StatusOK || len(st.Declarations) != 1 || st.Declarations[0].Kind != "withdrawal" ||
		st.Declarations[0].LapsesAt == nil {
		t.Fatalf("open declarations %d %+v", code, st.Declarations)
	}
	ref := st.Declarations[0].Reference
	// Nobody else can decide on it.
	bob := e.User("bob@uplance.test", pw)
	bc := e.Login("bob@uplance.test", pw)
	var decideErr apptest.APIError
	if code := bc.Do(http.MethodPost, "/api/billing/declarations/confirm", map[string]string{"reference": ref}, nil, &decideErr); code != http.StatusNotFound {
		t.Errorf("someone else's confirm = %d", code)
	}
	if e.f.subs[sub].Status != "active" {
		t.Fatalf("a stranger's confirm acted: %s", e.f.subs[sub].Status)
	}
	// The holder confirms: ended and refunded as of the time of receipt.
	var conf map[string]any
	if code := e.c.Do(http.MethodPost, "/api/billing/declarations/confirm", map[string]string{"reference": ref}, &conf, &decideErr); code != http.StatusOK {
		t.Fatalf("confirm = %d %s", code, decideErr.Error.Code)
	}
	if r, _ := conf["refund"].(map[string]any); r == nil || r["amount"].(float64) != 1837 {
		t.Errorf("confirm answer %v", conf)
	}
	if e.f.subs[sub].Status != "canceled" || e.tier(e.ann).Name != "free" {
		t.Errorf("after the withdrawal: %s, tier %s", e.f.subs[sub].Status, e.tier(e.ann).Name)
	}
	if len(e.f.refunds) != 1 || e.f.refunds[0] != "pi_"+sub || e.f.refundAmounts[0] != "1837" {
		t.Errorf("refunds %v %v", e.f.refunds, e.f.refundAmounts)
	}
	mine := e.out.to("ann@uplance.test", "Eingangsbestätigung Ihres Widerrufs")
	if len(mine) != 2 || !strings.Contains(mine[1].Body, "Wir bestätigen den Eingang") || !strings.Contains(mine[1].Body, "18,37 €") {
		t.Errorf("mailbox receipt %+v", mine)
	}
	if code := e.c.Do(http.MethodPost, "/api/billing/declarations/confirm", map[string]string{"reference": ref}, nil, &decideErr); code != http.StatusNotFound {
		t.Errorf("second confirm = %d", code)
	}
	if n := e.count(`SELECT count(*) FROM billing_declarations WHERE kind = 'withdrawal' AND state = 'done'`); n != 2 {
		t.Errorf("declarations %d", n)
	}
	if e.audits("billing.withdrawal") != 1 || e.audits("billing.withdrawal_declared") != 2 || e.audits("billing.declaration_confirmed") != 1 {
		t.Errorf("audits withdrawal %d declared %d confirmed %d", e.audits("billing.withdrawal"), e.audits("billing.withdrawal_declared"),
			e.audits("billing.declaration_confirmed"))
	}

	// Signed in, without consent: processed at once, the full amount back.
	_, bcus, bsub := e.purchase(bc, "business", prodBiz, "month", false)
	e.paidInvoice(bcus, bsub, 1900)
	_, res := declare(bc, "bob@uplance.test", "")
	if r, _ := res["refund"].(map[string]any); r == nil || r["amount"].(float64) != 1900 {
		t.Errorf("signed-in answer %v", res)
	}
	_ = bob
	// After the period: recorded, nothing changed, the admins look at it.
	cy := e.User("cy@uplance.test", pw)
	cc := e.Login("cy@uplance.test", pw)
	_, ccus, csub := e.purchase(cc, "business", prodBiz, "month", true)
	e.paidInvoice(ccus, csub, 1900)
	billing.Advance(e.App, 16*24*time.Hour)
	declare(anon, "cy@uplance.test", "")
	billing.ProcessDeclarations(e.App)
	var cyRef string
	_ = e.App.Store.Reader().QueryRowContext(ctx, `SELECT reference FROM billing_declarations WHERE user_id = ? AND state = 'unconfirmed'`, cy.ID).Scan(&cyRef)
	if cyRef == "" {
		t.Fatal("no open declaration for cy")
	}
	if code := cc.Do(http.MethodPost, "/api/billing/declarations/confirm", map[string]string{"reference": cyRef}, nil, &decideErr); code != http.StatusOK {
		t.Fatalf("cy confirm = %d", code)
	}
	if e.f.subs[csub].Status != "active" {
		t.Errorf("late withdrawal changed the subscription: %s", e.f.subs[csub].Status)
	}
	var outcome string
	_ = e.App.Store.Reader().QueryRowContext(ctx, `SELECT outcome FROM billing_declarations WHERE user_id = ? ORDER BY id DESC LIMIT 1`, cy.ID).Scan(&outcome)
	if !strings.HasSuffix(outcome, "withdrawal period over") {
		t.Errorf("outcome %q", outcome)
	}
	// An unconfirmed withdrawal lapses after 30 days.
	dan := e.User("dan@uplance.test", pw)
	_, dcus, dsub := e.purchase(e.Login("dan@uplance.test", pw), "business", prodBiz, "month", true)
	e.paidInvoice(dcus, dsub, 1900)
	declare(anon, "dan@uplance.test", "")
	billing.ProcessDeclarations(e.App)
	billing.Advance(e.App, 31*24*time.Hour)
	billing.ProcessDeclarations(e.App)
	_ = e.App.Store.Reader().QueryRowContext(ctx, `SELECT outcome FROM billing_declarations WHERE user_id = ? ORDER BY id DESC LIMIT 1`, dan.ID).Scan(&outcome)
	if e.f.subs[dsub].Status != "active" || !strings.HasPrefix(outcome, "not confirmed") {
		t.Errorf("unconfirmed withdrawal: %s, outcome %q", e.f.subs[dsub].Status, outcome)
	}
	// Admin "Widerruf erfassen" (received by e-mail): within the period only.
	root := e.Admin("root@uplance.test", pw)
	_ = root
	rc := e.Login("root@uplance.test", pw)
	var errOut apptest.APIError
	if code := rc.Do(http.MethodPost, "/api/admin/users/"+itoa(cy.ID)+"/billing/withdraw", map[string]string{}, nil, &errOut); code != http.StatusConflict ||
		errOut.Error.Code != "withdrawal_period_over" {
		t.Errorf("late admin withdrawal = %d %s", code, errOut.Error.Code)
	}
	received := time.Now().Add(2 * 24 * time.Hour).In(time.Local).Format("2006-01-02")
	if code := rc.Do(http.MethodPost, "/api/admin/users/"+itoa(cy.ID)+"/billing/withdraw", map[string]string{"receivedAt": received, "note": "per E-Mail"}, nil, &errOut); code != http.StatusOK {
		t.Errorf("admin withdrawal received in time = %d %s", code, errOut.Error.Code)
	}
	if e.f.subs[csub].Status != "canceled" {
		t.Errorf("admin withdrawal: %s", e.f.subs[csub].Status)
	}
}

// G (§ 312k BGB): the cancellation button, without signing in: the same
// answer for every account; the holder is asked and may reject it; unless
// rejected it goes through after 7 days and the subscription ends at the
// period end; the receipts carry the declaration and time, the mailbox one
// also the end.
func TestCancellationButton(t *testing.T) {
	e := start(t)
	e.Admin("root@uplance.test", pw)
	_, _, sub := e.purchase(e.c, "business", prodBiz, "month", true)
	ann, _ := e.App.Store.UserByID(context.Background(), e.ann.ID)
	anon := e.Client()
	send := func(c *apptest.Client, body map[string]string) (int, map[string]any, apptest.APIError) {
		t.Helper()
		var out map[string]any
		var errOut apptest.APIError
		code := c.Do(http.MethodPost, "/api/billing/cancellation", body, &out, &errOut)
		return code, out, errOut
	}
	if code, _, errOut := send(anon, map[string]string{"kind": "extraordinary", "identity": "x@uplance.test"}); code != http.StatusUnprocessableEntity || errOut.Error.Fields["reason"] == "" {
		t.Errorf("extraordinary without a reason = %d", code)
	}
	_, a, _ := send(anon, map[string]string{"kind": "ordinary", "identity": "nobody@uplance.test", "lang": "de"})
	_, b, _ := send(anon, map[string]string{"kind": "ordinary", "identity": ann.AccountNumber, "confirmTo": "extern@example.org", "lang": "de"})
	if len(a) != len(b) || b["endDate"] != nil || !strings.Contains(b["declaration"].(string), "Ordentliche Kündigung") ||
		!strings.Contains(b["declaration"].(string), "zum nächstmöglichen Zeitpunkt") {
		t.Fatalf("answers %v / %v", a, b)
	}
	billing.ProcessDeclarations(e.App)
	if e.f.subs[sub].CancelAtPeriodEnd {
		t.Fatalf("someone else's cancellation acted at once: %+v", e.f.subs[sub])
	}
	box := e.out.to("ann@uplance.test", "Eingangsbestätigung Ihrer Kündigung")
	if len(box) != 1 || !strings.Contains(box[0].Body, "innerhalb von 7 Tagen") {
		t.Errorf("mailbox notice %+v", box)
	}
	ext := e.out.to("extern@example.org", "Eingangsbestätigung")
	if len(ext) != 1 || strings.Contains(ext[0].Body, "endet am") || !strings.Contains(ext[0].Body, "Dieses Formular kann jeder nutzen") {
		t.Errorf("extra receipt %+v", ext)
	}
	// The holder rejects it: nothing happens, not even after 7 days.
	var open struct {
		Declarations []struct{ Reference string }
	}
	e.c.Get("/api/billing", &open)
	if len(open.Declarations) != 1 {
		t.Fatalf("open declarations %+v", open)
	}
	var decideErr apptest.APIError
	if code := e.c.Do(http.MethodPost, "/api/billing/declarations/reject", map[string]string{"reference": open.Declarations[0].Reference}, nil, &decideErr); code != http.StatusOK {
		t.Fatalf("reject = %d", code)
	}
	billing.Advance(e.App, 8*24*time.Hour)
	billing.ProcessDeclarations(e.App)
	if e.f.subs[sub].CancelAtPeriodEnd || e.audits("billing.declaration_rejected") != 1 {
		t.Fatalf("a rejected cancellation acted: %+v", e.f.subs[sub])
	}
	// Another one, not rejected: it goes through after 7 days.
	send(anon, map[string]string{"kind": "ordinary", "identity": "ann@uplance.test", "lang": "de"})
	billing.ProcessDeclarations(e.App)
	if e.f.subs[sub].CancelAtPeriodEnd {
		t.Fatal("acted before the 7 days")
	}
	billing.Advance(e.App, 8*24*time.Hour)
	billing.ProcessDeclarations(e.App)
	if !e.f.subs[sub].CancelAtPeriodEnd || e.f.subs[sub].Status != "active" || e.tier(e.ann).Name != "business" {
		t.Errorf("after the cancellation: %+v, tier %s", e.f.subs[sub], e.tier(e.ann).Name)
	}
	box = e.out.to("ann@uplance.test", "Eingangsbestätigung Ihrer Kündigung")
	if len(box) != 3 || !strings.Contains(box[2].Body, "Der Vertrag endet am") || !strings.Contains(box[2].Body, "Nicht von Ihnen?") {
		t.Errorf("mailbox receipt %+v", box)
	}
	// Signed in: the end date in the answer; extraordinary goes to the admins.
	e.do(http.MethodPost, "/api/billing/resume", map[string]string{}, nil)
	_, me, _ := send(e.c, map[string]string{"kind": "extraordinary", "reason": "Dienst nicht erreichbar", "identity": "ann@uplance.test"})
	if me["endDate"] == nil {
		t.Errorf("signed-in answer %v", me)
	}
	deadline := time.Now().Add(5 * time.Second)
	for e.count(`SELECT count(*) FROM notify_alerts WHERE kind = 'billing.attention' AND body LIKE '%extraordinary cancellation%'`) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no admin alert about the extraordinary cancellation")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Rate limit per client.
	limited := false
	for range 6 {
		if code, _, _ := send(anon, map[string]string{"identity": "nobody@uplance.test"}); code == http.StatusTooManyRequests {
			limited = true
		}
	}
	if !limited {
		t.Error("no rate limit on the cancellation form")
	}
	if n := e.count(`SELECT count(*) FROM billing_declarations WHERE kind = 'cancellation'`); n < 3 {
		t.Errorf("declarations %d", n)
	}
	_ = store.UserActive
}

func itoa(v int64) string { return strconv.FormatInt(v, 10) }
