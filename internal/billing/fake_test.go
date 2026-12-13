package billing_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeStripe answers as api.stripe.com would, for the calls billing makes,
// from an in-memory state the tests set up and change.
type fakeStripe struct {
	t   *testing.T
	srv *httptest.Server

	mu        sync.Mutex
	products  map[string]map[string]any // id → product
	prices    []map[string]any
	sessions  map[string]*fakeSession
	subs      map[string]*fakeSub
	charges   map[string]map[string]any
	invoices  map[string]map[string]any // invoice id → invoice
	invPays   map[string]string         // payment intent → invoice id
	customers map[string]*fakeCustomer
	pms       map[string]map[string]any // payment methods
	schedules map[string]*fakeSchedule
	// failUpgrade: an upgrade's invoice is not paid (pending_if_incomplete
	// keeps the old price and sets pending_update).
	failUpgrade   bool
	refunds       []string // payment intents refunded
	refundAmounts []string // their amounts ("" = all)
	calls         []fakeCall
	balance       []fakeBalance    // customer balance transactions
	applied       map[string]int64 // customer → balance Stripe set off against invoices (positive = credit used)
	failPaths     map[string]int   // path prefix → status to answer (until removed)
	seq           int
}

type fakeBalance struct {
	ID, Customer, Currency, Key string
	Amount                      int64
}

// addInvoice adds a paid subscription invoice (and its payment intent).
func (f *fakeStripe) addInvoice(id, customer, sub string, amount int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seq++
	f.invoices[id] = map[string]any{"id": id, "object": "invoice", "customer": customer, "status": "paid", "amount_paid": amount,
		"currency": "eur", "created": time.Now().Unix() + int64(f.seq), "subscription": sub, "x_pi": "pi_" + id,
		"parent": map[string]any{"type": "subscription_details", "subscription_details": map[string]any{"subscription": sub}}}
	f.invPays["pi_"+id] = id
}

type fakeCall struct {
	Method, Path string
	Form         url.Values
	Key          string
}

type fakeSession struct {
	ID, URL, Mode, ClientRef, Customer, Subscription, Status, PaymentStatus string
	SetupPM                                                                 string // setup mode: the payment method saved
	PaymentIntent                                                           string // payment mode: set when paid
	Form                                                                    url.Values
}

type fakeSub struct {
	ID, Customer, Status, Product, Price, Interval string
	PeriodEnd, CancelAt                            int64
	CancelAtPeriodEnd                              bool
	Created                                        int64
	Schedule, DefaultPM, LatestInvoice             string
	PendingUpdate                                  bool
}

type fakeCustomer struct {
	ID, Name, BusinessName, Email, DefaultPM string
	Address                                  map[string]any
	TaxIDs                                   []map[string]any
}

type fakeSchedule struct {
	ID, Sub, Status string
	Phases          []fakePhase
}

type fakePhase struct {
	Price      string
	Start, End int64
}

func newFakeStripe(t *testing.T) *fakeStripe {
	f := &fakeStripe{t: t, products: map[string]map[string]any{}, sessions: map[string]*fakeSession{}, subs: map[string]*fakeSub{},
		charges: map[string]map[string]any{}, invoices: map[string]map[string]any{}, invPays: map[string]string{}, failPaths: map[string]int{},
		customers: map[string]*fakeCustomer{}, pms: map[string]map[string]any{}, schedules: map[string]*fakeSchedule{}, applied: map[string]int64{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeStripe) next(prefix string) string {
	f.seq++
	return fmt.Sprintf("%s_test_%d", prefix, f.seq)
}

// addPrice adds an active recurring price.
func (f *fakeStripe) addPrice(product, interval string, amount int64, lookupKey string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := f.next("price")
	f.prices = append(f.prices, map[string]any{"id": id, "object": "price", "active": true, "currency": "eur", "unit_amount": amount,
		"product": product, "type": "recurring", "lookup_key": nilIfEmpty(lookupKey), "created": time.Now().Unix() + int64(f.seq),
		"recurring": map[string]any{"interval": interval, "interval_count": 1}})
	return id
}

func (f *fakeStripe) price(id string) map[string]any {
	for _, p := range f.prices {
		if p["id"] == id {
			return p
		}
	}
	return nil
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// complete finishes a checkout session as the customer would: a customer
// (new unless the session named one) and a subscription in status.
func (f *fakeStripe) complete(sessionID, paymentStatus, subStatus, product, interval string) (customer, sub string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.sessions[sessionID]
	if s == nil {
		f.t.Fatalf("fake stripe: no session %s", sessionID)
	}
	if s.Customer == "" {
		s.Customer = f.next("cus")
	}
	if f.customers[s.Customer] == nil {
		f.customers[s.Customer] = &fakeCustomer{ID: s.Customer, Name: "Test GmbH", Email: "billing@example.test",
			Address: map[string]any{"line1": "Str. 1", "postal_code": "10115", "city": "Berlin", "country": "DE"}}
	}
	sub = f.next("sub")
	f.subs[sub] = &fakeSub{ID: sub, Customer: s.Customer, Status: subStatus, Product: product, Price: s.Form.Get("line_items[0][price]"),
		Interval: interval, PeriodEnd: time.Now().Add(30 * 24 * time.Hour).Unix(), Created: time.Now().Unix() + int64(f.seq)}
	s.Subscription, s.Status, s.PaymentStatus = sub, "complete", paymentStatus
	return s.Customer, sub
}

// completePayment finishes a payment-mode session (a support payment): a
// payment intent, no customer unless the session named one.
func (f *fakeStripe) completePayment(sessionID, paymentStatus string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.sessions[sessionID]
	if s == nil {
		f.t.Fatalf("fake stripe: no session %s", sessionID)
	}
	s.PaymentIntent, s.Status, s.PaymentStatus = "pi_"+s.ID, "complete", paymentStatus
	return s.PaymentIntent
}

// completeSetup finishes a setup-mode session with a new card.
func (f *fakeStripe) completeSetup(sessionID, brand, last4 string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.sessions[sessionID]
	pm := f.next("pm")
	f.pms[pm] = map[string]any{"id": pm, "object": "payment_method", "type": "card",
		"card": map[string]any{"brand": brand, "last4": last4, "exp_month": 12, "exp_year": 2030}}
	s.SetupPM, s.Status, s.PaymentStatus = pm, "complete", "no_payment_required"
	return pm
}

func (f *fakeStripe) setSub(id string, change func(*fakeSub)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(f.subs[id])
}

func (f *fakeStripe) setSession(id string, change func(*fakeSession)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(f.sessions[id])
}

func (f *fakeStripe) lastSession() *fakeSession {
	f.mu.Lock()
	defer f.mu.Unlock()
	var last *fakeSession
	for _, s := range f.sessions {
		if last == nil || seqOf(s.ID) > seqOf(last.ID) {
			last = s
		}
	}
	return last
}

func seqOf(id string) int {
	var n int
	fmt.Sscanf(id[strings.LastIndex(id, "_")+1:], "%d", &n)
	return n
}

// count is the number of calls whose "METHOD path" starts with prefix.
func (f *fakeStripe) count(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c.Method+" "+c.Path, prefix) {
			n++
		}
	}
	return n
}

func (f *fakeStripe) callsTo(prefix string) []fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []fakeCall
	for _, c := range f.calls {
		if strings.HasPrefix(c.Method+" "+c.Path, prefix) {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeStripe) fail(prefix string, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if status == 0 {
		delete(f.failPaths, prefix)
	} else {
		f.failPaths[prefix] = status
	}
}

func (f *fakeStripe) serve(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm() // query string and form body
	f.mu.Lock()
	defer f.mu.Unlock()
	key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	f.calls = append(f.calls, fakeCall{Method: r.Method, Path: r.URL.Path, Form: r.Form, Key: key})
	for p, st := range f.failPaths {
		if strings.HasPrefix(r.Method+" "+r.URL.Path, p) {
			writeErr(w, st, "api_error", "", "Something went wrong.")
			return
		}
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	route := r.Method + " " + strings.Join(parts, "/")
	expand := formList(r.Form, "expand")
	switch {
	case route == "GET v1/prices":
		var out []any
		lks := formList(r.Form, "lookup_keys")
		for _, p := range f.prices {
			if r.Form.Get("product") != "" && p["product"] != r.Form.Get("product") {
				continue
			}
			if r.Form.Get("active") == "true" && p["active"] != true {
				continue
			}
			if len(lks) > 0 && !contains(lks, fmt.Sprint(p["lookup_key"])) {
				continue
			}
			cp := map[string]any{}
			for k, v := range p {
				cp[k] = v
			}
			if contains(expand, "data.product") {
				cp["product"] = f.products[fmt.Sprint(p["product"])]
			}
			out = append(out, cp)
		}
		writeList(w, "/v1/prices", out)
	case route == "POST v1/prices":
		id := f.next("price")
		amount := int64(0)
		fmt.Sscanf(r.Form.Get("unit_amount"), "%d", &amount)
		lk := r.Form.Get("lookup_key")
		if r.Form.Get("transfer_lookup_key") == "true" {
			for _, p := range f.prices {
				if p["lookup_key"] == lk {
					p["lookup_key"] = nil
				}
			}
		}
		p := map[string]any{"id": id, "object": "price", "active": true, "currency": r.Form.Get("currency"), "unit_amount": amount,
			"product": r.Form.Get("product"), "type": "recurring", "lookup_key": nilIfEmpty(lk), "created": time.Now().Unix() + int64(f.seq),
			"tax_behavior": nilIfEmpty(r.Form.Get("tax_behavior")), "recurring": map[string]any{"interval": r.Form.Get("recurring[interval]"), "interval_count": 1}}
		f.prices = append(f.prices, p)
		writeJSON(w, p)
	case len(parts) == 3 && r.Method == http.MethodGet && parts[1] == "products":
		p, ok := f.products[parts[2]]
		if !ok {
			writeErr(w, 404, "invalid_request_error", "resource_missing", "No such product: '"+parts[2]+"'")
			return
		}
		writeJSON(w, p)
	case route == "POST v1/products":
		id := r.Form.Get("id")
		if id == "" {
			id = f.next("prod")
		}
		p := map[string]any{"id": id, "object": "product", "active": true, "name": r.Form.Get("name")}
		f.products[id] = p
		writeJSON(w, p)
	case len(parts) == 3 && r.Method == http.MethodPost && parts[1] == "products":
		p := f.products[parts[2]]
		if r.Form.Get("active") == "true" {
			p["active"] = true
		}
		writeJSON(w, p)
	case route == "POST v1/checkout/sessions":
		id := f.next("cs")
		s := &fakeSession{ID: id, URL: "https://checkout.stripe.com/c/pay/" + id, Mode: r.Form.Get("mode"), ClientRef: r.Form.Get("client_reference_id"),
			Customer: r.Form.Get("customer"), Status: "open", PaymentStatus: "unpaid", Form: r.Form}
		f.sessions[id] = s
		writeJSON(w, f.sessionJSON(s, nil))
	case route == "GET v1/checkout/sessions":
		var out []any
		for _, s := range f.sessions {
			if c := r.Form.Get("customer"); c != "" && s.Customer != c {
				continue
			}
			out = append(out, f.sessionJSON(s, nil))
		}
		writeList(w, "/v1/checkout/sessions", out)
	case len(parts) == 4 && r.Method == http.MethodGet && parts[1] == "checkout":
		s, ok := f.sessions[parts[3]]
		if !ok {
			writeErr(w, 404, "invalid_request_error", "resource_missing", "No such checkout.session")
			return
		}
		writeJSON(w, f.sessionJSON(s, expand))
	case len(parts) == 5 && r.Method == http.MethodPost && parts[4] == "expire":
		s, ok := f.sessions[parts[3]]
		if !ok {
			writeErr(w, 404, "invalid_request_error", "resource_missing", "No such checkout.session")
			return
		}
		s.Status = "expired"
		writeJSON(w, f.sessionJSON(s, nil))
	case route == "POST v1/billing_portal/sessions":
		id := f.next("bps")
		writeJSON(w, map[string]any{"id": id, "object": "billing_portal.session", "customer": r.Form.Get("customer"),
			"return_url": r.Form.Get("return_url"), "url": "https://billing.stripe.com/p/session/" + id})
	case route == "GET v1/subscriptions":
		var subs []*fakeSub
		for _, s := range f.subs {
			if s.Customer == r.Form.Get("customer") {
				subs = append(subs, s)
			}
		}
		sort.Slice(subs, func(i, j int) bool { return subs[i].Created > subs[j].Created })
		out := []any{}
		for _, s := range subs {
			out = append(out, f.subJSON(s, nil))
		}
		writeList(w, "/v1/subscriptions", out)
	case len(parts) == 3 && parts[1] == "subscriptions":
		s, ok := f.subs[parts[2]]
		if !ok {
			writeErr(w, 404, "invalid_request_error", "resource_missing", "No such subscription")
			return
		}
		switch r.Method {
		case http.MethodDelete:
			s.Status = "canceled"
		case http.MethodPost:
			if s.Schedule != "" && r.Form.Get("cancel_at_period_end") != "" {
				writeErr(w, 400, "invalid_request_error", "", "The subscription is managed by the subscription schedule.")
				return
			}
			if v := r.Form.Get("cancel_at_period_end"); v != "" {
				s.CancelAtPeriodEnd = v == "true"
			}
			if v := r.Form.Get("default_payment_method"); v != "" {
				s.DefaultPM = v
			}
			if p := r.Form.Get("items[0][price]"); p != "" {
				if f.failUpgrade && r.Form.Get("payment_behavior") == "pending_if_incomplete" {
					s.PendingUpdate = true
				} else if pr := f.price(p); pr != nil {
					s.Price, s.Product = p, fmt.Sprint(pr["product"])
					s.Interval = pr["recurring"].(map[string]any)["interval"].(string)
				}
			}
		}
		writeJSON(w, f.subJSON(s, expand))
	case route == "POST v1/subscription_schedules":
		s := f.subs[r.Form.Get("from_subscription")]
		if s == nil {
			writeErr(w, 404, "invalid_request_error", "resource_missing", "No such subscription")
			return
		}
		id := f.next("sub_sched")
		f.schedules[id] = &fakeSchedule{ID: id, Sub: s.ID, Status: "active",
			Phases: []fakePhase{{Price: s.Price, Start: time.Now().Add(-24 * time.Hour).Unix(), End: s.PeriodEnd}}}
		s.Schedule = id
		writeJSON(w, f.scheduleJSON(f.schedules[id], false))
	case len(parts) == 3 && parts[1] == "subscription_schedules":
		sch, ok := f.schedules[parts[2]]
		if !ok {
			writeErr(w, 404, "invalid_request_error", "resource_missing", "No such subscription schedule")
			return
		}
		if r.Method == http.MethodPost {
			var phases []fakePhase
			for i := 0; ; i++ {
				p := r.Form.Get(fmt.Sprintf("phases[%d][items][0][price]", i))
				if p == "" {
					break
				}
				ph := fakePhase{Price: p}
				ph.Start, _ = strconv.ParseInt(r.Form.Get(fmt.Sprintf("phases[%d][start_date]", i)), 10, 64)
				ph.End, _ = strconv.ParseInt(r.Form.Get(fmt.Sprintf("phases[%d][end_date]", i)), 10, 64)
				if ph.Start == 0 && i > 0 {
					ph.Start = phases[i-1].End
				}
				phases = append(phases, ph)
			}
			sch.Phases = phases
		}
		writeJSON(w, f.scheduleJSON(sch, contains(expand, "phases.items.price")))
	case len(parts) == 4 && r.Method == http.MethodPost && parts[1] == "subscription_schedules" && parts[3] == "release":
		sch, ok := f.schedules[parts[2]]
		if !ok {
			writeErr(w, 404, "invalid_request_error", "resource_missing", "No such subscription schedule")
			return
		}
		sch.Status = "released"
		if s := f.subs[sch.Sub]; s != nil {
			s.Schedule = ""
		}
		writeJSON(w, f.scheduleJSON(sch, false))
	case route == "POST v1/invoices/create_preview":
		writeJSON(w, map[string]any{"object": "invoice", "customer": r.Form.Get("customer"), "amount_due": 1234, "currency": "eur",
			"total": 1234, "status": "draft"})
	case route == "GET v1/invoices":
		out := []any{}
		for _, inv := range f.invoices {
			if inv["customer"] == r.Form.Get("customer") && (r.Form.Get("subscription") == "" || inv["subscription"] == r.Form.Get("subscription")) &&
				(r.Form.Get("status") == "" || inv["status"] == r.Form.Get("status")) {
				out = append(out, inv)
			}
		}
		writeList(w, "/v1/invoices", out)
	case len(parts) == 3 && r.Method == http.MethodGet && parts[1] == "invoices":
		inv, ok := f.invoices[parts[2]]
		if !ok {
			writeErr(w, 404, "invalid_request_error", "resource_missing", "No such invoice")
			return
		}
		writeJSON(w, inv)
	case len(parts) == 3 && parts[1] == "customers":
		c, ok := f.customers[parts[2]]
		if !ok {
			writeErr(w, 404, "invalid_request_error", "resource_missing", "No such customer")
			return
		}
		if r.Method == http.MethodPost {
			if v, ok := r.Form["name"]; ok {
				c.Name = v[0]
			}
			if v, ok := r.Form["business_name"]; ok {
				c.BusinessName = v[0]
			}
			if v, ok := r.Form["email"]; ok {
				c.Email = v[0]
			}
			if country := r.Form.Get("address[country]"); country == "XX" {
				writeErr(w, 400, "invalid_request_error", "", "Invalid country.")
				return
			}
			if _, ok := r.Form["address[line1]"]; ok {
				c.Address = map[string]any{"line1": r.Form.Get("address[line1]"), "line2": r.Form.Get("address[line2]"),
					"postal_code": r.Form.Get("address[postal_code]"), "city": r.Form.Get("address[city]"), "state": r.Form.Get("address[state]"),
					"country": r.Form.Get("address[country]")}
			}
			if v := r.Form.Get("invoice_settings[default_payment_method]"); v != "" {
				c.DefaultPM = v
			}
		}
		writeJSON(w, f.customerJSON(c, expand))
	case len(parts) == 4 && r.Method == http.MethodGet && parts[1] == "customers" && parts[3] == "balance_transactions":
		// Newest first; credit set off against invoices (applied) is the
		// newest.
		var data []any
		if n := f.applied[parts[2]]; n != 0 {
			data = append(data, map[string]any{"id": "cbtxn_applied", "object": "customer_balance_transaction",
				"customer": parts[2], "amount": n, "type": "applied_to_invoice"})
		}
		for i := len(f.balance) - 1; i >= 0; i-- {
			if b := f.balance[i]; b.Customer == parts[2] {
				data = append(data, map[string]any{"id": b.ID, "object": "customer_balance_transaction", "customer": b.Customer,
					"amount": b.Amount, "currency": b.Currency})
			}
		}
		writeList(w, r.URL.Path, data)
	case len(parts) == 4 && r.Method == http.MethodPost && parts[1] == "customers" && parts[3] == "balance_transactions":
		amount, _ := strconv.ParseInt(r.Form.Get("amount"), 10, 64)
		id := f.next("cbtxn")
		f.balance = append(f.balance, fakeBalance{ID: id, Customer: parts[2], Amount: amount, Currency: r.Form.Get("currency"),
			Key: r.Header.Get("Idempotency-Key")})
		writeJSON(w, map[string]any{"id": id, "object": "customer_balance_transaction", "customer": parts[2], "amount": amount,
			"currency": r.Form.Get("currency"), "description": r.Form.Get("description")})
	case len(parts) == 4 && parts[1] == "customers" && parts[3] == "tax_ids":
		c, ok := f.customers[parts[2]]
		if !ok {
			writeErr(w, 404, "invalid_request_error", "resource_missing", "No such customer")
			return
		}
		if r.Method == http.MethodGet {
			out := []any{}
			for _, t := range c.TaxIDs {
				out = append(out, t)
			}
			writeList(w, r.URL.Path, out)
			return
		}
		if !strings.HasPrefix(r.Form.Get("value"), "DE") {
			writeErr(w, 400, "invalid_request_error", "tax_id_invalid", "Invalid value for eu_vat.")
			return
		}
		t := map[string]any{"id": f.next("txi"), "object": "tax_id", "type": r.Form.Get("type"), "value": r.Form.Get("value")}
		c.TaxIDs = append(c.TaxIDs, t)
		writeJSON(w, t)
	case len(parts) == 5 && r.Method == http.MethodDelete && parts[1] == "customers" && parts[3] == "tax_ids":
		c := f.customers[parts[2]]
		var keep []map[string]any
		for _, t := range c.TaxIDs {
			if t["id"] != parts[4] {
				keep = append(keep, t)
			}
		}
		c.TaxIDs = keep
		writeJSON(w, map[string]any{"id": parts[4], "object": "tax_id", "deleted": true})
	case len(parts) == 3 && r.Method == http.MethodGet && parts[1] == "charges":
		c, ok := f.charges[parts[2]]
		if !ok {
			writeErr(w, 404, "invalid_request_error", "resource_missing", "No such charge")
			return
		}
		writeJSON(w, c)
	case route == "GET v1/charges":
		out := []any{}
		for _, c := range f.charges {
			if pi := r.Form.Get("payment_intent"); pi == "" || c["payment_intent"] == pi {
				out = append(out, c)
			}
		}
		writeList(w, "/v1/charges", out)
	case route == "GET v1/invoice_payments":
		out := []any{}
		if inv, ok := f.invPays[r.Form.Get("payment[payment_intent]")]; ok && r.Form.Get("payment[type]") == "payment_intent" {
			out = append(out, map[string]any{"id": "inpay_" + inv, "object": "invoice_payment", "invoice": inv})
		}
		if id := r.Form.Get("invoice"); id != "" {
			if inv, ok := f.invoices[id]; ok && inv["x_pi"] != nil {
				out = append(out, map[string]any{"id": "inpay_" + id, "object": "invoice_payment", "invoice": id, "status": "paid",
					"amount_paid": inv["amount_paid"], "payment": map[string]any{"type": "payment_intent", "payment_intent": inv["x_pi"]}})
			}
		}
		writeList(w, "/v1/invoice_payments", out)
	case route == "POST v1/refunds":
		f.refunds = append(f.refunds, r.Form.Get("payment_intent"))
		f.refundAmounts = append(f.refundAmounts, r.Form.Get("amount"))
		writeJSON(w, map[string]any{"id": f.next("re"), "object": "refund", "payment_intent": r.Form.Get("payment_intent"), "status": "succeeded"})
	default:
		writeErr(w, 404, "invalid_request_error", "", "Unrecognized request URL ("+r.Method+" "+r.URL.Path+")")
	}
}

func (f *fakeStripe) sessionJSON(s *fakeSession, expand []string) map[string]any {
	out := map[string]any{"id": s.ID, "object": "checkout.session", "url": s.URL, "mode": s.Mode, "client_reference_id": nilIfEmpty(s.ClientRef),
		"customer": nilIfEmpty(s.Customer), "subscription": nilIfEmpty(s.Subscription), "status": s.Status, "payment_status": s.PaymentStatus,
		"livemode": false, "client_secret": s.ID + "_secret_fake", "ui_mode": s.Form.Get("ui_mode"),
		"integration_identifier": s.Form.Get("integration_identifier"), "created": time.Now().Unix(),
		"payment_link": nilIfEmpty(s.Form.Get("payment_link"))}
	if s.Mode == "payment" {
		amount, _ := strconv.ParseInt(s.Form.Get("line_items[0][price_data][unit_amount]"), 10, 64)
		out["amount_total"], out["currency"] = amount, s.Form.Get("line_items[0][price_data][currency]")
		out["payment_intent"] = nilIfEmpty(s.PaymentIntent)
	}
	if p := s.Form.Get("metadata[purpose]"); p != "" {
		out["metadata"] = map[string]any{"purpose": p}
	}
	if s.SetupPM != "" {
		si := "seti_" + s.ID
		if contains(expand, "setup_intent") {
			out["setup_intent"] = map[string]any{"id": si, "object": "setup_intent", "payment_method": s.SetupPM, "customer": s.Customer}
		} else {
			out["setup_intent"] = si
		}
	}
	return out
}

func (f *fakeStripe) subJSON(s *fakeSub, expand []string) map[string]any {
	amount, currency := int64(0), "eur"
	if pr := f.price(s.Price); pr != nil {
		amount = pr["unit_amount"].(int64)
	}
	out := map[string]any{"id": s.ID, "object": "subscription", "customer": s.Customer, "status": s.Status,
		"cancel_at_period_end": s.CancelAtPeriodEnd, "cancel_at": nilIfZero(s.CancelAt), "created": s.Created, "start_date": s.Created,
		"schedule": nilIfEmpty(s.Schedule), "default_payment_method": nilIfEmpty(s.DefaultPM),
		"items": map[string]any{"object": "list", "data": []any{map[string]any{"id": "si_" + s.ID, "object": "subscription_item",
			"current_period_end": s.PeriodEnd, "current_period_start": s.Created, "quantity": 1, "price": map[string]any{"id": s.Price, "object": "price", "product": s.Product,
				"unit_amount": amount, "currency": currency, "recurring": map[string]any{"interval": s.Interval, "interval_count": 1}}}}, "has_more": false}}
	if s.LatestInvoice != "" {
		out["latest_invoice"] = s.LatestInvoice
		if contains(expand, "latest_invoice") {
			out["latest_invoice"] = f.invoices[s.LatestInvoice]
		}
	}
	if s.PendingUpdate {
		out["pending_update"] = map[string]any{"expires_at": time.Now().Add(23 * time.Hour).Unix()}
	}
	if s.DefaultPM != "" && contains(expand, "default_payment_method") {
		out["default_payment_method"] = f.pms[s.DefaultPM]
	}
	return out
}

func (f *fakeStripe) scheduleJSON(sch *fakeSchedule, expandPrice bool) map[string]any {
	var phases []any
	for _, ph := range sch.Phases {
		var price any = ph.Price
		if expandPrice {
			price = f.price(ph.Price)
		}
		phases = append(phases, map[string]any{"start_date": ph.Start, "end_date": ph.End,
			"items": []any{map[string]any{"price": price, "quantity": 1}}})
	}
	return map[string]any{"id": sch.ID, "object": "subscription_schedule", "status": sch.Status, "subscription": sch.Sub, "phases": phases}
}

func (f *fakeStripe) customerJSON(c *fakeCustomer, expand []string) map[string]any {
	bal := f.applied[c.ID]
	for _, b := range f.balance {
		if b.Customer == c.ID {
			bal += b.Amount
		}
	}
	out := map[string]any{"id": c.ID, "object": "customer", "name": c.Name, "business_name": c.BusinessName, "email": c.Email,
		"address": c.Address, "invoice_settings": map[string]any{"default_payment_method": nilIfEmpty(c.DefaultPM)}, "balance": bal}
	if c.DefaultPM != "" && contains(expand, "invoice_settings.default_payment_method") {
		out["invoice_settings"] = map[string]any{"default_payment_method": f.pms[c.DefaultPM]}
	}
	if contains(expand, "tax_ids") {
		data := []any{}
		for _, t := range c.TaxIDs {
			data = append(data, t)
		}
		out["tax_ids"] = map[string]any{"object": "list", "data": data, "has_more": false}
	}
	return out
}

func nilIfZero(v int64) any {
	if v == 0 {
		return nil
	}
	return v
}

func formList(v url.Values, key string) []string {
	out := v[key+"[]"]
	for i := 0; ; i++ {
		x, ok := v[fmt.Sprintf("%s[%d]", key, i)]
		if !ok {
			break
		}
		out = append(out, x...)
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Request-Id", "req_fake")
	_ = json.NewEncoder(w).Encode(v)
}

func writeList(w http.ResponseWriter, path string, data []any) {
	if data == nil {
		data = []any{}
	}
	writeJSON(w, map[string]any{"object": "list", "url": path, "has_more": false, "data": data})
}

func writeErr(w http.ResponseWriter, status int, typ, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	e := map[string]any{"type": typ, "message": msg}
	if code != "" {
		e["code"] = code
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"error": e})
}
