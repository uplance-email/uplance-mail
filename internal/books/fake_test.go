package books_test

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

// fakeStripe answers the read calls books makes, from in-memory objects.
// Charges carry personal data (billing details, a description) so the
// tests can check none of it reaches the report.
type fakeStripe struct {
	t   *testing.T
	srv *httptest.Server

	mu        sync.Mutex
	txns      []map[string]any
	charges   map[string]map[string]any
	pis       map[string]map[string]any
	refunds   map[string]map[string]any
	disputes  map[string]map[string]any
	invoices  map[string]map[string]any
	invPays   map[string]string // payment intent → invoice
	sessions  map[string]map[string]any
	sessOfPI  map[string]string           // payment intent → session
	lineItems map[string][]map[string]any // session → line items
	products  map[string]map[string]any
	failPaths map[string]int
	calls     []string
	keys      map[string]bool // API keys seen
	seq       int
}

const pageSize = 3 // small pages: the client must paginate

func newFakeStripe(t *testing.T) *fakeStripe {
	f := &fakeStripe{t: t, charges: map[string]map[string]any{}, pis: map[string]map[string]any{}, refunds: map[string]map[string]any{},
		disputes: map[string]map[string]any{}, invoices: map[string]map[string]any{}, invPays: map[string]string{},
		sessions: map[string]map[string]any{}, sessOfPI: map[string]string{}, lineItems: map[string][]map[string]any{},
		products: map[string]map[string]any{}, failPaths: map[string]int{}, keys: map[string]bool{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeStripe) next(prefix string) string {
	f.seq++
	return fmt.Sprintf("%s_%d", prefix, f.seq)
}

func (f *fakeStripe) product(id, name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.products[id] = map[string]any{"id": id, "object": "product", "name": name}
}

// txn adds a balance transaction.
func (f *fakeStripe) txn(typ, source string, at time.Time, amount, fee int64, extra map[string]any) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := f.next("txn")
	m := map[string]any{"id": id, "object": "balance_transaction", "type": typ, "source": nilIfEmpty(source), "created": at.Unix(),
		"amount": amount, "fee": fee, "net": amount - fee, "currency": "eur", "available_on": at.Add(48 * time.Hour).Unix(),
		"status": "available", "reporting_category": "", "description": "Order for Max Mustermann <max@example.test>"}
	for k, v := range extra {
		m[k] = v
	}
	f.txns = append(f.txns, m)
	return id
}

// charge adds a charge (with a payment intent unless pi is "").
func (f *fakeStripe) charge(id, pi string, piMeta map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.charges[id] = map[string]any{"id": id, "object": "charge", "payment_intent": nilIfEmpty(pi), "description": "Private note of Max Mustermann",
		"billing_details": map[string]any{"name": "Max Mustermann", "email": "max@example.test", "address": map[string]any{"line1": "Geheimweg 1"}}}
	if pi != "" {
		f.pis[pi] = map[string]any{"id": pi, "object": "payment_intent", "metadata": piMeta, "description": "Max Mustermann"}
	}
}

// invoice: the payment intent paid invoice id (number, product of its line).
func (f *fakeStripe) invoice(pi, id, number, product string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.invPays[pi] = id
	f.invoices[id] = map[string]any{"id": id, "object": "invoice", "number": number, "customer_name": "Max Mustermann",
		"lines": map[string]any{"object": "list", "has_more": false, "data": []any{map[string]any{"id": "il_" + id, "object": "line_item",
			"pricing": map[string]any{"type": "price_details", "price_details": map[string]any{"product": product, "price": "price_" + product}}}}}}
}

// session: a one-off Checkout Session of the payment intent with one line.
func (f *fakeStripe) session(pi, product string, meta map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := f.next("cs")
	f.sessOfPI[pi] = id
	f.sessions[id] = map[string]any{"id": id, "object": "checkout.session", "payment_intent": pi, "metadata": meta,
		"customer_details": map[string]any{"email": "max@example.test", "name": "Max Mustermann"}}
	f.lineItems[id] = []map[string]any{{"id": "li_" + id, "object": "item", "description": "x",
		"price": map[string]any{"id": "price_" + product, "object": "price", "product": product}}}
}

func (f *fakeStripe) refund(id, charge string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refunds[id] = map[string]any{"id": id, "object": "refund", "charge": charge}
}

func (f *fakeStripe) dispute(id, charge string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.disputes[id] = map[string]any{"id": id, "object": "dispute", "charge": charge}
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

func (f *fakeStripe) callCount(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func (f *fakeStripe) serve(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f.mu.Lock()
	defer f.mu.Unlock()
	route := r.Method + " " + r.URL.Path
	f.calls = append(f.calls, route)
	f.keys[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")] = true
	if r.Method != http.MethodGet {
		writeErr(w, 405, "invalid_request_error", "", "books only reads: "+route)
		return
	}
	for p, st := range f.failPaths {
		if strings.HasPrefix(r.URL.Path, p) {
			writeErr(w, st, "api_error", "", "fake outage")
			return
		}
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	get := func(m map[string]map[string]any, id string) {
		if o, ok := m[id]; ok {
			writeJSON(w, o)
			return
		}
		writeErr(w, 404, "invalid_request_error", "resource_missing", "No such object: "+id)
	}
	switch {
	case r.URL.Path == "/v1/balance_transactions":
		gte, _ := strconv.ParseInt(r.Form.Get("created[gte]"), 10, 64)
		lt, _ := strconv.ParseInt(r.Form.Get("created[lt]"), 10, 64)
		var all []map[string]any
		for _, t := range f.txns {
			c := t["created"].(int64)
			if c >= gte && c < lt {
				all = append(all, t)
			}
		}
		sort.SliceStable(all, func(i, j int) bool { return all[i]["created"].(int64) > all[j]["created"].(int64) })
		if after := r.Form.Get("starting_after"); after != "" {
			for i, t := range all {
				if t["id"] == after {
					all = all[i+1:]
					break
				}
			}
		}
		more := len(all) > pageSize
		if more {
			all = all[:pageSize]
		}
		data := []any{}
		for _, t := range all {
			data = append(data, t)
		}
		writeJSON(w, map[string]any{"object": "list", "url": r.URL.Path, "has_more": more, "data": data})
	case len(parts) == 3 && parts[1] == "charges":
		c, ok := f.charges[parts[2]]
		if !ok {
			get(f.charges, parts[2])
			return
		}
		out := map[string]any{}
		for k, v := range c {
			out[k] = v
		}
		if pi, _ := c["payment_intent"].(string); pi != "" && contains(formList(r.Form, "expand"), "payment_intent") {
			out["payment_intent"] = f.pis[pi]
		}
		writeJSON(w, out)
	case len(parts) == 3 && parts[1] == "refunds":
		get(f.refunds, parts[2])
	case len(parts) == 3 && parts[1] == "disputes":
		get(f.disputes, parts[2])
	case len(parts) == 3 && parts[1] == "invoices":
		get(f.invoices, parts[2])
	case len(parts) == 3 && parts[1] == "products":
		get(f.products, parts[2])
	case r.URL.Path == "/v1/invoice_payments":
		data := []any{}
		if inv, ok := f.invPays[r.Form.Get("payment[payment_intent]")]; ok && r.Form.Get("payment[type]") == "payment_intent" {
			data = append(data, map[string]any{"id": "inpay_" + inv, "object": "invoice_payment", "invoice": inv})
		}
		writeJSON(w, map[string]any{"object": "list", "url": r.URL.Path, "has_more": false, "data": data})
	case r.URL.Path == "/v1/checkout/sessions":
		data := []any{}
		if id, ok := f.sessOfPI[r.Form.Get("payment_intent")]; ok {
			data = append(data, f.sessions[id])
		}
		writeJSON(w, map[string]any{"object": "list", "url": r.URL.Path, "has_more": false, "data": data})
	case len(parts) == 5 && parts[1] == "checkout" && parts[2] == "sessions" && parts[4] == "line_items":
		data := []any{}
		for _, li := range f.lineItems[parts[3]] {
			data = append(data, li)
		}
		writeJSON(w, map[string]any{"object": "list", "url": r.URL.Path, "has_more": false, "data": data})
	default:
		writeErr(w, 404, "invalid_request_error", "", "Unrecognized request URL ("+route+")")
	}
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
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

func writeErr(w http.ResponseWriter, status int, typ, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	e := map[string]any{"type": typ, "message": msg}
	if code != "" {
		e["code"] = code
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"error": e})
}
