package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stripe/stripe-go/v87"
)

func TestBillingSetupCatalogCLI(t *testing.T) {
	// A minimal Stripe: no products or prices yet; it records the keys used.
	var mu sync.Mutex
	var keys []string
	products := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		defer mu.Unlock()
		keys = append(keys, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/products/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/products/")
			if !products[id] {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"type": "invalid_request_error", "code": "resource_missing"}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "object": "product", "active": true})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/products":
			products[r.Form.Get("id")] = true
			_ = json.NewEncoder(w).Encode(map[string]any{"id": r.Form.Get("id"), "object": "product", "active": true})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/prices":
			_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": []any{}, "has_more": false})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/prices":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "price_" + r.Form.Get("lookup_key"), "object": "price"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	old := newCatalogClient
	newCatalogClient = func(key string) *stripe.Client {
		b := stripe.NewBackendsWithConfig(&stripe.BackendConfig{URL: stripe.String(srv.URL), MaxNetworkRetries: stripe.Int64(0),
			LeveledLogger: &stripe.LeveledLogger{Level: stripe.LevelNull}})
		return stripe.NewClient(key, stripe.WithBackends(b))
	}
	defer func() { newCatalogClient = old }()

	dir := t.TempDir()
	env := map[string]string{"UPLANCEMAIL_DATA_DIR": dir}
	cmd := func(wantCode int, args ...string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := run(context.Background(), args, strings.NewReader(""), &out, &errOut, func(k string) string { return env[k] }); code != wantCode {
			t.Fatalf("uplancemail %s: exit %d, want %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), code, wantCode, &out, &errOut)
		}
		return out.String() + errOut.String()
	}
	if out := cmd(1, "billing", "setup-catalog"); !strings.Contains(out, EnvStripeSetupKey) {
		t.Errorf("without a key: %s", out)
	}
	cmd(2, "billing", "setup-catalog", "extra")
	cmd(2, "billing")

	env["UPLANCEMAIL_STRIPE_API_KEY"] = "rk_test_serverKeyNotForSetup"
	env[EnvStripeSetupKey] = "rk_test_setupKeyForThisRunOnly"
	out := cmd(0, "billing", "setup-catalog")
	for _, want := range []string{"Stripe mode: test (sandbox)", "product uplance_business: created", "price uplance_business_pro_yearly: created", "product uplance_support: created",
		"UPLANCEMAIL_BILLING_PLANS='business=uplance_business;business_pro=uplance_business_pro'"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	for _, k := range keys {
		if k != "rk_test_setupKeyForThisRunOnly" {
			t.Errorf("used key %q, want the setup key", k)
		}
	}
	if strings.Contains(out, "rk_test_") {
		t.Errorf("the key is printed:\n%s", out)
	}
}
