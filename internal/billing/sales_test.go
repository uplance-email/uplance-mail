package billing_test

import (
	"net/http"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/billing"
)

// TestSalesContact: the custom plan contact on the public plans API and the
// admin settings (docs/BILLING.md, "Custom plans").
func TestSalesContact(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("uplance.test")
	env.User("ann@uplance.test", pw)
	env.Admin("root@uplance.test", pw)
	ann := env.Login("ann@uplance.test", pw)
	root := env.Login("root@uplance.test", pw)

	sales := func() billing.SalesDTO {
		t.Helper()
		var p struct {
			Enabled bool             `json:"enabled"`
			Sales   billing.SalesDTO `json:"sales"`
		}
		if code := env.Client().Get("/api/billing/plans", &p); code != http.StatusOK {
			t.Fatalf("plans: HTTP %d", code)
		}
		return p.Sales
	}
	// Unset: no booking page, support@ until a sales@ address exists.
	if s := sales(); s.BookingURL != "" || s.Email != "support@uplance.test" {
		t.Fatalf("default = %+v", s)
	}
	env.User("sales@uplance.test", pw)
	if s := sales(); s.Email != "sales@uplance.test" {
		t.Fatalf("with sales@ = %+v", s)
	}

	type settings struct {
		Sales struct {
			BookingURL string `json:"bookingUrl"`
			Email      string `json:"email"`
		} `json:"sales"`
		SalesEmailDefault string `json:"salesEmailDefault"`
	}
	put := func(c *apptest.Client, bookingURL, email string, want int) settings {
		t.Helper()
		var out settings
		var e apptest.APIError
		body := map[string]any{"sales": map[string]string{"bookingUrl": bookingURL, "email": email}}
		if code := c.Do(http.MethodPut, "/api/admin/settings", body, &out, &e); code != want {
			t.Fatalf("put %q %q: HTTP %d, want %d (%+v)", bookingURL, email, code, want, e)
		}
		return out
	}
	put(ann, "https://cal.example.test/sales", "", http.StatusForbidden)
	for _, bad := range [][2]string{
		{"http://cal.example.test/sales", ""},
		{"javascript:alert(1)", ""},
		{"https://user:pw@cal.example.test/", ""},
		{"", "not an address"},
		{"", "sales@localhost"},
		{"", "a@b.test?subject=x"},
	} {
		put(root, bad[0], bad[1], http.StatusUnprocessableEntity)
	}
	// The refused field carries a code the app translates (field.sales_*).
	var e apptest.APIError
	if code := root.Do(http.MethodPut, "/api/admin/settings", map[string]any{"sales": map[string]string{"bookingUrl": "http://x.test/"}}, nil, &e); code != http.StatusUnprocessableEntity ||
		e.Error.FieldCodes["salesBookingUrl"] != "sales_booking_url" || len(e.Error.FieldCodes) != 1 {
		t.Fatalf("field codes: HTTP %d %+v", code, e)
	}
	got := put(root, " https://cal.example.test/sales ", " Team@Example.TEST ", http.StatusOK)
	if got.Sales.BookingURL != "https://cal.example.test/sales" || got.Sales.Email != "team@example.test" ||
		got.SalesEmailDefault != "sales@uplance.test" {
		t.Fatalf("saved = %+v", got)
	}
	if s := sales(); s.BookingURL != "https://cal.example.test/sales" || s.Email != "team@example.test" {
		t.Fatalf("public = %+v", s)
	}
	// Empty again: no booking page, the default address.
	put(root, "", "", http.StatusOK)
	if s := sales(); s.BookingURL != "" || s.Email != "sales@uplance.test" {
		t.Fatalf("cleared = %+v", s)
	}
}
