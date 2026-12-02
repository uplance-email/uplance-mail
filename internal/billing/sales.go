package billing

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"uplancemail/internal/store"
)

// Custom plans (docs/BILLING.md, "Custom plans"): customers who need more
// than the listed plans book a call or write to the sales address. Both are
// instance settings (admin settings page, `uplancemail setting set`); the
// pricing page and the plan-limit hints read them from GET /api/billing/plans.
const (
	// SettingSalesBookingURL is the https URL of a booking page for a
	// consultation; "" = no "Book a call" button.
	SettingSalesBookingURL = "sales.booking_url"
	// SettingSalesEmail is the address for custom plan requests; "" = the
	// default (SalesEmailDefault).
	SettingSalesEmail = "sales.email"
)

// SalesDTO is the public contact for a custom plan.
type SalesDTO struct {
	BookingURL string `json:"bookingUrl"` // "" = none
	Email      string `json:"email"`      // "" = none (no platform domain yet)
}

// CheckSalesBookingURL validates a booking URL: "" or an absolute https URL
// without user info, at most 500 characters.
func CheckSalesBookingURL(v string) error {
	if v == "" {
		return nil
	}
	u, err := url.Parse(v)
	if err != nil || len(v) > 500 || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" ||
		strings.ContainsAny(v, " \t\r\n\"'<>\\") {
		return errors.New("an https:// URL of at most 500 characters (or empty for none)")
	}
	return nil
}

// CheckSalesEmail validates the sales address: "" (the default) or an
// address with a dotted domain.
func CheckSalesEmail(v string) error {
	if v == "" {
		return nil
	}
	local, domain, err := store.SplitAddress(v)
	if err != nil || local == "" || len(v) > 254 || !strings.Contains(domain, ".") || strings.ContainsAny(v, " \t\r\n,;:\"'<>()[]\\?&=#%/") {
		return errors.New("an email address (or empty for the default)")
	}
	return nil
}

// SalesEmailDefault is sales@ the platform domain of the web app's host if
// that address (an account or alias) exists, else support@ it; "" while
// there is no platform domain.
func SalesEmailDefault(ctx context.Context, st *store.Store, publicHost string) string {
	domain := st.SystemSenderDomain(ctx, publicHost)
	if domain == "" {
		return ""
	}
	sales := "sales@" + domain
	// LookupAddress falls back to "+tag" bases and the catch-all: only the
	// address itself counts.
	if a, _, err := st.LookupAddress(ctx, sales); err == nil && strings.EqualFold(a.LocalPart, "sales") {
		return sales
	}
	return "support@" + domain
}

// Sales reads the custom plan contact; a stored value that no longer passes
// the checks reads as unset.
func Sales(ctx context.Context, st *store.Store, publicHost string) (SalesDTO, error) {
	var out SalesDTO
	v, _, err := st.GetSetting(ctx, SettingSalesBookingURL)
	if err != nil {
		return out, err
	}
	if v = strings.TrimSpace(v); CheckSalesBookingURL(v) == nil {
		out.BookingURL = v
	}
	e, _, err := st.GetSetting(ctx, SettingSalesEmail)
	if err != nil {
		return out, err
	}
	if e = strings.ToLower(strings.TrimSpace(e)); e != "" && CheckSalesEmail(e) == nil {
		out.Email = e
	} else {
		out.Email = SalesEmailDefault(ctx, st, publicHost)
	}
	return out, nil
}
