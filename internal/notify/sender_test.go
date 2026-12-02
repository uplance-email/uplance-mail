package notify

import (
	"context"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/config"
	"uplancemail/internal/store"
)

// System mail and the push contact come from the platform domain of the web
// app's host (uplance.email after the move) once it can send: verified,
// with a DKIM key and a passed DNS check. Until then, and without such a
// domain, they keep the oldest verified platform domain.
func TestSenderDomainFollowsPublicHost(t *testing.T) {
	h := start(t, testHooks{}, apptest.WithConfig(func(cfg *config.Config) { cfg.PublicURL = "https://uplance.email" }))
	ctx := context.Background()
	st := h.env.App.Store
	if got := h.svc.senderDomain(ctx); got != h.env.App.Cfg.Hostname {
		t.Fatalf("no platform domain: %q, want the hostname", got)
	}
	h.env.Domain("uplance.cloud")
	h.env.Domain("casacloner.com")
	if got := h.svc.senderDomain(ctx); got != "uplance.cloud" {
		t.Fatalf("without uplance.email: %q, want the first verified platform domain", got)
	}
	// Not verified yet: not used.
	d, err := st.CreateDomain(ctx, store.CreateDomainParams{Name: "uplance.email", Kind: store.DomainPlatform})
	if err != nil {
		t.Fatal(err)
	}
	if got := h.svc.senderDomain(ctx); got != "uplance.cloud" {
		t.Fatalf("unverified uplance.email: %q", got)
	}
	if err := st.SetDomainVerified(ctx, d.ID, true); err != nil {
		t.Fatal(err)
	}
	check := func(status string) {
		t.Helper()
		if err := st.Write(ctx, func(tx *store.Tx) error {
			// The domains module's table (not loaded here; its migration 0001).
			if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS domains_checks (domain_id INTEGER PRIMARY KEY
				REFERENCES domains (id) ON DELETE CASCADE, checked_at INTEGER NOT NULL, status TEXT NOT NULL, report TEXT NOT NULL DEFAULT '{}')`); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO domains_checks (domain_id, checked_at, status) VALUES (?, 1, ?)
				ON CONFLICT (domain_id) DO UPDATE SET status = excluded.status`, d.ID, status)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Verified (platform domains are created so) is not enough: no DKIM key, no DNS check.
	if got := h.svc.senderDomain(ctx); got != "uplance.cloud" {
		t.Fatalf("verified only: %q", got)
	}
	check("ok")
	if got := h.svc.senderDomain(ctx); got != "uplance.cloud" {
		t.Fatalf("DNS ok but no DKIM key: %q", got)
	}
	if err := st.SetDomainDKIM(ctx, d.ID, "uplance1", "test-key (only its presence counts here)"); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"warn", "error", "unknown"} {
		check(status)
		if got := h.svc.senderDomain(ctx); got != "uplance.cloud" {
			t.Fatalf("DKIM key, DNS check %s: %q", status, got)
		}
	}
	check("ok")
	if got := h.svc.senderDomain(ctx); got != "uplance.email" {
		t.Fatalf("sender domain: %q, want uplance.email", got)
	}
	if got := h.svc.pushSubjectFor(ctx); got != "postmaster@uplance.email" {
		t.Fatalf("push subject: %q", got)
	}
	// A web host below the domain picks its registrable domain; an unrelated
	// one, or a domain that is not ready (casacloner.com), the first.
	for host, want := range map[string]string{"web.uplance.email": "uplance.email", "UPLANCE.EMAIL.": "uplance.email",
		"mail.casacloner.com": "uplance.cloud", "example.org": "uplance.cloud", "": "uplance.cloud", "localhost": "uplance.cloud"} {
		if got := st.SystemSenderDomain(ctx, host); got != want {
			t.Errorf("SystemSenderDomain(%q) = %q, want %q", host, got, want)
		}
	}
	// UPLANCEMAIL_NOTIFY_PUSH_SUBJECT still wins.
	h.svc.pushSubject = "mailto:ops@example.org"
	if got := h.svc.pushSubjectFor(ctx); got != "mailto:ops@example.org" {
		t.Fatalf("push subject override: %q", got)
	}
}
