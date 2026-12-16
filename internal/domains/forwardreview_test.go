package domains_test

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/store"
)

// Migration 0005 at the upgrade: outside forwards nobody responsible for the
// domain confirmed (the Poste.io import, an attacker's leftover) keep
// working, but each waits for a global administrator's decision; confirmed
// forwards and local targets get no approval. The review list approves or
// removes each one, audited, and the dashboard counts what is left.
func TestForwardReviewAfterUpgrade(t *testing.T) {
	env := apptest.Start(t)
	ctx := context.Background()
	st := env.App.Store
	env.Domain("example.test")
	owner := env.User("owner@example.test", pw)
	user := env.User("user@example.test", pw)
	env.Admin("root@example.test", pw)
	d, err := st.CreateDomain(ctx, store.CreateDomainParams{Name: "shop.test", Kind: store.DomainUser, OwnerUserID: owner.ID, Verified: true})
	if err != nil {
		t.Fatal(err)
	}
	confirmTarget(t, st, owner.ID, "confirmed@remote.test")
	alias := func(local string, userID int64, fwd ...string) *store.Address {
		t.Helper()
		a, err := st.CreateAddress(ctx, store.CreateAddressParams{DomainID: d.ID, LocalPart: local, Kind: store.AddressAlias, UserID: userID, Forwards: fwd})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	confirmed := alias("sales", 0, "confirmed@remote.test")                                        // the owner confirmed it
	imported := alias("info", owner.ID, "imported@remote.test")                                    // the Poste.io import
	leftover := alias("billing", 0, "attacker@evil.test")                                          // set before targets needed a confirmation
	local := alias("team", 0, "owner@example.test")                                                // a local target
	mixed := alias("press", 0, "imported@remote.test", "another@remote.test", "user@example.test") // several

	// The state before 0005, then the migration as it runs at the upgrade.
	migration, err := os.ReadFile("migrations/0005_forward_approvals.sql")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Write(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `DROP TABLE domains_forward_approvals`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, string(migration))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	type row struct {
		target string
		review bool
	}
	approvals := func(a *store.Address) []row {
		t.Helper()
		rows, err := st.Reader().QueryContext(ctx, `SELECT target, needs_review FROM domains_forward_approvals WHERE address_id = ? ORDER BY target`, a.ID)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.target, &r.review); err != nil {
				t.Fatal(err)
			}
			out = append(out, r)
		}
		return out
	}
	want := map[*store.Address][]row{
		confirmed: nil,
		imported:  {{"imported@remote.test", true}},
		leftover:  {{"attacker@evil.test", true}},
		local:     nil,
		mixed:     {{"another@remote.test", true}, {"imported@remote.test", true}},
	}
	for a, w := range want {
		if got := approvals(a); fmt.Sprint(got) != fmt.Sprint(w) {
			t.Fatalf("%s after the upgrade: %v, want %v", a.Email(), got, w)
		}
	}
	// Mail keeps flowing to every kept forward.
	ext := func(rcpt string, want ...string) {
		t.Helper()
		r, err := env.App.Delivery.Resolve(ctx, rcpt)
		if err != nil {
			t.Fatalf("%s: %v", rcpt, err)
		}
		got := slices.Clone(r.External)
		slices.Sort(got)
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("%s forwards outside to %v, want %v", rcpt, got, want)
		}
	}
	ext("info@shop.test", "imported@remote.test")
	ext("billing@shop.test", "attacker@evil.test")
	ext("press@shop.test", "another@remote.test", "imported@remote.test")

	// Only global administrators see and decide.
	uc := env.Login(user.Email, pw)
	if code := uc.Get("/api/admin/forward-reviews", nil); code != http.StatusForbidden && code != http.StatusNotFound {
		t.Fatalf("a user lists the reviews: %d", code)
	}
	if code := uc.Post("/api/admin/forward-reviews/approve", map[string]any{"addressId": leftover.ID, "target": "attacker@evil.test"}, nil); code/100 == 2 {
		t.Fatalf("a user approves: %d", code)
	}
	root := env.Login("root@example.test", pw)
	type item struct {
		AddressID       int64  `json:"addressId"`
		Address         string `json:"address"`
		DomainID        int64  `json:"domainId"`
		Target          string `json:"target"`
		LastDestination bool   `json:"lastDestination"`
	}
	list := func() ([]item, int64) {
		t.Helper()
		var res struct {
			Items []item `json:"items"`
			Total int64  `json:"total"`
		}
		if code := root.Get("/api/admin/forward-reviews", &res); code != http.StatusOK {
			t.Fatalf("list: %d", code)
		}
		var stats struct {
			ForwardReviews int64 `json:"forwardReviews"`
		}
		if code := root.Get("/api/admin/stats", &stats); code != http.StatusOK || stats.ForwardReviews != res.Total {
			t.Fatalf("stats: %d %d, list total %d", code, stats.ForwardReviews, res.Total)
		}
		return res.Items, res.Total
	}
	items, total := list()
	if total != 4 || len(items) != 4 {
		t.Fatalf("reviews: %d %+v", total, items)
	}
	for _, x := range items {
		if x.DomainID != d.ID {
			t.Fatalf("domain of %+v", x)
		}
		if last := x.AddressID == leftover.ID; x.LastDestination != last {
			t.Fatalf("lastDestination of %+v", x)
		}
	}

	decide := func(action string, a *store.Address, target string) int {
		t.Helper()
		return root.Post("/api/admin/forward-reviews/"+action, map[string]any{"addressId": a.ID, "target": target}, nil)
	}
	// Approve: it stays, no longer waiting.
	if code := decide("approve", imported, "IMPORTED@remote.test"); code != http.StatusNoContent {
		t.Fatalf("approve: %d", code)
	}
	if got := approvals(imported); len(got) != 1 || got[0].review {
		t.Fatalf("after approve: %v", got)
	}
	ext("info@shop.test", "imported@remote.test")
	if code := decide("approve", imported, "imported@remote.test"); code != http.StatusNotFound {
		t.Fatalf("approve twice: %d", code)
	}
	// Remove the attacker's leftover, the address's only destination: the address goes.
	if code := decide("remove", leftover, "attacker@evil.test"); code != http.StatusNoContent {
		t.Fatalf("remove: %d", code)
	}
	if _, err := st.AddressByID(ctx, leftover.ID); err != store.ErrNotFound {
		t.Fatalf("billing@ after removing its only destination: %v", err)
	}
	// The domain's owner gets the statement of reasons.
	var body string
	st.Reader().QueryRowContext(ctx, `SELECT body FROM notices_items WHERE user_id = ? AND kind = 'forward_removed'`, owner.ID).Scan(&body)
	if !strings.Contains(body, "billing@shop.test") || !strings.Contains(body, "attacker@evil.test") || !strings.Contains(body, "Einspruch") {
		t.Fatalf("forward notice:\n%s", body)
	}
	// Remove one of several: the others stay.
	if code := decide("remove", mixed, "another@remote.test"); code != http.StatusNoContent {
		t.Fatalf("remove one: %d", code)
	}
	ext("press@shop.test", "imported@remote.test")
	if a, err := st.AddressByID(ctx, mixed.ID); err != nil || !slices.Contains(a.Forwards, "user@example.test") || slices.Contains(a.Forwards, "another@remote.test") {
		t.Fatalf("press@ after removing one target: %+v %v", a, err)
	}
	// A target that is not waiting (confirmed by the owner) cannot be decided here.
	if code := decide("remove", confirmed, "confirmed@remote.test"); code != http.StatusNotFound {
		t.Fatalf("remove a confirmed forward: %d", code)
	}
	if code := decide("approve", mixed, "imported@remote.test"); code != http.StatusNoContent {
		t.Fatalf("approve last: %d", code)
	}
	if items, total := list(); total != 0 || len(items) != 0 {
		t.Fatalf("left after every decision: %d %+v", total, items)
	}

	// Every decision is in the audit log.
	var n int
	if err := st.Reader().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action IN ('domain.forward.approve', 'domain.forward.remove')`).Scan(&n); err != nil || n != 4 {
		t.Fatalf("audit entries: %d %v", n, err)
	}

	// An approval made after the upgrade (a global admin on the domain API)
	// is a decision already.
	var made struct {
		ID int64 `json:"id"`
	}
	if code := root.Post(fmt.Sprintf("/api/domains/%d/aliases", d.ID), map[string]any{"localPart": "ops", "targets": []string{"ops@remote.test"}}, &made); code != http.StatusCreated {
		t.Fatalf("create ops@: %d", code)
	}
	if got := approvals(&store.Address{ID: made.ID}); len(got) != 1 || got[0].review {
		t.Fatalf("new approval: %v", got)
	}
	if _, total := list(); total != 0 {
		t.Fatalf("a new approval waits for review: %d", total)
	}
}
