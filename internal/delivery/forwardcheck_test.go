package delivery_test

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/delivery"
	"uplancemail/internal/domains"
	"uplancemail/internal/store"
)

// An alias kept forwarding to an outside address after the confirmation of
// that target was withdrawn (its row under Settings → Forwarding deleted,
// e.g. by "revoke all" after a password reset; verification audit v3, N2).
// Delivery checks the confirmation on every message now: the target must
// still be a confirmed forwarding address of the domain owner or of one of
// the domain's administrators, or have been set by an operator.
func TestExternalForwardNeedsConfirmation(t *testing.T) {
	env := apptest.Start(t)
	ctx := context.Background()
	st := env.App.Store
	env.Domain("example.test")
	const pw = "correct horse battery staple"
	owner := env.User("owner@example.test", pw)
	adm := env.User("adm@example.test", pw)
	env.Admin("root@example.test", pw)
	d, err := st.CreateDomain(ctx, store.CreateDomainParams{Name: "shop.test", Kind: store.DomainUser, OwnerUserID: owner.ID, Verified: true})
	if err != nil {
		t.Fatal(err)
	}
	confirm := func(u *store.User, targets ...string) {
		t.Helper()
		if err := st.SetForwarding(ctx, u.ID, false, true, targets); err != nil {
			t.Fatal(err)
		}
		for _, x := range targets {
			if err := st.SetForwardTargetVerified(ctx, u.ID, x, true); err != nil {
				t.Fatal(err)
			}
		}
	}
	alias := func(local string, userID int64, fwd ...string) {
		t.Helper()
		if _, err := st.CreateAddress(ctx, store.CreateAddressParams{DomainID: d.ID, LocalPart: local, Kind: store.AddressAlias, UserID: userID, Forwards: fwd}); err != nil {
			t.Fatal(err)
		}
	}
	route := func(rcpt string) (*delivery.Route, error) {
		t.Helper()
		return env.App.Delivery.Resolve(ctx, rcpt)
	}
	ext := func(rcpt string, want ...string) {
		t.Helper()
		r, err := route(rcpt)
		if err != nil {
			t.Fatalf("%s: %v", rcpt, err)
		}
		if fmt.Sprint(r.External) != fmt.Sprint(want) {
			t.Fatalf("%s forwards outside to %v, want %v", rcpt, r.External, want)
		}
	}

	confirm(owner, "ext@remote.test")
	alias("sales", owner.ID, "ext@remote.test")
	alias("relay", 0, "ext@remote.test")
	ext("sales@shop.test", "ext@remote.test")
	ext("relay@shop.test", "ext@remote.test")

	// The owner withdraws the target: no more forwards; local delivery stays.
	confirm(owner)
	ext("sales@shop.test")
	if r, _ := route("sales@shop.test"); r == nil || !slices.Equal(r.Users, []int64{owner.ID}) {
		t.Fatalf("local delivery of sales@: %+v", r)
	}
	if _, err := route("relay@shop.test"); err != delivery.ErrNoSuchUser {
		t.Fatalf("relay@ with no confirmed target: %v", err)
	}
	// Added again but not confirmed: still not.
	if err := st.SetForwarding(ctx, owner.ID, false, true, []string{"ext@remote.test"}); err != nil {
		t.Fatal(err)
	}
	ext("sales@shop.test")

	// A domain administrator's confirmed target, while they are one.
	confirm(adm, "adm@remote.test")
	alias("team", 0, "adm@remote.test")
	if _, err := route("team@shop.test"); err != delivery.ErrNoSuchUser {
		t.Fatalf("team@ before adm is an administrator: %v", err)
	}
	if _, err := domains.GrantAdmin(ctx, st, d.ID, adm.ID, owner.ID); err != nil {
		t.Fatal(err)
	}
	ext("team@shop.test", "adm@remote.test")
	if err := st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM domains_admins WHERE domain_id = ? AND user_id = ?`, d.ID, adm.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := route("team@shop.test"); err != delivery.ErrNoSuchUser {
		t.Fatalf("team@ after adm lost the domain: %v", err)
	}

	// Set by an operator (CLI, import): followed without a confirmation.
	alias("ops", 0, "ops@remote.test")
	a, _, err := st.LookupAddress(ctx, "ops@shop.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := domains.ApproveForwards(ctx, st, a.ID, a.Forwards); err != nil {
		t.Fatal(err)
	}
	ext("ops@shop.test", "ops@remote.test")

	// A global admin on the domain API: approved as they set it, and the
	// approval goes with the target.
	root := env.Login("root@example.test", pw)
	var made struct {
		ID int64 `json:"id"`
	}
	if code := root.Post(fmt.Sprintf("/api/domains/%d/aliases", d.ID), map[string]any{"localPart": "billing", "targets": []string{"bill@remote.test"}}, &made); code != 201 {
		t.Fatalf("create billing@: %d", code)
	}
	ext("billing@shop.test", "bill@remote.test")
	if code := root.Put(fmt.Sprintf("/api/domains/%d/aliases/%d", d.ID, made.ID), map[string]any{"targets": []string{"owner@example.test"}}, nil); code != 200 {
		t.Fatalf("update billing@: %d", code)
	}
	var n int
	if err := st.Reader().QueryRowContext(ctx, `SELECT count(*) FROM domains_forward_approvals WHERE address_id = ?`, made.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("approvals left after the target was removed: %d %v", n, err)
	}
}
