package domains_test

import (
	"context"
	"net/http"
	"testing"

	"uplancemail/internal/store"
)

// The owner's bonus storage (referral program) is part of the pool: with a
// bonus the owner still creates, grows and shrinks mailboxes, no storage
// gets lost, and taking the bonus back leaves exactly the tier's pool.
func TestDomainPoolWithBonus(t *testing.T) {
	s := start(t)
	ctx := context.Background()
	st := s.env.App.Store
	d := s.addVerified(t, "bonus.example")
	ann, _ := st.UserByEmail(ctx, "ann@uplance.test")
	tier, _ := st.TierByID(ctx, ann.TierID)
	pool := tier.QuotaBytes
	if pool == 0 {
		t.Fatal("setup: the tier needs a quota")
	}
	const bonus = int64(1) << 30
	addBonus := func(delta int64) {
		t.Helper()
		if err := st.Write(ctx, func(tx *store.Tx) error { _, err := tx.AddQuotaBonus(ctx, ann.ID, delta); return err }); err != nil {
			t.Fatal(err)
		}
	}
	sum := func(mbs ...*mailboxDTO) int64 {
		t.Helper()
		a, _ := st.UserByID(ctx, ann.ID)
		n := a.QuotaBytes
		for _, mb := range mbs {
			u, _ := st.UserByID(ctx, mb.ID)
			n += u.QuotaBytes
		}
		return n
	}
	addBonus(bonus)

	var small, big mailboxDTO
	if code := s.c.Post(path(d.ID, "/mailboxes"), map[string]any{"localPart": "small", "password": pw, "quotaBytes": 10 << 20}, &small); code != http.StatusCreated {
		t.Fatalf("mailbox after the bonus: HTTP %d", code)
	}
	if code := s.c.Post(path(d.ID, "/mailboxes"), map[string]any{"localPart": "big", "password": pw, "quotaBytes": 100 << 20}, &big); code != http.StatusCreated {
		t.Fatalf("second mailbox: HTTP %d", code)
	}
	if got := sum(&small, &big); got != pool+bonus {
		t.Fatalf("after create: %d, want pool %d + bonus", got, pool)
	}
	// Shrinking gives the storage back to the owner, none of it vanishes.
	if code := s.c.Patch(mbPath(d, big.ID, ""), map[string]any{"quotaBytes": 50 << 20}, &big); code != http.StatusOK {
		t.Fatalf("shrink: HTTP %d", code)
	}
	if got := sum(&small, &big); got != pool+bonus {
		t.Fatalf("after shrink: %d, want pool %d + bonus", got, pool)
	}
	// The tier's pool can be given out in full: the owner keeps the bonus.
	if code := s.c.Patch(mbPath(d, big.ID, ""), map[string]any{"quotaBytes": pool - small.QuotaBytes}, &big); code != http.StatusOK {
		t.Fatalf("grow into the bonus: HTTP %d", code)
	}
	if got := sum(&small, &big); got != pool+bonus {
		t.Fatalf("after grow: %d", got)
	}
	if a, _ := st.UserByID(ctx, ann.ID); a.QuotaBytes != bonus {
		t.Fatalf("owner after grow: %d, want the bonus", a.QuotaBytes)
	}
	if code := s.c.Patch(mbPath(d, big.ID, ""), map[string]any{"quotaBytes": 50 << 20}, &big); code != http.StatusOK {
		t.Fatalf("shrink back: HTTP %d", code)
	}
	// Revoked: the pool is the tier's again, and nothing is lost.
	addBonus(-bonus)
	if got := sum(&small, &big); got != pool {
		t.Fatalf("after revoke: %d, want pool %d", got, pool)
	}
	if code := s.c.Delete(mbPath(d, small.ID, "")); code != http.StatusNoContent {
		t.Fatalf("delete: HTTP %d", code)
	}
	if got := sum(&big); got != pool {
		t.Fatalf("after delete: %d, want pool %d", got, pool)
	}
}
