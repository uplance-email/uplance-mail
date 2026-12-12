package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestTierGrants: a grant raises the feature limits and the storage over the
// default tier only, never the sending limits or the send pool, never the
// base tier; it ends by the clock or by revocation without touching
// anything else.
func TestTierGrants(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	def, err := f.s.DefaultTier(ctx)
	if err != nil || def.QuotaBytes <= 0 {
		t.Fatalf("default tier needs a quota for this test: %+v %v", def, err)
	}
	biz := &Tier{Name: "grantbiz", QuotaBytes: def.QuotaBytes + 95<<30, SendPerHour: def.SendPerHour + 400, SendPerDay: def.SendPerDay + 4000,
		MaxRcpts: def.MaxRcpts + 50, MaxDomains: 25, MaxAliases: 500}
	if err := f.s.SaveTier(ctx, biz); err != nil {
		t.Fatal(err)
	}
	if err := f.s.SetTierSendPool(ctx, biz.ID, "bulk"); err != nil {
		t.Fatal(err)
	}
	custom := &Tier{Name: "grantcustom", QuotaBytes: 7 << 30, SendPerHour: 10, SendPerDay: 20, MaxRcpts: 5, MaxDomains: 1, MaxAliases: 2}
	if err := f.s.SaveTier(ctx, custom); err != nil {
		t.Fatal(err)
	}
	uid := f.user.ID
	quota := func() (q, grant int64) {
		t.Helper()
		u, err := f.s.UserByID(ctx, uid)
		if err != nil {
			t.Fatal(err)
		}
		return u.QuotaBytes, u.QuotaGrantBytes
	}
	eff := func(at time.Time) int64 {
		t.Helper()
		id, err := f.s.EffectiveTierAt(ctx, uid, at)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	before, err := f.s.UserLimits(ctx, uid)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var gid int64
	if err := f.s.Write(ctx, func(tx *Tx) error {
		gid, err = tx.AddTierGrant(ctx, TierGrant{UserID: uid, TierID: biz.ID, Source: GrantTrial, StartsAt: now.Add(-time.Minute),
			EndsAt: now.Add(14 * 24 * time.Hour)}, now)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Feature limits follow the grant, sending stays on the base tier.
	if got := eff(now); got != biz.ID {
		t.Fatalf("effective tier %d, want the grant's %d", got, biz.ID)
	}
	l, err := f.s.UserLimits(ctx, uid)
	if err != nil {
		t.Fatal(err)
	}
	if l.MaxDomains != 25 || l.MaxAliases != 500 {
		t.Fatalf("feature limits did not follow the grant: %+v", l)
	}
	if l.SendPerHour != before.SendPerHour || l.SendPerDay != before.SendPerDay || l.MaxRcpts != before.MaxRcpts {
		t.Fatalf("a grant raised the sending limits: before %+v, with grant %+v", before, l)
	}
	if p, err := f.s.SendPolicy(ctx, uid); err != nil || p.Pool != "" {
		t.Fatalf("a grant gave a send pool: %+v %v", p, err)
	}
	if u, _ := f.s.UserByID(ctx, uid); u.TierID != def.ID {
		t.Fatalf("a grant changed the base tier to %d", u.TierID)
	}
	if q, g := quota(); g != 95<<30 || q != def.QuotaBytes+95<<30 {
		t.Fatalf("grant storage: quota %d grant %d", q, g)
	}

	// Two grants do not add up: the larger tier wins, the storage is counted once.
	if err := f.s.Write(ctx, func(tx *Tx) error {
		_, err := tx.AddTierGrant(ctx, TierGrant{UserID: uid, TierID: biz.ID, Source: GrantReferral, StartsAt: now.Add(-time.Minute),
			EndsAt: now.Add(30 * 24 * time.Hour), Reference: "rr_1"}, now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if q, g := quota(); g != 95<<30 || q != def.QuotaBytes+95<<30 {
		t.Fatalf("stacked grants: quota %d grant %d", q, g)
	}

	// An administrator's typed base keeps the grant on top; unlimited drops it.
	typed := def.QuotaBytes + 1<<30
	if err := f.s.UpdateUser(ctx, uid, UserUpdate{QuotaBaseBytes: &typed}); err != nil {
		t.Fatal(err)
	}
	if q, g := quota(); g != 95<<30 || q != typed+95<<30 {
		t.Fatalf("typed base with a grant: quota %d grant %d", q, g)
	}
	if err := f.s.UpdateUser(ctx, uid, UserUpdate{QuotaBaseBytes: &def.QuotaBytes}); err != nil {
		t.Fatal(err)
	}

	// A paid or team-set base tier wins over the grant while it holds.
	if err := f.s.SetUserTier(ctx, uid, custom.ID, true); err != nil {
		t.Fatal(err)
	}
	if got := eff(now); got != custom.ID {
		t.Fatalf("a grant applied over a team-set tier: %d", got)
	}
	if q, g := quota(); g != 0 || q != 7<<30 {
		t.Fatalf("over a team-set tier: quota %d grant %d", q, g)
	}
	if l, _ := f.s.UserLimits(ctx, uid); l.MaxDomains != 1 {
		t.Fatalf("limits over a team-set tier: %+v", l)
	}
	// Back on the default tier the grant applies again for its remaining time.
	if err := f.s.SetUserTier(ctx, uid, def.ID, true); err != nil {
		t.Fatal(err)
	}
	if q, g := quota(); g != 95<<30 || q != def.QuotaBytes+95<<30 {
		t.Fatalf("back on the default tier: quota %d grant %d", q, g)
	}

	// Expiry by the clock: the worker's sync takes the storage back to the
	// base, even below what the account uses (over quota, nothing deleted).
	if err := f.s.Write(ctx, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE users SET used_bytes = ? WHERE id = ?`, def.QuotaBytes+10<<30, uid)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	later := now.Add(31 * 24 * time.Hour)
	if got := eff(later); got != def.ID {
		t.Fatalf("expired grants still apply: %d", got)
	}
	if _, err := f.s.SyncGrantQuotas(ctx, later); err != nil {
		t.Fatal(err)
	}
	if q, g := quota(); g != 0 || q != def.QuotaBytes {
		t.Fatalf("after expiry: quota %d grant %d", q, g)
	}
	if u, _ := f.s.UserByID(ctx, uid); u.TierID != def.ID || u.UsedBytes != def.QuotaBytes+10<<30 {
		t.Fatalf("expiry touched the base tier or the data: %+v", u)
	}

	// Revocation ends a grant at once, once.
	if err := f.s.Write(ctx, func(tx *Tx) error {
		ok, err := tx.RevokeTierGrant(ctx, gid, now)
		if err != nil || !ok {
			t.Fatalf("revoke: %v %v", ok, err)
		}
		ok, err = tx.RevokeTierGrant(ctx, gid, now)
		if err != nil || ok {
			t.Fatalf("second revoke: %v %v", ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// One trial per account, ever.
	err = f.s.Write(ctx, func(tx *Tx) error {
		_, err := tx.AddTierGrant(ctx, TierGrant{UserID: uid, TierID: biz.ID, Source: GrantTrial, StartsAt: now, EndsAt: now.Add(time.Hour)}, now)
		return err
	})
	if err == nil {
		t.Fatal("a second trial was stored")
	}

	// The default tier cannot be granted; nonsense is refused.
	for _, g := range []TierGrant{
		{UserID: uid, TierID: def.ID, Source: GrantAdmin, StartsAt: now, EndsAt: now.Add(time.Hour)},
		{UserID: uid, TierID: biz.ID, Source: "gift", StartsAt: now, EndsAt: now.Add(time.Hour)},
		{UserID: uid, TierID: biz.ID, Source: GrantAdmin, StartsAt: now, EndsAt: now},
	} {
		err := f.s.Write(ctx, func(tx *Tx) error { _, err := tx.AddTierGrant(ctx, g, now); return err })
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("grant %+v: %v", g, err)
		}
	}
}

// TestGrantQuotaDomainOwner: an owner whose storage went to team mailboxes
// is left over quota (1 byte, never 0 = unlimited) when the grant ends.
func TestGrantQuotaDomainOwner(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	def, _ := f.s.DefaultTier(ctx)
	biz := &Tier{Name: "grantbiz2", QuotaBytes: def.QuotaBytes + 10<<30, SendPerHour: 1, SendPerDay: 1, MaxRcpts: 1, MaxDomains: 1, MaxAliases: 1}
	if err := f.s.SaveTier(ctx, biz); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := f.s.Write(ctx, func(tx *Tx) error {
		_, err := tx.AddTierGrant(ctx, TierGrant{UserID: f.user.ID, TierID: biz.ID, Source: GrantAdmin, StartsAt: now, EndsAt: now.Add(time.Hour)}, now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// The pool moved most of the owner's quota to mailboxes.
	small := int64(1 << 30)
	if err := f.s.UpdateUser(ctx, f.user.ID, UserUpdate{QuotaBytes: &small}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.SyncGrantQuotas(ctx, now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	u, _ := f.s.UserByID(ctx, f.user.ID)
	if u.QuotaBytes != 1 || u.QuotaGrantBytes != 0 {
		t.Fatalf("owner after the grant: quota %d grant %d", u.QuotaBytes, u.QuotaGrantBytes)
	}
}
