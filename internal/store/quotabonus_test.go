package store

import (
	"context"
	"testing"
)

func TestQuotaBonus(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	def, err := f.s.DefaultTier(ctx)
	if err != nil || def.QuotaBytes <= 0 {
		t.Fatalf("default tier needs a quota for this test: %+v %v", def, err)
	}
	add := func(id, delta int64) int64 {
		t.Helper()
		var got int64
		if err := f.s.Write(ctx, func(tx *Tx) error {
			var err error
			got, err = tx.AddQuotaBonus(ctx, id, delta)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return got
	}
	quota := func(id int64) (int64, int64) {
		t.Helper()
		u, err := f.s.UserByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		b, err := f.s.QuotaBonus(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return u.QuotaBytes, b
	}

	if d := add(f.user.ID, 1<<30); d != 1<<30 {
		t.Fatalf("added %d", d)
	}
	if q, b := quota(f.user.ID); q != def.QuotaBytes+1<<30 || b != 1<<30 {
		t.Fatalf("after bonus: quota %d bonus %d", q, b)
	}

	// A plan change keeps the bonus on top of the new tier's quota.
	plus := &Tier{Name: "bonusplus", QuotaBytes: 50 << 30, SendPerHour: Unlimited, SendPerDay: Unlimited, MaxRcpts: 100, MaxDomains: Unlimited, MaxAliases: 10}
	if err := f.s.SaveTier(ctx, plus); err != nil {
		t.Fatal(err)
	}
	if err := f.s.SetUserTier(ctx, f.user.ID, plus.ID, true); err != nil {
		t.Fatal(err)
	}
	if q, _ := quota(f.user.ID); q != 50<<30+1<<30 {
		t.Fatalf("after tier change: %d", q)
	}
	if err := f.s.SetUserTier(ctx, f.user.ID, def.ID, true); err != nil {
		t.Fatal(err)
	}
	if q, _ := quota(f.user.ID); q != def.QuotaBytes+1<<30 {
		t.Fatalf("back on the default tier: %d", q)
	}

	// Taking back more than there is stops at 0 bonus.
	if d := add(f.user.ID, -5<<30); d != -(1 << 30) {
		t.Fatalf("taken back %d", d)
	}
	if q, b := quota(f.user.ID); q != def.QuotaBytes || b != 0 {
		t.Fatalf("after revoke: quota %d bonus %d", q, b)
	}

	// An unlimited account records the bonus and stays unlimited, also
	// through a tier change.
	unl, err := f.s.CreateUser(ctx, CreateUserParams{Email: "unl@example.org", PasswordHash: "x", AllowV1: true, QuotaBytes: QuotaUnlimited})
	if err != nil {
		t.Fatal(err)
	}
	add(unl.ID, 1<<30)
	if q, b := quota(unl.ID); q != 0 || b != 1<<30 {
		t.Fatalf("unlimited: quota %d bonus %d", q, b)
	}

	// A quota an administrator types is the base: the bonus comes on top,
	// and a revoke goes back to the typed quota, not below it.
	add(f.user.ID, 1<<30)
	typed := int64(500 << 20)
	if err := f.s.UpdateUser(ctx, f.user.ID, UserUpdate{QuotaBaseBytes: &typed}); err != nil {
		t.Fatal(err)
	}
	if q, b := quota(f.user.ID); q != typed+1<<30 || b != 1<<30 {
		t.Fatalf("typed base: quota %d bonus %d", q, b)
	}
	add(f.user.ID, -(1 << 30))
	if q, b := quota(f.user.ID); q != typed || b != 0 {
		t.Fatalf("revoke after a typed quota: quota %d bonus %d", q, b)
	}
	zero := int64(0)
	if err := f.s.UpdateUser(ctx, f.user.ID, UserUpdate{QuotaBaseBytes: &zero}); err != nil {
		t.Fatal(err)
	}
	if q, _ := quota(f.user.ID); q != 0 {
		t.Fatalf("typed 0 must be unlimited: %d", q)
	}

	// A revoke never takes the quota below what the account uses: the rest
	// of the bonus stays.
	if err := f.s.UpdateUser(ctx, f.user.ID, UserUpdate{QuotaBaseBytes: &typed}); err != nil {
		t.Fatal(err)
	}
	add(f.user.ID, 1<<30)
	if err := f.s.Write(ctx, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE users SET used_bytes = ? WHERE id = ?`, int64(800<<20), f.user.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if d := add(f.user.ID, -(1 << 30)); d != -(1<<30 - 300<<20) {
		t.Fatalf("taken back %d", d)
	}
	if q, b := quota(f.user.ID); q != 800<<20 || b != 300<<20 {
		t.Fatalf("clamped at usage: quota %d bonus %d", q, b)
	}
	// Used storage of 0 still never makes the quota 0 (unlimited): a
	// domain owner who gave their base away keeps at least 1 byte.
	if err := f.s.Write(ctx, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE users SET used_bytes = 0, quota_bytes = 10, quota_bonus_bytes = 100 WHERE id = ?`, f.user.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	add(f.user.ID, -100)
	if q, _ := quota(f.user.ID); q != 1 {
		t.Fatalf("quota after revoke: %d", q)
	}
}
