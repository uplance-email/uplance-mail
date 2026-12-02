package store

import (
	"context"
	"errors"
	"testing"
)

// Migration 0011 and the typed API: the user's own pool wins over the
// tier's (nil = the tier's, "" = the main address), the trusted flag is
// separate, and SaveTier keeps the tier's pool.
func TestSendPolicy(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	var n int
	if err := f.s.Reader().QueryRow(`SELECT count(*) FROM pragma_table_info('users') WHERE name IN ('send_pool', 'trusted_sender')`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("users columns: %d %v", n, err)
	}
	p, err := f.s.SendPolicy(ctx, f.user.ID)
	if err != nil || p.Pool != "" || p.UserPool != nil || p.Trusted {
		t.Fatalf("defaults: %+v %v", p, err)
	}
	tier, err := f.s.DefaultTier(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.SetTierSendPool(ctx, tier.ID, "bulk"); err != nil {
		t.Fatal(err)
	}
	if p, _ = f.s.SendPolicy(ctx, f.user.ID); p.Pool != "bulk" || p.TierPool != "bulk" || p.UserPool != nil {
		t.Fatalf("tier pool: %+v", p)
	}
	main := ""
	if err := f.s.SetUserSendPool(ctx, f.user.ID, &main); err != nil {
		t.Fatal(err)
	}
	if p, _ = f.s.SendPolicy(ctx, f.user.ID); p.Pool != "" || p.UserPool == nil || *p.UserPool != "" {
		t.Fatalf("user override to the main address: %+v", p)
	}
	news := "news-2"
	if err := f.s.SetUserSendPool(ctx, f.user.ID, &news); err != nil {
		t.Fatal(err)
	}
	if err := f.s.SetTrustedSender(ctx, f.user.ID, true); err != nil {
		t.Fatal(err)
	}
	if p, _ = f.s.SendPolicy(ctx, f.user.ID); p.Pool != "news-2" || !p.Trusted {
		t.Fatalf("own pool: %+v", p)
	}
	if err := f.s.SetUserSendPool(ctx, f.user.ID, nil); err != nil {
		t.Fatal(err)
	}
	if p, _ = f.s.SendPolicy(ctx, f.user.ID); p.Pool != "bulk" || !p.Trusted {
		t.Fatalf("back to the tier's: %+v", p)
	}
	// SaveTier leaves the pool alone; "" clears it.
	tier.QuotaBytes = 1 << 30
	if err := f.s.SaveTier(ctx, tier); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.s.TierByID(ctx, tier.ID); got.SendPool != "bulk" {
		t.Fatalf("SaveTier dropped the pool: %+v", got)
	}
	if err := f.s.SetTierSendPool(ctx, tier.ID, ""); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.s.TierByID(ctx, tier.ID); got.SendPool != "" {
		t.Fatalf("cleared: %+v", got)
	}
	bad := "Bulk Pool"
	if err := f.s.SetUserSendPool(ctx, f.user.ID, &bad); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad name: %v", err)
	}
	if err := f.s.SetTierSendPool(ctx, tier.ID, "x_y"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad tier pool name: %v", err)
	}
	if _, err := f.s.SendPolicy(ctx, 99999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no such user: %v", err)
	}
	if err := f.s.SetTrustedSender(ctx, 99999, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("trusted on no user: %v", err)
	}
}

// Migration 0012: pool limits default to the normal limits and change
// nothing else.
func TestPoolLimits(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	base, err := f.s.UserLimits(ctx, f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	l, err := f.s.PoolLimits(ctx, f.user.ID)
	if err != nil || l.SendPerHour != base.SendPerHour || l.SendPerDay != base.SendPerDay || l.OwnSendPerDay != nil {
		t.Fatalf("defaults: %+v %v", l, err)
	}
	day := int64(5000)
	if err := f.s.SetUserPoolSendLimits(ctx, f.user.ID, nil, &day); err != nil {
		t.Fatal(err)
	}
	if l, _ = f.s.PoolLimits(ctx, f.user.ID); l.SendPerDay != 5000 || l.SendPerHour != base.SendPerHour || l.OwnSendPerDay == nil {
		t.Fatalf("pool day limit: %+v", l)
	}
	if after, _ := f.s.UserLimits(ctx, f.user.ID); after != base {
		t.Fatalf("normal limits changed: %+v", after)
	}
	bad := int64(-2)
	if err := f.s.SetUserPoolSendLimits(ctx, f.user.ID, &bad, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad limit: %v", err)
	}
	if _, err := f.s.PoolLimits(ctx, 99999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no such user: %v", err)
	}
}
