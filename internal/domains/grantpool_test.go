package domains_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"uplancemail/internal/domains"
	"uplancemail/internal/store"
)

type grantPool struct {
	s    setup
	st   *store.Store
	d    domainDTO
	ann  *store.User
	pool int64 // the base tier's quota
	biz  *store.Tier
}

func newGrantPool(t *testing.T, name string) *grantPool {
	t.Helper()
	s := start(t)
	ctx := context.Background()
	st := s.env.App.Store
	d := s.addVerified(t, name)
	ann, _ := st.UserByEmail(ctx, "ann@uplance.test")
	tier, _ := st.TierByID(ctx, ann.TierID)
	if !tier.IsDefault || tier.QuotaBytes == 0 {
		t.Fatalf("setup: ann needs the default tier with a quota: %+v", tier)
	}
	biz := &store.Tier{Name: "poolbiz", QuotaBytes: tier.QuotaBytes + 49<<30, SendPerHour: tier.SendPerHour, SendPerDay: tier.SendPerDay,
		MaxRcpts: tier.MaxRcpts, MaxDomains: 25, MaxAliases: 500}
	if err := st.SaveTier(ctx, biz); err != nil {
		t.Fatal(err)
	}
	return &grantPool{s: s, st: st, d: d, ann: ann, pool: tier.QuotaBytes, biz: biz}
}

func (g *grantPool) grant(t *testing.T) int64 {
	t.Helper()
	ctx := context.Background()
	now := time.Now()
	var id int64
	err := g.st.Write(ctx, func(tx *store.Tx) error {
		var err error
		id, err = tx.AddTierGrant(ctx, store.TierGrant{UserID: g.ann.ID, TierID: g.biz.ID, Source: store.GrantReferral,
			StartsAt: now.Add(-time.Minute), EndsAt: now.Add(14 * 24 * time.Hour)}, now)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (g *grantPool) revoke(t *testing.T, id int64) {
	t.Helper()
	ctx := context.Background()
	if err := g.st.Write(ctx, func(tx *store.Tx) error { _, err := tx.RevokeTierGrant(ctx, id, time.Now()); return err }); err != nil {
		t.Fatal(err)
	}
}

// sums returns the owner's quota, its grant bytes and the owner's quota
// plus the mailboxes' quotas.
func (g *grantPool) sums(t *testing.T, mbs ...*mailboxDTO) (owner, grant, total int64) {
	t.Helper()
	ctx := context.Background()
	a, err := g.st.UserByID(ctx, g.ann.ID)
	if err != nil {
		t.Fatal(err)
	}
	total = a.QuotaBytes
	for _, mb := range mbs {
		u, err := g.st.UserByID(ctx, mb.ID)
		if err != nil {
			t.Fatal(err)
		}
		total += u.QuotaBytes
	}
	return a.QuotaBytes, a.QuotaGrantBytes, total
}

// While a plan grant applies, mailbox storage comes only from the owner's
// base storage: the grant's storage stays with the owner and ends with the
// grant, so afterwards owner plus mailboxes hold exactly the base pool.
func TestDomainPoolGrantStorageStaysWithOwner(t *testing.T) {
	g := newGrantPool(t, "grantpool.example")
	gid := g.grant(t)
	_, gb, _ := g.sums(t)
	if gb != 49<<30 {
		t.Fatalf("grant bytes %d", gb)
	}
	var mb mailboxDTO
	// More than the base pool: refused although the owner's quota has room.
	if code := g.s.c.Post(path(g.d.ID, "/mailboxes"), map[string]any{"localPart": "big", "password": pw, "quotaBytes": g.pool + 1<<30}, &mb); code != http.StatusUnprocessableEntity {
		t.Fatalf("mailbox with grant storage: HTTP %d, want 422", code)
	}
	if code := g.s.c.Post(path(g.d.ID, "/mailboxes"), map[string]any{"localPart": "mb", "password": pw, "quotaBytes": g.pool / 2}, &mb); code != http.StatusCreated {
		t.Fatalf("mailbox: HTTP %d", code)
	}
	// Growing into the grant storage: refused.
	if code := g.s.c.Patch(mbPath(g.d, mb.ID, ""), map[string]any{"quotaBytes": g.pool + 10<<30}, &mb); code != http.StatusUnprocessableEntity {
		t.Fatalf("grow into grant storage: HTTP %d, want 422", code)
	}
	if _, _, total := g.sums(t, &mb); total != g.pool+49<<30 {
		t.Fatalf("with grant: total %d, want pool %d + grant", total, g.pool)
	}
	g.revoke(t, gid)
	if owner, gb, total := g.sums(t, &mb); total != g.pool || gb != 0 || owner != g.pool-g.pool/2 {
		t.Fatalf("after the grant: owner %d grant %d total %d, want total pool %d", owner, gb, total, g.pool)
	}
}

// Grant storage that was handed to a mailbox before the rule (v1.14.0) is
// taken back from the mailbox when the grant ends: nothing deleted, the
// mailbox may be over quota, and the total is the base pool again.
func TestDomainPoolGrantGivenBeforeIsTakenBack(t *testing.T) {
	g := newGrantPool(t, "grantlegacy.example")
	ctx := context.Background()
	gid := g.grant(t)
	var mb mailboxDTO
	if code := g.s.c.Post(path(g.d.ID, "/mailboxes"), map[string]any{"localPart": "mb", "password": pw, "quotaBytes": 1 << 20}, &mb); code != http.StatusCreated {
		t.Fatalf("mailbox: HTTP %d", code)
	}
	// As v1.14.0 allowed: 40 GB of grant storage moved to the mailbox.
	a, _ := g.st.UserByID(ctx, g.ann.ID)
	ownerQ, mbQ := a.QuotaBytes-40<<30, int64(1<<20)+40<<30
	if err := g.st.UpdateUser(ctx, g.ann.ID, store.UserUpdate{QuotaBytes: &ownerQ}); err != nil {
		t.Fatal(err)
	}
	if err := g.st.UpdateUser(ctx, mb.ID, store.UserUpdate{QuotaBytes: &mbQ}); err != nil {
		t.Fatal(err)
	}
	g.revoke(t, gid)
	owner, gb, total := g.sums(t, &mb)
	if gb != 0 || owner < 1 || total > g.pool {
		t.Fatalf("after the grant: owner %d grant %d total %d, want at most the pool %d", owner, gb, total, g.pool)
	}
	if u, _ := g.st.UserByID(ctx, mb.ID); u.QuotaBytes < 1 {
		t.Fatalf("mailbox quota %d: 0 would be unlimited", u.QuotaBytes)
	}
}

// A grant that starts or ends between the domains code's read of the
// owner and its write is kept: the write is relative, so grant storage
// never becomes permanent and base storage is never lost.
func TestDomainPoolGrantRace(t *testing.T) {
	g := newGrantPool(t, "grantrace.example")
	var mb mailboxDTO
	if code := g.s.c.Post(path(g.d.ID, "/mailboxes"), map[string]any{"localPart": "mb", "password": pw, "quotaBytes": 100 << 20}, &mb); code != http.StatusCreated {
		t.Fatalf("mailbox: HTTP %d", code)
	}
	t.Cleanup(func() { domains.SetBeforePoolWrite(nil) })

	// The grant starts between read and write of a grow.
	var gid int64
	domains.SetBeforePoolWrite(func() { gid = g.grant(t); domains.SetBeforePoolWrite(nil) })
	if code := g.s.c.Patch(mbPath(g.d, mb.ID, ""), map[string]any{"quotaBytes": 200 << 20}, &mb); code != http.StatusOK {
		t.Fatalf("grow: HTTP %d", code)
	}
	if owner, gb, total := g.sums(t, &mb); gb != 49<<30 || total != g.pool+49<<30 {
		t.Fatalf("grant started during a write: owner %d grant %d total %d, want pool %d + grant", owner, gb, total, g.pool)
	}

	// The grant ends between read and write of a shrink.
	domains.SetBeforePoolWrite(func() { g.revoke(t, gid); domains.SetBeforePoolWrite(nil) })
	if code := g.s.c.Patch(mbPath(g.d, mb.ID, ""), map[string]any{"quotaBytes": 50 << 20}, &mb); code != http.StatusOK {
		t.Fatalf("shrink: HTTP %d", code)
	}
	if owner, gb, total := g.sums(t, &mb); gb != 0 || total != g.pool {
		t.Fatalf("grant ended during a write: owner %d grant %d total %d, want pool %d", owner, gb, total, g.pool)
	}

	// The grant ends between read and write of a new mailbox.
	gid = g.grant(t)
	domains.SetBeforePoolWrite(func() { g.revoke(t, gid); domains.SetBeforePoolWrite(nil) })
	var mb2 mailboxDTO
	if code := g.s.c.Post(path(g.d.ID, "/mailboxes"), map[string]any{"localPart": "mb2", "password": pw, "quotaBytes": 10 << 20}, &mb2); code != http.StatusCreated {
		t.Fatalf("second mailbox: HTTP %d", code)
	}
	if owner, gb, total := g.sums(t, &mb, &mb2); gb != 0 || total != g.pool {
		t.Fatalf("grant ended during a create: owner %d grant %d total %d, want pool %d", owner, gb, total, g.pool)
	}
}
