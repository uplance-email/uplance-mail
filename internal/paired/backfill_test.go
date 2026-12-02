package paired_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/config"
	"uplancemail/internal/paired"
	"uplancemail/internal/store"
)

const pw = "correct horse battery"

func TestFromConfig(t *testing.T) {
	for _, tc := range []struct {
		val     string
		wantErr bool
		pairs   int
	}{
		{"", false, 0},
		{"old.test:new.test", false, 1},
		{"old.test:new.test; a.test:b.test", false, 2},
		{"old.test", true, 0},
		{"old.test:old.test", true, 0},
	} {
		cfg := config.ForTest(t.TempDir(), map[string]string{paired.Env: tc.val})
		p, err := paired.FromConfig(cfg)
		if (err != nil) != tc.wantErr || len(p.List()) != tc.pairs {
			t.Errorf("FromConfig(%q) = %v, %v", tc.val, p.List(), err)
		}
		// Load never fails: an invalid value means no pairs.
		if l := paired.Load(cfg); len(l.List()) != tc.pairs {
			t.Errorf("Load(%q) = %v", tc.val, l.List())
		}
	}
}

// fixture: old.test with accounts from before new.test existed, then
// new.test (verified) and the pair installed.
type fixture struct {
	env                             *apptest.Env
	st                              *store.Store
	p                               paired.Pairs
	bob, carol, sup, issued, carol2 *store.User
	oldDom, newDom                  *store.Domain
}

func setup(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	env := apptest.Start(t)
	st := env.App.Store
	f := &fixture{env: env, st: st}
	f.oldDom = env.Domain("old.test")
	f.bob = env.User("bob@old.test", pw)
	f.carol = env.User("carol@old.test", pw)
	f.sup = env.User("support@old.test", pw) // a reserved name, given out by an administrator
	f.issued = env.User("issued@old.test", pw)
	if err := st.AddReservedName(ctx, "support", "role"); err != nil {
		t.Fatal(err)
	}
	// A forward-only role address and an ordinary (non-role) alias of bob's.
	if _, err := st.CreateAddress(ctx, store.CreateAddressParams{DomainID: f.oldDom.ID, LocalPart: "postmaster",
		Kind: store.AddressAlias, Forwards: []string{"ops@remote.test"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateAddress(ctx, store.CreateAddressParams{DomainID: f.oldDom.ID, LocalPart: "shop",
		Kind: store.AddressAlias, UserID: f.bob.ID}); err != nil {
		t.Fatal(err)
	}
	f.newDom = env.Domain("new.test")
	// carol@new.test was taken by someone else before the pair existed.
	f.carol2 = env.User("carol@new.test", pw)
	// issued@new.test was handed out as a hide-my-email alias once.
	if err := st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO aliases_issued (email) VALUES ('issued@new.test')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	p, err := paired.Parse("old.test:new.test")
	if err != nil {
		t.Fatal(err)
	}
	paired.Install(st, p)
	f.p = p
	return f
}

func (f *fixture) owner(t *testing.T, email string) (userID int64, exists bool) {
	t.Helper()
	a, local, err := f.st.LookupAddress(context.Background(), email)
	if errors.Is(err, store.ErrNotFound) || (err == nil && a == nil) {
		return 0, false
	} else if err != nil {
		t.Fatalf("lookup %s: %v (local %v)", email, err, local)
	}
	return a.UserID, true
}

func sorted(s []string) []string { s = slices.Clone(s); sort.Strings(s); return s }

func skips(r *paired.Report) []string {
	var out []string
	for _, s := range r.Skipped {
		out = append(out, s.Address+"<-"+s.For+":"+s.Reason)
	}
	return sorted(out)
}

func TestBackfill(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	st := f.st

	blocked := func(domain string) bool {
		t.Helper()
		b, err := f.p.SignupBlocked(ctx, st, domain)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if !blocked("new.test") || blocked("old.test") || blocked("other.test") {
		t.Fatal("sign-up guard before the backfill")
	}

	wantSkipped := []string{
		"carol@new.test<-carol@old.test:taken",
		"carol@old.test<-carol@new.test:taken",
		"issued@new.test<-issued@old.test:taken",
	}

	// --- dry run: the full report, nothing written, sign-up stays blocked
	dry, err := paired.Backfill(ctx, st, f.p, true)
	if err != nil {
		t.Fatal(err)
	}
	if !dry.DryRun || len(dry.Missing) != 0 || !slices.Equal(dry.Pairs, [][2]string{{"old.test", "new.test"}}) {
		t.Fatalf("dry run header: %+v", dry)
	}
	if got := sorted(dry.Added); !slices.Equal(got, []string{"bob@new.test"}) {
		t.Fatalf("dry run added %v", got)
	}
	if got := sorted(dry.Roles); !slices.Equal(got, []string{"postmaster@new.test", "support@new.test"}) {
		t.Fatalf("dry run roles %v", got)
	}
	if got := skips(dry); !slices.Equal(got, wantSkipped) {
		t.Fatalf("dry run skipped %v", got)
	}
	// bob, carol, support, issued, carol@new.test and postmaster; shop@ is an
	// ordinary alias and not paired.
	if dry.Checked != 6 || dry.Already != 0 {
		t.Fatalf("dry run counts: checked %d already %d", dry.Checked, dry.Already)
	}
	if _, ok := f.owner(t, "bob@new.test"); ok {
		t.Fatal("dry run wrote bob@new.test")
	}
	if _, ok := f.owner(t, "shop@new.test"); ok {
		t.Fatal("ordinary alias paired")
	}
	if !blocked("new.test") {
		t.Fatal("dry run unblocked sign-up")
	}

	// --- real run
	rep, err := paired.Backfill(ctx, st, f.p, false)
	if err != nil {
		t.Fatal(err)
	}
	if rep.DryRun || !slices.Equal(sorted(rep.Added), sorted(dry.Added)) || !slices.Equal(sorted(rep.Roles), sorted(dry.Roles)) ||
		!slices.Equal(skips(rep), wantSkipped) {
		t.Fatalf("real run differs from the dry run: %+v", rep)
	}
	if uid, ok := f.owner(t, "bob@new.test"); !ok || uid != f.bob.ID {
		t.Fatalf("bob@new.test: %d %v", uid, ok)
	}
	ids, err := st.ListIdentities(ctx, f.bob.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(ids, func(i *store.Identity) bool { return i.Email == "bob@new.test" }) {
		t.Fatal("bob@new.test has no identity")
	}
	// The role name is an alias with the same destination: the account...
	if uid, ok := f.owner(t, "support@new.test"); !ok || uid != f.sup.ID {
		t.Fatalf("support@new.test: %d %v", uid, ok)
	}
	// ...or the same forwards.
	pm, _, err := st.LookupAddress(ctx, "postmaster@new.test")
	if err != nil || pm == nil || pm.UserID != 0 || pm.Kind != store.AddressAlias || !slices.Equal(pm.Forwards, []string{"ops@remote.test"}) {
		t.Fatalf("postmaster@new.test: %+v %v", pm, err)
	}
	// Names taken by someone else stay theirs.
	if uid, _ := f.owner(t, "carol@new.test"); uid != f.carol2.ID {
		t.Fatalf("carol@new.test moved to %d", uid)
	}
	if _, ok := f.owner(t, "issued@new.test"); ok {
		t.Fatal("an issued alias was given out")
	}
	if blocked("new.test") {
		t.Fatal("sign-up still blocked after the backfill")
	}

	// --- again: idempotent, everything is already there
	again, err := paired.Backfill(ctx, st, f.p, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Added) != 0 || len(again.Roles) != 0 || !slices.Equal(skips(again), wantSkipped) {
		t.Fatalf("second run: %+v", again)
	}
	// bob and support on both domains, postmaster on both (same forwards).
	if again.Already != 6 || again.Checked != 9 {
		t.Fatalf("second run counts: checked %d already %d", again.Checked, again.Already)
	}

	// The store now gives a new account its partner address itself.
	env := f.env
	env.User("eve@old.test", pw)
	if _, ok := f.owner(t, "eve@new.test"); !ok {
		t.Fatal("new account got no partner address")
	}
}

func TestBackfillPartnerMismatch(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	// postmaster@new.test forwarding somewhere else (made before the pair
	// existed: the store refuses it now) is taken, not "already".
	paired.Install(f.st, paired.Pairs{})
	if _, err := f.st.CreateAddress(ctx, store.CreateAddressParams{DomainID: f.newDom.ID, LocalPart: "postmaster",
		Kind: store.AddressAlias, Forwards: []string{"other@remote.test"}}); err != nil {
		t.Fatal(err)
	}
	paired.Install(f.st, f.p)
	rep, err := paired.Backfill(ctx, f.st, f.p, true)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(skips(rep), "postmaster@new.test<-postmaster@old.test:taken") ||
		slices.Contains(rep.Roles, "postmaster@new.test") {
		t.Fatalf("mismatched forwards: %+v", rep)
	}
}

func TestBackfillMissingAndNotPlatform(t *testing.T) {
	ctx := context.Background()
	env := apptest.Start(t)
	st := env.App.Store
	env.Domain("old.test")
	bob := env.User("bob@old.test", pw)
	// new.test exists but is not verified yet; y.test does not exist at all.
	if _, err := st.CreateDomain(ctx, store.CreateDomainParams{Name: "new.test", Kind: store.DomainPlatform}); err != nil {
		t.Fatal(err)
	}
	p, err := paired.Parse("old.test:new.test, x.test:y.test")
	if err != nil {
		t.Fatal(err)
	}
	paired.Install(st, p)
	rep, err := paired.Backfill(ctx, st, p, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := sorted(rep.Missing); !slices.Equal(got, []string{"new.test", "x.test", "y.test"}) {
		t.Fatalf("missing %v", got)
	}
	if len(rep.Added) != 0 || rep.Checked != 1 {
		t.Fatalf("added on an unverified domain: %+v", rep)
	}
	// Nothing completed: both newer domains stay closed for sign-up.
	for _, d := range []string{"new.test", "y.test"} {
		if b, err := p.SignupBlocked(ctx, st, d); err != nil || !b {
			t.Fatalf("%s unblocked: %v %v", d, b, err)
		}
	}

	// A pair with a customer's own domain is refused outright.
	if _, err := st.CreateDomain(ctx, store.CreateDomainParams{Name: "bobs.test", Kind: store.DomainUser, OwnerUserID: bob.ID, Verified: true}); err != nil {
		t.Fatal(err)
	}
	bad, err := paired.Parse("bobs.test:z.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := paired.Backfill(ctx, st, bad, true); !errors.Is(err, paired.ErrNotPlatform) {
		t.Fatalf("user domain: %v", err)
	}
}

func TestSignupBlockedSetting(t *testing.T) {
	ctx := context.Background()
	env := apptest.Start(t)
	st := env.App.Store
	p, err := paired.Parse("old.test:new.test,a.test:b.test")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		setting string
		want    map[string]bool
	}{
		{`not json`, map[string]bool{"new.test": true, "b.test": true}},
		{`["old.test:new.test"]`, map[string]bool{"new.test": false, "b.test": true}},
		{`["new.test:old.test"]`, map[string]bool{"new.test": true, "b.test": true}}, // the order matters
		{`["old.test:new.test","a.test:b.test"]`, map[string]bool{"new.test": false, "b.test": false}},
	} {
		if err := st.SetSetting(ctx, paired.SettingBackfillDone, tc.setting); err != nil {
			t.Fatal(err)
		}
		for d, want := range tc.want {
			if got, err := p.SignupBlocked(ctx, st, d); err != nil || got != want {
				t.Errorf("%s with %s: %v %v, want %v", d, tc.setting, got, err, want)
			}
			// The older domain of a pair is never blocked.
			if got, _ := p.SignupBlocked(ctx, st, p.Partner(d)); got {
				t.Errorf("%s blocked", p.Partner(d))
			}
		}
	}
}

func TestConflict(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	if _, err := paired.Backfill(ctx, f.st, f.p, false); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		local, domain string
		user          int64
		want          bool
	}{
		{"bob", "new.test", f.bob.ID, false},       // own partner
		{"BOB", "new.test", f.bob.ID, false},       // case-insensitive
		{"bob", "new.test", 0, true},               // a new account
		{"bob", "new.test", f.carol.ID, true},      // another account
		{"carol", "old.test", f.carol.ID, true},    // carol@new.test is carol2's
		{"carol", "new.test", f.carol2.ID, true},   // and carol@old.test carol's
		{"postmaster", "new.test", f.bob.ID, true}, // forward-only partner
		{"postmaster", "new.test", 0, true},        // ...for anyone
		{"issued", "old.test", f.issued.ID, true},  // issued hide-my-email alias
		{"issued", "old.test", 0, true},            //
		{"free", "old.test", 0, false},             // nothing on either side
		{"free", "new.test", f.bob.ID, false},      //
		{"bob", "other.test", f.carol.ID, false},   // not paired
		{"bob", "OLD.TEST", f.carol.ID, true},      // domain case
	} {
		got, err := f.p.Conflict(ctx, f.st, tc.local, tc.domain, tc.user)
		if err != nil || got != tc.want {
			t.Errorf("Conflict(%s@%s, %d) = %v, %v; want %v", tc.local, tc.domain, tc.user, got, err, tc.want)
		}
	}
	var zero paired.Pairs
	if got, err := zero.Conflict(ctx, f.st, "bob", "new.test", 0); got || err != nil {
		t.Fatalf("no pairs: %v %v", got, err)
	}
}

func TestAuditDetail(t *testing.T) {
	r := &paired.Report{DryRun: true, Pairs: [][2]string{{"old.test", "new.test"}}, Checked: 300, Already: 2,
		Added: []string{"a@new.test", "b@new.test"}, Roles: []string{"support@new.test"}, Missing: []string{}}
	for i := range 205 {
		r.Skipped = append(r.Skipped, paired.Skip{Address: fmt.Sprintf("u%d@new.test", i), Reason: "taken"})
	}
	d := r.AuditDetail()
	skipped := d["skipped"].([]string)
	if len(skipped) != 201 || skipped[0] != "u0@new.test (taken)" || skipped[200] != "... 5 more" {
		t.Fatalf("skipped: %d %q %q", len(skipped), skipped[0], skipped[len(skipped)-1])
	}
	// Counts only: the added addresses are not listed in the audit log.
	if d["added"] != 2 || d["checked"] != 300 || d["already"] != 2 || d["dryRun"] != true ||
		!slices.Equal(d["pairs"].([]string), []string{"old.test:new.test"}) || !slices.Equal(d["roles"].([]string), r.Roles) {
		t.Fatalf("detail: %+v", d)
	}
}

// Legacy names that are no longer valid for new addresses are reported, not
// copied; disabled addresses are left alone.
func TestBackfillInvalidAndDisabled(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	if err := f.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO addresses (domain_id, local_part, kind, user_id, created_at)
			VALUES (?, 'bob+old', 'mailbox', ?, ?)`, f.oldDom.ID, f.bob.ID, tx.Now())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	carolAddr, _, err := f.st.LookupAddress(ctx, "carol@old.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.SetAddressEnabled(ctx, carolAddr.ID, false); err != nil {
		t.Fatal(err)
	}
	rep, err := paired.Backfill(ctx, f.st, f.p, false)
	if err != nil {
		t.Fatal(err)
	}
	got := skips(rep)
	if !slices.Contains(got, "bob+old@new.test<-bob+old@old.test:invalid") ||
		slices.Contains(got, "carol@new.test<-carol@old.test:taken") {
		t.Fatalf("skipped %v", got)
	}
	// (LookupAddress would strip the tag and find bob@new.test.)
	var n int
	if err := f.st.Reader().QueryRowContext(ctx, `SELECT count(*) FROM addresses WHERE domain_id = ? AND local_part = 'bob+old'`,
		f.newDom.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("invalid name copied: %d %v", n, err)
	}
}
