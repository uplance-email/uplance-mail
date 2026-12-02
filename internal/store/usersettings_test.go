package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTiersAndLimits(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	def, err := f.s.DefaultTier(ctx)
	if err != nil || def.Name != "free" || !def.IsDefault {
		t.Fatalf("default tier: %+v %v", def, err)
	}
	if f.user.TierID != def.ID || f.user.QuotaBytes != def.QuotaBytes {
		t.Fatalf("new user must get the default tier and its quota: %+v", f.user)
	}
	unl, err := f.s.CreateUser(ctx, CreateUserParams{Email: "nolimit@example.org", PasswordHash: "x", AllowV1: true, QuotaBytes: QuotaUnlimited})
	if err != nil || unl.QuotaBytes != 0 {
		t.Fatalf("QuotaUnlimited: %+v %v", unl, err)
	}

	l, err := f.s.UserLimits(ctx, f.user.ID)
	if err != nil || l.SendPerHour != def.SendPerHour || l.SendPerDay != def.SendPerDay || l.MaxRcpts != def.MaxRcpts {
		t.Fatalf("limits from tier: %+v %v", l, err)
	}
	zero := int64(0)
	if err := f.s.SetUserSendLimits(ctx, f.user.ID, &zero, nil); err != nil {
		t.Fatal(err)
	}
	if l, _ = f.s.UserLimits(ctx, f.user.ID); l.SendPerHour != 0 || l.SendPerDay != def.SendPerDay {
		t.Fatalf("override: %+v", l)
	}
	u, _ := f.s.UserByID(ctx, f.user.ID)
	if u.SendPerHour == nil || *u.SendPerHour != 0 || u.SendPerDay != nil {
		t.Fatalf("user override fields: %+v", u)
	}

	plus := &Tier{Name: "Plus", QuotaBytes: 1 << 40, SendPerHour: Unlimited, SendPerDay: 5000, MaxRcpts: 100, MaxDomains: Unlimited, MaxAliases: 200}
	if err := f.s.SaveTier(ctx, plus); err != nil || plus.ID == 0 || plus.Name != "plus" {
		t.Fatalf("create tier: %+v %v", plus, err)
	}
	if err := f.s.SaveTier(ctx, &Tier{Name: "plus"}); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate tier: %v", err)
	}
	if err := f.s.SetUserTier(ctx, f.user.ID, plus.ID, true); err != nil {
		t.Fatal(err)
	}
	if u, _ = f.s.UserByID(ctx, f.user.ID); u.TierID != plus.ID || u.QuotaBytes != 1<<40 {
		t.Fatalf("after tier change: %+v", u)
	}
	if err := f.s.DeleteTier(ctx, plus.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("tier in use must not be deletable: %v", err)
	}
	if err := f.s.DeleteTier(ctx, def.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("default tier must not be deletable: %v", err)
	}
	// Moving the default flag.
	plus.IsDefault = true
	if err := f.s.SaveTier(ctx, plus); err != nil {
		t.Fatal(err)
	}
	if d, _ := f.s.DefaultTier(ctx); d.ID != plus.ID {
		t.Fatalf("default not moved: %+v", d)
	}
	if n := f.count(`SELECT count(*) FROM tiers WHERE is_default = 1`); n != 1 {
		t.Fatalf("%d default tiers", n)
	}
}

func TestReservedNamesAndSignupSetting(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	for name, want := range map[string]bool{"postmaster": true, "Admin": true, "alice": false} {
		if got, err := f.s.IsReservedName(ctx, name); err != nil || got != want {
			t.Errorf("IsReservedName(%q) = %v, %v", name, got, err)
		}
	}
	if err := f.s.AddReservedName(ctx, "CEO", "brand"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := f.s.IsReservedName(ctx, "ceo"); !ok {
		t.Fatal("added name not reserved")
	}
	if err := f.s.DeleteReservedName(ctx, "ceo"); err != nil {
		t.Fatal(err)
	}
	if list, err := f.s.ListReservedNames(ctx); err != nil || len(list) < 20 {
		t.Fatalf("seeded names: %d %v", len(list), err)
	}
	if on, err := f.s.SignupEnabled(ctx); err != nil || !on {
		t.Fatalf("signup must default to enabled: %v %v", on, err)
	}
	if err := f.s.SetSetting(ctx, SettingSignupEnabled, "0"); err != nil {
		t.Fatal(err)
	}
	if on, _ := f.s.SignupEnabled(ctx); on {
		t.Fatal("signup switch ignored")
	}
}

func TestIdentitiesAndSendAs(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	ids, err := f.s.ListIdentities(ctx, f.user.ID)
	if err != nil || len(ids) != 1 || !ids[0].IsDefault || ids[0].Email != "alice@example.org" {
		t.Fatalf("default identity: %+v %v", ids, err)
	}
	d, _ := f.s.DomainByName(ctx, "example.org")
	if _, err := f.s.CreateAddress(ctx, CreateAddressParams{DomainID: d.ID, LocalPart: "sales", Kind: AddressAlias, UserID: f.user.ID}); err != nil {
		t.Fatal(err)
	}
	bob, _ := f.s.CreateUser(ctx, CreateUserParams{Email: "bob@example.org", PasswordHash: "x", AllowV1: true})
	own, err := f.s.CreateDomain(ctx, CreateDomainParams{Name: "alice.example", Kind: DomainUser, OwnerUserID: f.user.ID})
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]bool{
		"alice@example.org":      true,
		"Alice+shop@Example.org": true,
		"sales@example.org":      true,
		"bob@example.org":        false,
		"anything@alice.example": false, // not verified yet
		"x@remote.test":          false,
		"garbage":                false,
	} {
		if got, err := f.s.CanSendAs(ctx, f.user.ID, addr); err != nil || got != want {
			t.Errorf("CanSendAs(%q) = %v, %v; want %v", addr, got, err, want)
		}
	}
	if err := f.s.SetDomainVerified(ctx, own.ID, true); err != nil {
		t.Fatal(err)
	}
	if ok, _ := f.s.CanSendAs(ctx, f.user.ID, "anything@alice.example"); !ok {
		t.Error("the owner of a verified domain may send as any address on it")
	}
	if ok, _ := f.s.CanSendAs(ctx, bob.ID, "anything@alice.example"); ok {
		t.Error("only the owner may")
	}

	sig := &Signature{UserID: f.user.ID, Name: "Work", HTML: "<p>Alice</p>", Text: "Alice"}
	if err := f.s.SaveSignature(ctx, sig); err != nil || sig.ID == 0 {
		t.Fatalf("signature: %v", err)
	}
	id := &Identity{UserID: f.user.ID, Email: "Sales@example.org", DisplayName: "Sales", SignatureID: sig.ID, IsDefault: true}
	if err := f.s.SaveIdentity(ctx, id); err != nil || id.Email != "sales@example.org" {
		t.Fatalf("identity: %+v %v", id, err)
	}
	if err := f.s.SaveIdentity(ctx, &Identity{UserID: f.user.ID, Email: "bob@example.org"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("identity for someone else's address: %v", err)
	}
	if err := f.s.SaveIdentity(ctx, &Identity{UserID: bob.ID, Email: "bob@example.org", SignatureID: sig.ID}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign signature: %v", err)
	}
	ids, _ = f.s.ListIdentities(ctx, f.user.ID)
	if len(ids) != 2 || ids[0].ID != id.ID || !ids[0].IsDefault || ids[1].IsDefault || ids[0].SignatureID != sig.ID {
		t.Fatalf("default must have moved: %+v %+v", ids[0], ids[1])
	}
	if err := f.s.DeleteIdentity(ctx, f.user.ID, id.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("default identity must not be deletable: %v", err)
	}
	if err := f.s.DeleteSignature(ctx, f.user.ID, sig.ID); err != nil {
		t.Fatal(err)
	}
	if ids, _ = f.s.ListIdentities(ctx, f.user.ID); ids[0].SignatureID != 0 {
		t.Fatal("deleted signature still referenced")
	}

	// The owner cannot be deleted while their domain hosts other users.
	if err := f.s.SetDomainVerified(ctx, own.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.CreateUser(ctx, CreateUserParams{Email: "guest@alice.example", PasswordHash: "x", AllowV1: true}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.DeleteUser(ctx, f.user.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("deleting a domain owner with guests: %v", err)
	}
}

func TestVacationForwardingFilters(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	uid := f.user.ID

	v, err := f.s.GetVacation(ctx, uid)
	if err != nil || v.Enabled || v.IntervalDays != 7 {
		t.Fatalf("default vacation: %+v %v", v, err)
	}
	now := time.Now()
	v = &Vacation{UserID: uid, Enabled: true, Subject: "Away", BodyText: "Back soon", StartsAt: now.Add(-time.Hour), EndsAt: now.Add(time.Hour), IntervalDays: 3}
	if err := f.s.SetVacation(ctx, v); err != nil {
		t.Fatal(err)
	}
	got, _ := f.s.GetVacation(ctx, uid)
	if !got.ActiveAt(now) || got.ActiveAt(now.Add(2*time.Hour)) || got.ActiveAt(now.Add(-2*time.Hour)) || got.Subject != "Away" || got.IntervalDays != 3 {
		t.Fatalf("vacation round trip: %+v", got)
	}
	v.EndsAt = v.StartsAt.Add(-time.Minute)
	if err := f.s.SetVacation(ctx, v); !errors.Is(err, ErrInvalid) {
		t.Fatalf("inverted period: %v", err)
	}

	fw, err := f.s.GetForwarding(ctx, uid)
	if err != nil || fw.Enabled || !fw.KeepCopy || len(fw.Targets) != 0 {
		t.Fatalf("default forwarding: %+v %v", fw, err)
	}
	if err := f.s.SetForwarding(ctx, uid, true, false, []string{"A@Other.test", "b@other.test", "a@other.test"}); err != nil {
		t.Fatal(err)
	}
	fw, _ = f.s.GetForwarding(ctx, uid)
	if len(fw.Targets) != 2 || len(fw.ActiveTargets()) != 0 || fw.KeepCopy {
		t.Fatalf("unverified targets must not be active: %+v", fw)
	}
	if err := f.s.SetForwardTargetVerified(ctx, uid, "a@other.test", true); err != nil {
		t.Fatal(err)
	}
	// Replacing the list keeps the verification of targets that stay.
	if err := f.s.SetForwarding(ctx, uid, true, true, []string{"a@other.test", "c@other.test"}); err != nil {
		t.Fatal(err)
	}
	fw, _ = f.s.GetForwarding(ctx, uid)
	if act := fw.ActiveTargets(); len(fw.Targets) != 2 || len(act) != 1 || act[0] != "a@other.test" {
		t.Fatalf("after replace: %+v", fw)
	}
	if err := f.s.SetForwarding(ctx, uid, false, true, []string{"a@other.test"}); err != nil {
		t.Fatal(err)
	}
	if fw, _ = f.s.GetForwarding(ctx, uid); len(fw.ActiveTargets()) != 0 {
		t.Fatal("disabled forwarding must have no active targets")
	}

	mk := func(name string) *Filter {
		return &Filter{UserID: uid, Name: name, Enabled: true, MatchAll: true,
			Conditions: []FilterCondition{{Field: FilterFieldSubject, Op: FilterOpContains, Value: name}},
			Actions:    []FilterAction{{Type: FilterActionMove, Value: "Lists/" + name}, {Type: FilterActionMarkRead}}}
	}
	a, b, c := mk("a"), mk("b"), mk("c")
	for _, x := range []*Filter{a, b, c} {
		if err := f.s.SaveFilter(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.s.ReorderFilters(ctx, uid, []int64{c.ID, a.ID}); err != nil {
		t.Fatal(err)
	}
	b.Stop, b.Name = true, "renamed"
	if err := f.s.SaveFilter(ctx, b); err != nil {
		t.Fatal(err)
	}
	list, err := f.s.ListFilters(ctx, uid)
	if err != nil || len(list) != 3 || list[0].ID != c.ID || list[1].ID != a.ID || list[2].ID != b.ID || !list[2].Stop ||
		list[2].Name != "renamed" || list[0].Actions[0].Value != "Lists/c" || list[0].Conditions[0].Op != FilterOpContains {
		t.Fatalf("filters: %v %+v", err, list)
	}
	bad := mk("bad")
	bad.Actions = []FilterAction{{Type: "explode"}}
	if err := f.s.SaveFilter(ctx, bad); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown action: %v", err)
	}
	bad = mk("bad")
	bad.Conditions[0].Field = FilterFieldHeader
	if err := f.s.SaveFilter(ctx, bad); !errors.Is(err, ErrInvalid) {
		t.Fatalf("header condition without header name: %v", err)
	}
	other := mk("x")
	other.ID, other.UserID = a.ID, uid+100
	if err := f.s.SaveFilter(ctx, other); !errors.Is(err, ErrNotFound) {
		t.Fatalf("filters must be scoped to their user: %v", err)
	}
	if err := f.s.DeleteFilter(ctx, uid, a.ID); err != nil {
		t.Fatal(err)
	}

	if err := f.s.SetUserSetting(ctx, uid, "web.theme", "dark"); err != nil {
		t.Fatal(err)
	}
	if m, err := f.s.UserSettings(ctx, uid); err != nil || m["web.theme"] != "dark" {
		t.Fatalf("user settings: %v %v", m, err)
	}

	// Everything goes with the user.
	if err := f.s.DeleteUser(ctx, uid); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"user_filters", "user_vacation", "user_forwarding", "user_forward_targets", "user_settings", "identities"} {
		if n := f.count(`SELECT count(*) FROM ` + tbl); n != 0 {
			t.Errorf("%s: %d rows left after user deletion", tbl, n)
		}
	}
}

// A Prepared stays usable across transactions even if the blob it committed
// earlier was removed in between (expunged by the first recipient, or
// collected after a rolled-back transaction).
func TestPreparedSurvivesBlobRemoval(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	inbox := f.mailbox(SpecialInbox)
	prep, err := f.s.PrepareMessage(ctx, strings.NewReader(rawMsg("again@x", "", "Again", "body")))
	if err != nil {
		t.Fatal(err)
	}
	defer prep.Close()
	m, err := f.s.AppendMessage(ctx, AppendParams{MailboxID: inbox.ID, Message: prep})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.s.Expunge(ctx, ExpungeParams{MailboxID: inbox.ID, Sel: UIDSel{UIDs: []uint32{m.UID}}}); err != nil {
		t.Fatal(err)
	}
	if f.s.Blobs().Exists(prep.Hash) {
		t.Fatal("blob should be gone after its only message was expunged")
	}
	m2, err := f.s.AppendMessage(ctx, AppendParams{MailboxID: inbox.ID, Message: prep})
	if err != nil {
		t.Fatalf("re-append with the same Prepared: %v", err)
	}
	rc, err := f.s.OpenMessage(ctx, m2)
	if err != nil {
		t.Fatalf("blob missing after re-append: %v", err)
	}
	rc.Close()

	// Rolled-back append, GC, append again.
	boom := errors.New("boom")
	p2, _ := f.s.PrepareMessage(ctx, strings.NewReader(rawMsg("rb@x", "", "Rollback", "body")))
	defer p2.Close()
	if err := f.s.Write(ctx, func(tx *Tx) error {
		if _, err := tx.AppendMessage(ctx, AppendParams{MailboxID: inbox.ID, Message: p2}); err != nil {
			return err
		}
		return boom
	}); err != boom {
		t.Fatal(err)
	}
	if n, err := f.s.GCBlobs(ctx); err != nil || n != 1 {
		t.Fatalf("GC: %d %v", n, err)
	}
	if _, err := f.s.AppendMessage(ctx, AppendParams{MailboxID: inbox.ID, Message: p2}); err != nil || !f.s.Blobs().Exists(p2.Hash) {
		t.Fatalf("append after GC: %v", err)
	}
	if n, err := f.s.GCBlobs(ctx); err != nil || n != 0 {
		t.Fatalf("GC must not touch referenced blobs: %d %v", n, err)
	}
}

// A panic inside a write transaction (recovered further up, as the HTTP
// layer does) must roll back and leave the store usable.
func TestWriteSurvivesPanic(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected the panic to propagate")
			}
		}()
		_ = f.s.Write(ctx, func(tx *Tx) error {
			if _, err := tx.ExecContext(ctx, `UPDATE users SET display_name = 'half-written'`); err != nil {
				t.Fatal(err)
			}
			panic("bug in a feature")
		})
	}()
	done := make(chan error, 1)
	go func() { done <- f.s.SetSetting(ctx, "core.test", "1") }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("write after a panic: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("store is deadlocked after a panicking transaction")
	}
	if u, _ := f.s.UserByID(ctx, f.user.ID); u.DisplayName == "half-written" {
		t.Fatal("panicked transaction was not rolled back")
	}
}
