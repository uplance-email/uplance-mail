package delivery_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/delivery"
	"uplancemail/internal/store"
)

// postmaster@ and abuse@ of every hosted domain are accepted (RFC 5321
// section 4.5.1) without a mailbox: a user domain's go to its owner, a
// platform domain's to the administrators or the configured addresses.
// Explicit addresses win, and other unknown addresses are still refused.
func TestRoleAddresses(t *testing.T) {
	env := apptest.Start(t)
	ctx := context.Background()
	st := env.App.Store
	env.Domain("example.test")
	admin := env.Admin("admin@example.test", "pw-admin-123456")
	owner := env.User("owner@example.test", "pw-owner-123456")
	other := env.User("other@example.test", "pw-other-123456")
	if _, err := st.CreateDomain(ctx, store.CreateDomainParams{Name: "owned.test", Kind: store.DomainUser,
		OwnerUserID: owner.ID, Verified: true}); err != nil {
		t.Fatal(err)
	}
	dl := env.App.Delivery
	users := func(rcpt string) []int64 {
		t.Helper()
		r, err := dl.Resolve(ctx, rcpt)
		if err != nil {
			t.Fatalf("%s: %v", rcpt, err)
		}
		return r.Users
	}

	for _, rcpt := range []string{"postmaster@example.test", "Abuse@EXAMPLE.test"} {
		if got := users(rcpt); !slices.Equal(got, []int64{admin.ID}) {
			t.Errorf("%s -> %v, want the admin %d", rcpt, got, admin.ID)
		}
	}
	if got := users("postmaster@owned.test"); !slices.Equal(got, []int64{owner.ID}) {
		t.Errorf("user domain postmaster -> %v, want the owner %d", got, owner.ID)
	}
	for _, rcpt := range []string{"nobody@example.test", "postmaster+x@example.test", "hostmaster@owned.test"} {
		if _, err := dl.Resolve(ctx, rcpt); !errors.Is(err, delivery.ErrNoSuchUser) {
			t.Errorf("%s: %v, want ErrNoSuchUser", rcpt, err)
		}
	}
	if _, err := dl.Resolve(ctx, "postmaster@remote.test"); !errors.Is(err, delivery.ErrNotLocal) {
		t.Errorf("remote postmaster: %v", err)
	}

	// The platform default is a setting.
	if err := st.SetSetting(ctx, store.SettingRoleAddresses, "other@example.test"); err != nil {
		t.Fatal(err)
	}
	if got := users("abuse@example.test"); !slices.Equal(got, []int64{other.ID}) {
		t.Errorf("configured target -> %v", got)
	}
	if err := st.SetSetting(ctx, store.SettingRoleAddresses, "off"); err != nil {
		t.Fatal(err)
	}
	if _, err := dl.Resolve(ctx, "postmaster@example.test"); !errors.Is(err, delivery.ErrNoSuchUser) {
		t.Errorf("off: %v", err)
	}
	if got := users("postmaster@owned.test"); !slices.Equal(got, []int64{owner.ID}) {
		t.Errorf("user domain with platform off -> %v", got)
	}

	// An explicit address wins.
	dom, err := st.DomainByName(ctx, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateAddress(ctx, store.CreateAddressParams{DomainID: dom.ID, LocalPart: "postmaster",
		Kind: store.AddressAlias, UserID: owner.ID}); err != nil {
		t.Fatal(err)
	}
	if got := users("postmaster@example.test"); !slices.Equal(got, []int64{owner.ID}) {
		t.Errorf("explicit alias -> %v", got)
	}

	// Over SMTP the RCPT is accepted and the mail lands in the inbox.
	if err := st.DeleteSetting(ctx, store.SettingRoleAddresses); err != nil {
		t.Fatal(err)
	}
	msg := "From: r@remote.test\r\nTo: abuse@example.test\r\nSubject: report\r\n\r\nspam seen\r\n"
	if err := env.SMTPSend("r@remote.test", []string{"abuse@example.test"}, msg); err != nil {
		t.Fatalf("SMTP to abuse@: %v", err)
	}
	mb, err := st.MailboxBySpecialUse(ctx, admin.ID, store.SpecialInbox)
	if err != nil {
		t.Fatal(err)
	}
	if ms, err := st.ListMessages(ctx, store.ListParams{MailboxID: mb.ID}); err != nil || len(ms) != 1 {
		t.Fatalf("admin inbox: %d messages, %v", len(ms), err)
	}
}
