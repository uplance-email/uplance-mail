package referral_test

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/referral"
	"uplancemail/internal/store"
)

func TestCanonicalAddress(t *testing.T) {
	for _, c := range []struct{ a, b string }{
		{"Me@Elsewhere.test", "me@elsewhere.test"},
		{"me+shop@elsewhere.test", "me@elsewhere.test"},
		{"j.o.e+x@googlemail.com", "joe@gmail.com"},
		{"Joe@GMail.com", "joe@gmail.com"},
	} {
		if got, want := referral.CanonicalAddress(c.a), referral.CanonicalAddress(c.b); got != want || got == "" {
			t.Errorf("%q -> %q, %q -> %q", c.a, got, c.b, want)
		}
	}
	if referral.CanonicalAddress("first.last@example.org") == referral.CanonicalAddress("firstlast@example.org") {
		t.Error("dots count outside Gmail")
	}
	if referral.CanonicalAddress("nonsense") != "" {
		t.Error("not an address")
	}
}

// A recovery address that differs from the referrer's only by case, a +tag
// or Gmail dots is the same.
func TestSameRecoveryNormalized(t *testing.T) {
	env := start(t)
	alice := env.User("alice@uplance.test", pw)
	code := myCode(t, env.Login("alice@uplance.test", pw)).Code
	exec(t, env, `UPDATE users SET recovery_email = 'alice.smith@gmail.com' WHERE id = ?`, alice.ID)
	u := signup(t, env, nil, "sock", code, "AliceSmith+farm@googlemail.com")
	if s, r := status(t, env, u); s != referral.StatusRefused || r != referral.ReasonSameRecovery {
		t.Fatalf("normalized recovery: %q %q", s, r)
	}
}

// Domain mailboxes (made by a domain owner) take no part: no code, a code
// of theirs refers nobody, and a referral with one at either end is refused.
func TestDomainMailboxExcluded(t *testing.T) {
	env := start(t)
	ctx := context.Background()
	st := env.App.Store
	ann := env.User("ann@uplance.test", pw)
	if _, err := st.CreateDomain(ctx, store.CreateDomainParams{Name: "annco.example", Kind: store.DomainUser, OwnerUserID: ann.ID, Verified: true}); err != nil {
		t.Fatal(err)
	}
	info := env.User("info@annco.example", pw)
	ic := env.Login("info@annco.example", pw)
	var d referral.DTO
	if ic.Get("/api/referral", &d); d.Available || d.Reason != "domain_mailbox" {
		t.Fatalf("domain mailbox may invite: %+v", d)
	}
	var e apptest.APIError
	if code := ic.Do(http.MethodPost, "/api/referral/code", nil, nil, &e); code != http.StatusForbidden {
		t.Fatalf("domain mailbox code: HTTP %d", code)
	}
	// A code it had before (planted) refers nobody.
	exec(t, env, `INSERT INTO referral_codes (user_id, code, created_at) VALUES (?, 'HHHHHHHH', 1)`, info.ID)
	u := signup(t, env, nil, "viainfo", "HHHHHHHH", "")
	if s, _ := status(t, env, u); s != "" {
		t.Fatalf("domain mailbox referred: %q", s)
	}
	code := myCode(t, env.Login("ann@uplance.test", pw)).Code
	friend := signup(t, env, nil, "friend", code, "")
	exec(t, env, `UPDATE referral_referrals SET referred_id = ? WHERE referred_id = ?`, info.ID, friend.ID)
	age(t, env, info, 20, true)
	evaluate(t, env)
	if s, r := status(t, env, info); s != referral.StatusRefused || r != referral.ReasonDomainMailbox {
		t.Fatalf("domain mailbox qualified: %q %q", s, r)
	}
}

// Revoke by referral id works after the invited account was deleted and
// needs a rank above both ends; staff see the page of an account below
// their rank only.
func TestAdminRevokeByIDAndRanks(t *testing.T) {
	env := start(t)
	ctx := context.Background()
	st := env.App.Store
	env.Admin("admin@uplance.test", pw)
	adm := env.Login("admin@uplance.test", pw)
	alice := env.User("alice@uplance.test", pw)
	code := myCode(t, env.Login("alice@uplance.test", pw)).Code
	base := quota(t, env, alice)
	sock := signup(t, env, nil, "sock", code, "")
	age(t, env, sock, 20, true)
	evaluate(t, env)
	if quota(t, env, alice) != base+gib {
		t.Fatalf("setup: %d", quota(t, env, alice))
	}
	if err := st.DeleteUser(ctx, sock.ID); err != nil {
		t.Fatal(err)
	}
	var u referral.AdminUserDTO
	if code := adm.Get(fmt.Sprintf("/api/admin/users/%d/referral", alice.ID), &u); code != http.StatusOK || len(u.Referrals) != 1 ||
		!u.Referrals[0].ReferredDeleted || u.Referrals[0].Status != referral.StatusQualified {
		t.Fatalf("referrer page: HTTP %d %+v", code, u)
	}
	if code := adm.Post(fmt.Sprintf("/api/admin/referrals/%d/revoke", u.Referrals[0].ID), nil, nil); code != http.StatusNoContent {
		t.Fatalf("revoke by id: HTTP %d", code)
	}
	if quota(t, env, alice) != base {
		t.Fatalf("after revoke: %d", quota(t, env, alice))
	}

	// The referrer is another administrator: an administrator cannot take
	// their bonus (same rank).
	boss := env.Admin("boss@uplance.test", pw)
	bossCode := myCode(t, env.Login("boss@uplance.test", pw)).Code
	friend := signup(t, env, nil, "friend", bossCode, "")
	age(t, env, friend, 20, true)
	evaluate(t, env)
	if code := adm.Post(fmt.Sprintf("/api/admin/users/%d/referral/revoke", friend.ID), nil, nil); code != http.StatusForbidden {
		t.Fatalf("revoke over a peer: HTTP %d", code)
	}
	if s, _ := status(t, env, friend); s != referral.StatusQualified {
		t.Fatalf("revoked anyway: %q", s)
	}

	// Support sees the referral page of customers, not of an administrator.
	sup := env.User("sup@uplance.test", pw)
	if _, err := st.SetStaffRole(ctx, sup.ID, store.RoleSupport); err != nil {
		t.Fatal(err)
	}
	sc := env.Login("sup@uplance.test", pw)
	if code := sc.Get(fmt.Sprintf("/api/admin/users/%d/referral", alice.ID), nil); code != http.StatusOK {
		t.Fatalf("support on a customer: HTTP %d", code)
	}
	if code := sc.Get(fmt.Sprintf("/api/admin/users/%d/referral", boss.ID), nil); code != http.StatusForbidden {
		t.Fatalf("support on an administrator: HTTP %d", code)
	}
}
