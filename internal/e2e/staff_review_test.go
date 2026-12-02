package e2e_test

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"testing"

	"uplancemail/internal/domains"
	"uplancemail/internal/store"
)

// Forward reviews follow the ranks: a moderator decides on the forwards of
// customers' addresses and of none, never on their own or a superior's. A
// hide-my-email alias names nobody: it stays listed for the others, and
// only its own user is refused.
func TestForwardReviewRanks(t *testing.T) {
	tm := newStaffTeam(t)
	ctx := context.Background()
	st := tm.env.App.Store
	d, err := st.DomainByName(ctx, "uplance.test")
	if err != nil {
		t.Fatal(err)
	}
	review := func(local string, u *store.User, hidden bool) *store.Address {
		t.Helper()
		var uid int64
		if u != nil {
			uid = u.ID
		}
		a, err := st.CreateAddress(ctx, store.CreateAddressParams{DomainID: d.ID, LocalPart: local, Kind: store.AddressAlias, UserID: uid,
			Forwards: []string{local + "@remote.test"}})
		if err != nil {
			t.Fatal(err)
		}
		err = st.Write(ctx, func(tx *store.Tx) error {
			if _, err := tx.ExecContext(ctx, `INSERT INTO domains_forward_approvals (address_id, target, created_at, needs_review) VALUES (?, ?, 1, 1)`,
				a.ID, local+"@remote.test"); err != nil {
				return err
			}
			if hidden {
				_, err := tx.ExecContext(ctx, `INSERT INTO aliases_aliases (address_id, user_id, created_at) VALUES (?, ?, 1)`, a.ID, uid)
				return err
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	cust, mine, admins := review("cust1", tm.cust, false), review("mine1", tm.mod, false), review("adm1", tm.admin, false)
	nobody, hiddenMine, hiddenAdmin := review("none1", nil, false), review("quiet.mod", tm.mod, true), review("quiet.adm", tm.admin, true)

	listed := func(c string) []string {
		t.Helper()
		var res struct {
			Items []struct {
				Address string `json:"address"`
			} `json:"items"`
			Total int `json:"total"`
		}
		client := tm.env.Login(c+"@uplance.test", password)
		if code := client.Get("/api/admin/forward-reviews", &res); code != http.StatusOK || res.Total != len(res.Items) {
			t.Fatalf("%s lists: %d %+v", c, code, res)
		}
		var out []string
		for _, x := range res.Items {
			out = append(out, x.Address)
		}
		slices.Sort(out)
		return out
	}
	names := func(as ...*store.Address) []string {
		var out []string
		for _, a := range as {
			out = append(out, a.Email())
		}
		slices.Sort(out)
		return out
	}
	if got, want := listed("mod"), names(cust, nobody, hiddenAdmin); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("moderator's list: %v, want %v", got, want)
	}
	if got, want := listed("admin"), names(cust, mine, nobody, hiddenMine); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("admin's list: %v, want %v", got, want)
	}
	if got := listed("owner"); len(got) != 6 {
		t.Errorf("owner's list: %v", got)
	}

	mod := tm.env.Login("mod@uplance.test", password)
	decide := func(action string, a *store.Address, status int, code string) {
		t.Helper()
		wantStatus(t, "moderator "+action+" "+a.Email(), mod, http.MethodPost, "/api/admin/forward-reviews/"+action,
			map[string]any{"addressId": a.ID, "target": a.LocalPart + "@remote.test"}, status, code)
	}
	// Out of scope answers like a missing address; only one's own hidden
	// alias (which the list shows) says 403.
	for _, a := range []*store.Address{mine, admins} {
		decide("approve", a, http.StatusNotFound, "not_found")
		decide("remove", a, http.StatusNotFound, "not_found")
	}
	decide("approve", hiddenMine, http.StatusForbidden, "rank")
	decide("remove", hiddenMine, http.StatusForbidden, "rank")
	for _, a := range []*store.Address{cust, nobody, hiddenAdmin} {
		decide("approve", a, http.StatusNoContent, "")
	}
}

// An administrator manages every domain's aliases, but not those that
// deliver to the owner or another administrator.
func TestAliasOfStaffNeedsRank(t *testing.T) {
	tm := newStaffTeam(t)
	ctx := context.Background()
	st := tm.env.App.Store
	d, err := st.DomainByName(ctx, "uplance.test")
	if err != nil {
		t.Fatal(err)
	}
	alias := func(local string, u *store.User) *store.Address {
		t.Helper()
		a, err := st.CreateAddress(ctx, store.CreateAddressParams{DomainID: d.ID, LocalPart: local, Kind: store.AddressAlias, UserID: u.ID})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	path := func(a *store.Address) string { return fmt.Sprintf("/api/domains/%d/aliases/%d", d.ID, a.ID) }
	admin := tm.env.Login("admin@uplance.test", password)
	for _, u := range []*store.User{tm.owner, tm.admin2} {
		a := alias("to."+u.Email[:5], u)
		wantStatus(t, "disable an alias of "+u.Email, admin, http.MethodPut, path(a), map[string]any{"targets": []string{}, "enabled": false}, http.StatusForbidden, "")
		wantStatus(t, "delete an alias of "+u.Email, admin, http.MethodDelete, path(a), nil, http.StatusForbidden, "")
	}
	wantStatus(t, "delete an alias of the moderator", admin, http.MethodDelete, path(alias("to.mod", tm.mod)), nil, http.StatusNoContent, "")
	wantStatus(t, "delete an own alias", admin, http.MethodDelete, path(alias("to.me", tm.admin)), nil, http.StatusNoContent, "")
	owner := tm.env.Login("owner@uplance.test", password)
	wantStatus(t, "owner deletes an alias of an admin", owner, http.MethodDelete, path(alias("to.adm2", tm.admin2)), nil, http.StatusNoContent, "")
}

// Support resets the password or two-factor sign-in of customers, but not
// of one who owns or administers a domain: the reset would hand over that
// domain too. Administrators may.
func TestSupportResetSparesDomainHolders(t *testing.T) {
	tm := newStaffTeam(t)
	ctx := context.Background()
	st := tm.env.App.Store
	owner := tm.env.User("domainowner@uplance.test", password)
	dadmin := tm.env.User("domainadmin@uplance.test", password)
	d, err := st.CreateDomain(ctx, store.CreateDomainParams{Name: "shop.test", Kind: store.DomainUser, OwnerUserID: owner.ID, Verified: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := domains.GrantAdmin(ctx, st, d.ID, dadmin.ID, 0); err != nil {
		t.Fatal(err)
	}
	sup := tm.env.Login("sup@uplance.test", password)
	newPW := map[string]string{"password": "a fresh password 1"}
	for _, u := range []*store.User{owner, dadmin} {
		wantStatus(t, "password of "+u.Email, sup, http.MethodPost, userPath(u, "/password"), newPW, http.StatusForbidden, "domain_owner")
		wantStatus(t, "2fa of "+u.Email, sup, http.MethodPost, userPath(u, "/2fa/reset"), map[string]any{}, http.StatusForbidden, "domain_owner")
	}
	admin := tm.env.Login("admin@uplance.test", password)
	wantStatus(t, "admin resets the domain owner's 2FA", admin, http.MethodPost, userPath(owner, "/2fa/reset"), map[string]any{}, http.StatusOK, "")
	wantStatus(t, "admin resets the domain owner's password", admin, http.MethodPost, userPath(owner, "/password"), newPW, http.StatusNoContent, "")
	wantStatus(t, "support resets a plain customer", sup, http.MethodPost, userPath(tm.cust, "/password"), newPW, http.StatusNoContent, "")
}

// Looking accounts up does not show a colleague's or a superior's sign-ins,
// counters or passkeys, nor the audit trail (administrators' own actions
// among it) to anyone below administrator.
func TestStaffLookupPrivacy(t *testing.T) {
	tm := newStaffTeam(t)
	sup := tm.env.Login("sup@uplance.test", password)
	admin := tm.env.Login("admin@uplance.test", password)
	views := func(u *store.User) []string {
		return []string{"/api/admin/logs/users/" + itoa(u.ID) + "/activity", "/api/admin/logs/users/" + itoa(u.ID) + "/stats", userPath(u, "/2fa")}
	}
	for _, u := range []*store.User{tm.mod, tm.sup2, tm.admin, tm.owner} {
		for _, p := range views(u) {
			wantStatus(t, "support reads "+u.Email, sup, http.MethodGet, p, nil, http.StatusForbidden, "rank")
		}
	}
	for _, u := range []*store.User{tm.cust, tm.sup} {
		for _, p := range views(u) {
			wantStatus(t, "support reads "+u.Email, sup, http.MethodGet, p, nil, http.StatusOK, "")
		}
	}
	for _, p := range views(tm.admin2) {
		wantStatus(t, "admin reads another admin", admin, http.MethodGet, p, nil, http.StatusForbidden, "rank")
	}
	for _, p := range views(tm.mod) {
		wantStatus(t, "admin reads the moderator", admin, http.MethodGet, p, nil, http.StatusOK, "")
	}

	// Something in the customer's audit trail: the support reset above did
	// none, so the admin suspends and unsuspends.
	wantStatus(t, "suspend", admin, http.MethodPatch, userPath(tm.cust, ""), map[string]string{"status": store.UserSuspended, "statusReason": "Test."}, http.StatusOK, "")
	wantStatus(t, "unsuspend", admin, http.MethodPatch, userPath(tm.cust, ""), map[string]string{"status": store.UserActive}, http.StatusOK, "")
	var detail struct {
		Audit []struct {
			Action string `json:"action"`
		} `json:"audit"`
	}
	if code := sup.Get(userPath(tm.cust, ""), &detail); code != http.StatusOK || detail.Audit == nil || len(detail.Audit) != 0 {
		t.Errorf("support sees the audit trail: %d %+v", code, detail)
	}
	if code := admin.Get(userPath(tm.cust, ""), &detail); code != http.StatusOK || len(detail.Audit) == 0 {
		t.Errorf("admin's audit trail: %d %+v", code, detail)
	}
}
