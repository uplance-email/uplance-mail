package domains_test

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/domains"
	"uplancemail/internal/store"
)

type mailboxDTO struct {
	ID           int64  `json:"id"`
	Email        string `json:"email"`
	QuotaBytes   int64  `json:"quotaBytes"`
	SetupPending bool   `json:"setupPending"`
	SetupURL     string `json:"setupUrl"` // once, at the creation (setup "link")
}

func mbPath(d domainDTO, uid int64, rest string) string {
	return path(d.ID, "/mailboxes/"+strconv.FormatInt(uid, 10)+rest)
}

// C1: outside forward targets only to the owner's confirmed forwarding
// addresses, capped per alias and per owner; admins exempt.
func TestAliasForwardsNeedConfirmedTargets(t *testing.T) {
	s := start(t)
	ctx := context.Background()
	st := s.env.App.Store
	d := s.addVerified(t, "fwd.example")
	ann, _ := st.UserByEmail(ctx, "ann@uplance.test")

	var e apptest.APIError
	al := map[string]any{"localPart": "spam", "targets": []string{"victim@outside.example"}}
	if code := s.c.Do(http.MethodPost, path(d.ID, "/aliases"), al, nil, &e); code != http.StatusUnprocessableEntity ||
		e.Error.Code != "forward_target_unconfirmed" || e.Error.Fields["targets"] == "" {
		t.Fatalf("unconfirmed target: HTTP %d %+v", code, e)
	}
	// Local targets need no confirmation.
	if code := s.c.Post(path(d.ID, "/aliases"), map[string]any{"localPart": "local", "targets": []string{"ann@uplance.test"}}, nil); code != http.StatusCreated {
		t.Fatalf("local target: HTTP %d", code)
	}
	// Added but not confirmed yet: still refused.
	if err := st.SetForwarding(ctx, ann.ID, false, true, []string{"victim@outside.example"}); err != nil {
		t.Fatal(err)
	}
	if code := s.c.Do(http.MethodPost, path(d.ID, "/aliases"), al, nil, &e); code != http.StatusUnprocessableEntity {
		t.Fatalf("pending target: HTTP %d", code)
	}
	targets := []string{"t1@outside.example", "t2@outside.example", "t3@outside.example", "t4@outside.example", "t5@outside.example"}
	confirmTarget(t, st, ann.ID, append(targets, "t6@outside.example")...)
	// At most 5 outside targets per alias.
	if code := s.c.Do(http.MethodPost, path(d.ID, "/aliases"), map[string]any{"localPart": "six",
		"targets": append(targets, "t6@outside.example")}, nil, &e); code != http.StatusUnprocessableEntity {
		t.Fatalf("6 targets: HTTP %d %+v", code, e)
	}
	// At most 20 per owner over all aliases.
	var first struct {
		ID int64 `json:"id"`
	}
	for i := range 4 {
		if code := s.c.Post(path(d.ID, "/aliases"), map[string]any{"localPart": "list" + strconv.Itoa(i), "targets": targets}, &first); code != http.StatusCreated {
			t.Fatalf("alias %d: HTTP %d", i, code)
		}
	}
	if code := s.c.Do(http.MethodPost, path(d.ID, "/aliases"), map[string]any{"localPart": "more", "targets": []string{"t6@outside.example"}}, nil, &e); code != http.StatusForbidden ||
		e.Error.Code != "limit_reached" {
		t.Fatalf("owner cap: HTTP %d %+v", code, e)
	}
	// Update: replacing targets within the cap is fine, unconfirmed ones are not.
	aliasPath := path(d.ID, "/aliases/"+strconv.FormatInt(first.ID, 10))
	if code := s.c.Put(aliasPath, map[string]any{"targets": []string{"t6@outside.example"}}, nil); code != http.StatusOK {
		t.Fatalf("update within cap: HTTP %d", code)
	}
	if code := s.c.Do(http.MethodPut, aliasPath, map[string]any{"targets": []string{"victim2@outside.example"}}, nil, &e); code != http.StatusUnprocessableEntity ||
		e.Error.Code != "forward_target_unconfirmed" {
		t.Fatalf("update to unconfirmed: HTTP %d %+v", code, e)
	}
	// An old alias with unconfirmed forwards cannot be switched back on.
	dom, _ := st.DomainByID(ctx, d.ID)
	old, err := st.CreateAddress(ctx, store.CreateAddressParams{DomainID: dom.ID, LocalPart: "legacy", Kind: store.AddressAlias,
		Forwards: []string{"victim3@outside.example"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetAddressEnabled(ctx, old.ID, false); err != nil {
		t.Fatal(err)
	}
	if code := s.c.Do(http.MethodPut, path(d.ID, "/aliases/"+strconv.FormatInt(old.ID, 10)), map[string]any{"enabled": true}, nil, &e); code != http.StatusUnprocessableEntity {
		t.Fatalf("re-enable legacy: HTTP %d %+v", code, e)
	}
	// Admins are exempt.
	s.env.Admin("root@uplance.test", pw)
	root := s.env.Login("root@uplance.test", pw)
	if code := root.Post(path(d.ID, "/aliases"), map[string]any{"localPart": "byadmin", "targets": []string{"anyone@outside.example"}}, nil); code != http.StatusCreated {
		t.Fatalf("admin: HTTP %d", code)
	}
}

// H3: domain mailboxes get a restricted tier, cannot add domains or
// mailboxes, draw storage from the owner's pool and count transitively.
func TestDomainMailboxesShareOwnerLimits(t *testing.T) {
	s := start(t)
	ctx := context.Background()
	st := s.env.App.Store
	d := s.addVerified(t, "pool.example")
	ann, _ := st.UserByEmail(ctx, "ann@uplance.test")
	tier, _ := st.TierByID(ctx, ann.TierID)
	pool := tier.QuotaBytes
	if pool == 0 || ann.QuotaBytes != pool {
		t.Fatalf("setup: pool %d, ann quota %d", pool, ann.QuotaBytes)
	}

	var mb mailboxDTO
	if code := s.c.Post(path(d.ID, "/mailboxes"), map[string]any{"localPart": "info"}, &mb); code != http.StatusCreated {
		t.Fatalf("mailbox: HTTP %d", code)
	}
	infoSetup := mb.SetupURL
	info, _ := st.UserByID(ctx, mb.ID)
	it, _ := st.TierByID(ctx, info.TierID)
	if it.Name != domains.MailboxTierName || it.MaxDomains != 0 || it.MaxAliases != 0 {
		t.Fatalf("mailbox tier = %+v", it)
	}
	if n, _ := domains.MaxMailboxes(ctx, st, it.ID); n != 0 {
		t.Fatalf("mailbox tier max mailboxes = %d", n)
	}
	ann, _ = st.UserByID(ctx, ann.ID)
	if mb.QuotaBytes <= 0 || ann.QuotaBytes+mb.QuotaBytes != pool {
		t.Fatalf("pool: ann %d + mailbox %d != %d", ann.QuotaBytes, mb.QuotaBytes, pool)
	}

	// No more than the pool: the rest of ann's quota cannot all be given away.
	var e apptest.APIError
	if code := s.c.Do(http.MethodPost, path(d.ID, "/mailboxes"), map[string]any{"localPart": "big", "password": pw, "quotaBytes": ann.QuotaBytes}, nil, &e); code != http.StatusUnprocessableEntity ||
		e.Error.Fields["quotaBytes"] == "" {
		t.Fatalf("over pool: HTTP %d %+v", code, e)
	}
	// Growing a mailbox takes from the owner, shrinking gives back.
	if code := s.c.Patch(mbPath(d, mb.ID, ""), map[string]any{"quotaBytes": 2 << 30}, &mb); code != http.StatusOK {
		t.Fatalf("grow: HTTP %d", code)
	}
	ann, _ = st.UserByID(ctx, ann.ID)
	if ann.QuotaBytes+mb.QuotaBytes != pool || mb.QuotaBytes != 2<<30 {
		t.Fatalf("after grow: ann %d, mailbox %d", ann.QuotaBytes, mb.QuotaBytes)
	}
	if code := s.c.Do(http.MethodPatch, mbPath(d, mb.ID, ""), map[string]any{"quotaBytes": 0}, nil, &e); code != http.StatusUnprocessableEntity {
		t.Fatalf("unlimited mailbox: HTTP %d", code)
	}

	// The mailbox cannot add domains (nor via a later tier change).
	infoC := s.env.Setup(infoSetup, pw)
	if code := infoC.Do(http.MethodPost, "/api/domains", map[string]string{"name": "sub.example"}, nil, &e); code != http.StatusForbidden ||
		e.Error.Code != "mailbox_account" {
		t.Fatalf("mailbox adds domain: HTTP %d %+v", code, e)
	}
	if err := st.SetUserTier(ctx, info.ID, ann.TierID, false); err != nil {
		t.Fatal(err)
	}
	if code := infoC.Do(http.MethodPost, "/api/domains", map[string]string{"name": "sub.example"}, nil, &e); code != http.StatusForbidden ||
		e.Error.Code != "mailbox_account" {
		t.Fatalf("mailbox (owner tier) adds domain: HTTP %d %+v", code, e)
	}

	// Legacy: a domain the mailbox owns with a mailbox on it counts for ann.
	sub, err := st.CreateDomain(ctx, store.CreateDomainParams{Name: "legacy.example", Kind: store.DomainUser, OwnerUserID: info.ID, Verified: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser(ctx, store.CreateUserParams{Email: "x@" + sub.Name, PasswordHash: "x", AllowV1: true}); err != nil {
		t.Fatal(err)
	}
	var lim struct{ Domains, Mailboxes int64 }
	s.c.Get("/api/domains/limits", &lim)
	if lim.Domains != 2 || lim.Mailboxes != 2 {
		t.Fatalf("transitive usage = %+v", lim)
	}
	// ...and cannot create mailboxes itself.
	subOwner := s.env.LoginV2("info@pool.example", pw)
	if code := subOwner.Do(http.MethodPost, path(sub.ID, "/mailboxes"), map[string]any{"localPart": "y", "password": pw}, nil, &e); code != http.StatusForbidden {
		t.Fatalf("sub-owner creates mailbox: HTTP %d %+v", code, e)
	}
	if x, _ := st.UserByEmail(ctx, "x@legacy.example"); x != nil {
		if err := st.DeleteUser(ctx, x.ID); err != nil {
			t.Fatal(err)
		}
	}

	// Deleting the mailbox gives its storage back.
	if code := s.c.Delete(mbPath(d, mb.ID, "")); code != http.StatusNoContent {
		t.Fatalf("delete: HTTP %d", code)
	}
	ann, _ = st.UserByID(ctx, ann.ID)
	if ann.QuotaBytes != pool {
		t.Fatalf("after delete: ann quota %d, want %d", ann.QuotaBytes, pool)
	}
}

// L3: owners cannot manage admins, themselves, or accounts off their domain.
func TestMailboxManagementGuards(t *testing.T) {
	s := start(t)
	ctx := context.Background()
	d := s.addVerified(t, "guard.example")
	root := s.env.Admin("root@guard.example", pw)
	bob := s.env.User("bob@uplance.test", pw)
	ann, _ := s.env.App.Store.UserByEmail(ctx, "ann@uplance.test")

	var e apptest.APIError
	if code := s.c.Do(http.MethodPost, mbPath(d, root.ID, "/password"), map[string]string{"password": "hijacked password"}, nil, &e); code != http.StatusForbidden {
		t.Fatalf("reset admin password: HTTP %d", code)
	}
	if code := s.c.Do(http.MethodPatch, mbPath(d, root.ID, ""), map[string]any{"suspended": true}, nil, &e); code != http.StatusForbidden {
		t.Fatalf("suspend admin: HTTP %d", code)
	}
	if code := s.c.Do(http.MethodDelete, mbPath(d, root.ID, ""), nil, nil, &e); code != http.StatusForbidden {
		t.Fatalf("delete admin: HTTP %d", code)
	}
	if u, _ := s.env.App.Store.UserByID(ctx, root.ID); u.Status != store.UserActive {
		t.Fatal("admin was suspended")
	}
	s.env.Login("root@guard.example", pw)
	// Accounts on other domains are not found through this domain.
	for _, uid := range []int64{bob.ID, ann.ID} {
		if code := s.c.Do(http.MethodPost, mbPath(d, uid, "/password"), map[string]string{"password": "another password"}, nil, &e); code != http.StatusNotFound {
			t.Fatalf("password of %d: HTTP %d", uid, code)
		}
		if code := s.c.Do(http.MethodPatch, mbPath(d, uid, ""), map[string]any{"suspended": true}, nil, &e); code != http.StatusNotFound {
			t.Fatalf("suspend %d: HTTP %d", uid, code)
		}
	}
}

// M7: a pending claim does not block others; whoever verifies first wins.
func TestParallelClaims(t *testing.T) {
	s := start(t)
	ctx := context.Background()
	s.env.User("bob@uplance.test", pw)
	s.env.User("carl@uplance.test", pw)
	bob := s.env.Login("bob@uplance.test", pw)
	carl := s.env.Login("carl@uplance.test", pw)

	var squat, real, third domainDTO
	if code := s.c.Post("/api/domains", map[string]string{"name": "contested.example"}, &squat); code != http.StatusCreated {
		t.Fatalf("ann: HTTP %d", code)
	}
	if code := bob.Post("/api/domains", map[string]string{"name": "contested.example"}, &real); code != http.StatusCreated {
		t.Fatalf("bob: HTTP %d", code)
	}
	if code := carl.Post("/api/domains", map[string]string{"name": "contested.example"}, &third); code != http.StatusCreated {
		t.Fatalf("carl: HTTP %d", code)
	}
	if real.VerifyToken == squat.VerifyToken || real.VerifyToken == third.VerifyToken || real.Verified || real.Name != "contested.example" {
		t.Fatalf("claims: %+v %+v %+v", squat, real, third)
	}
	var e apptest.APIError
	if code := bob.Do(http.MethodPost, "/api/domains", map[string]string{"name": "contested.example"}, nil, &e); code != http.StatusConflict ||
		e.Error.Code != "already_added" {
		t.Fatalf("bob again: HTTP %d %+v", code, e)
	}
	// Claims are private and cannot hold addresses.
	if code := s.c.Get(path(real.ID, ""), nil); code != http.StatusNotFound {
		t.Fatalf("ann sees bob's claim: HTTP %d", code)
	}
	if code := bob.Get(path(real.ID, ""), nil); code != http.StatusOK {
		t.Fatalf("bob's claim: HTTP %d", code)
	}
	if code := bob.Do(http.MethodPost, path(real.ID, "/mailboxes"), map[string]any{"localPart": "x", "password": pw}, nil, &e); code != http.StatusNotFound {
		t.Fatalf("mailbox on claim: HTTP %d", code)
	}
	var list struct{ Items []domainDTO }
	bob.Get("/api/domains", &list)
	if len(list.Items) != 1 || list.Items[0].ID != real.ID {
		t.Fatalf("bob's list = %+v", list.Items)
	}
	var lim struct{ Domains int64 }
	bob.Get("/api/domains/limits", &lim)
	if lim.Domains != 1 {
		t.Fatalf("claim not counted: %+v", lim)
	}

	// Only bob's token is published: bob wins although ann claimed first.
	s.dns.SetTXT("contested.example", real.VerifyToken)
	var res struct {
		Verified bool      `json:"verified"`
		Domain   domainDTO `json:"domain"`
	}
	if code := bob.Post(path(real.ID, "/verify"), nil, &res); code != http.StatusOK || !res.Verified || res.Domain.ID >= real.ID {
		t.Fatalf("bob verify: HTTP %d %+v", code, res)
	}
	dom, err := s.env.App.Store.DomainByName(ctx, "contested.example")
	bobU, _ := s.env.App.Store.UserByEmail(ctx, "bob@uplance.test")
	if err != nil || !dom.Verified() || dom.OwnerUserID != bobU.ID || dom.ID != res.Domain.ID {
		t.Fatalf("domain after verify = %+v %v", dom, err)
	}
	// The other claims are gone.
	if code := s.c.Get(path(squat.ID, ""), nil); code != http.StatusNotFound {
		t.Fatalf("ann's claim after loss: HTTP %d", code)
	}
	if code := carl.Get(path(third.ID, ""), nil); code != http.StatusNotFound {
		t.Fatalf("carl's claim after loss: HTTP %d", code)
	}
	if code := carl.Do(http.MethodPost, "/api/domains", map[string]string{"name": "contested.example"}, nil, &e); code != http.StatusConflict ||
		e.Error.Code != "domain_taken" {
		t.Fatalf("claim after verified: HTTP %d %+v", code, e)
	}
	// Both losers are told that the domain left their account; the winner is not.
	var told []string
	rows, _ := s.env.App.Store.Reader().QueryContext(ctx, `SELECT u.email FROM notices_items n JOIN users u ON u.id = n.user_id
		WHERE n.kind = 'domain_released' AND n.ref = 'domain:contested.example' ORDER BY u.email`)
	for rows.Next() {
		var e string
		rows.Scan(&e)
		told = append(told, e)
	}
	rows.Close()
	if strings.Join(told, ",") != "ann@uplance.test,carl@uplance.test" {
		t.Fatalf("release notices went to %v", told)
	}

	// The other way round: the first claimant verifies, parallel claims go.
	var a2, b2 domainDTO
	s.c.Post("/api/domains", map[string]string{"name": "second.example"}, &a2)
	bob.Post("/api/domains", map[string]string{"name": "second.example"}, &b2)
	s.dns.SetTXT("second.example", a2.VerifyToken)
	if code := s.c.Post(path(a2.ID, "/verify"), nil, &res); code != http.StatusOK || !res.Verified || res.Domain.ID != a2.ID {
		t.Fatalf("ann verify: HTTP %d %+v", code, res)
	}
	if code := bob.Get(path(b2.ID, ""), nil); code != http.StatusNotFound {
		t.Fatalf("bob's claim after ann won: HTTP %d", code)
	}

	// Background recheck verifies claims too.
	var c3 domainDTO
	s.c.Post("/api/domains", map[string]string{"name": "third.example"}, nil)
	carl.Post("/api/domains", map[string]string{"name": "third.example"}, &c3)
	s.dns.SetTXT("third.example", c3.VerifyToken)
	domains.RecheckNow(ctx)
	if dom, err := s.env.App.Store.DomainByName(ctx, "third.example"); err != nil || !dom.Verified() {
		t.Fatalf("recheck claim: %+v %v", dom, err)
	}
	// Removing a claim.
	var c4 domainDTO
	carl.Post("/api/domains", map[string]string{"name": "second-free.example"}, nil)
	bob.Post("/api/domains", map[string]string{"name": "second-free.example"}, &c4)
	if code := bob.Delete(path(c4.ID, "")); code != http.StatusNoContent {
		t.Fatalf("remove claim: HTTP %d", code)
	}
}
