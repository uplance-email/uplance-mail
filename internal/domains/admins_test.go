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

type listedDomain struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Role        string `json:"role"`
	VerifyToken string `json:"verifyToken"`
}

func listDomains(t *testing.T, c *apptest.Client) map[string]listedDomain {
	t.Helper()
	var page struct {
		Items []listedDomain `json:"items"`
	}
	if code := c.Get("/api/domains", &page); code != http.StatusOK {
		t.Fatalf("list domains: HTTP %d", code)
	}
	out := map[string]listedDomain{}
	for _, d := range page.Items {
		out[d.Name] = d
	}
	return out
}

func wantCode(t *testing.T, what string, got, want int) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: HTTP %d, want %d", what, got, want)
	}
}

func auditCount(t *testing.T, st *store.Store, action string) int {
	t.Helper()
	var n int
	if err := st.Reader().QueryRow(`SELECT count(*) FROM audit_log WHERE action = ?`, action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

type myInvite struct {
	ID       int64  `json:"id"`
	DomainID int64  `json:"domainId"`
	Domain   string `json:"domain"`
}

// myInvites lists c's pending invitations.
func myInvites(t *testing.T, c *apptest.Client) []myInvite {
	t.Helper()
	var page struct {
		Items []myInvite `json:"items"`
	}
	if code := c.Get("/api/domains/invites", &page); code != http.StatusOK {
		t.Fatalf("my invites: HTTP %d", code)
	}
	return page.Items
}

// grantVia has by invite email to domain id and invitee accept it.
func grantVia(t *testing.T, by, invitee *apptest.Client, id int64, email string) {
	t.Helper()
	wantCode(t, "invite "+email, by.Post(path(id, "/admins"), map[string]string{"email": email}, nil), http.StatusAccepted)
	for _, v := range myInvites(t, invitee) {
		if v.DomainID == id {
			wantCode(t, "accept "+email, invitee.Post("/api/domains/invites/"+strconv.FormatInt(v.ID, 10)+"/accept", nil, nil), http.StatusOK)
			return
		}
	}
	t.Fatalf("%s got no invitation", email)
}

// The owner of a user domain adds an administrator, who then manages the
// domain's mailboxes and aliases within the owner's limits, but nothing
// beyond the domain; removal revokes access at once.
func TestDomainAdminOnUserDomain(t *testing.T) {
	s := start(t)
	ctx := context.Background()
	st := s.env.App.Store
	d := s.addVerified(t, "team.example")
	other := s.addVerified(t, "other.example")
	ann, _ := st.UserByEmail(ctx, "ann@uplance.test")
	s.env.User("bob@uplance.test", pw)
	bob := s.env.Login("bob@uplance.test", pw)
	bobU, _ := st.UserByEmail(ctx, "bob@uplance.test")

	// Before the grant bob sees nothing of the domain.
	wantCode(t, "bob before grant", bob.Get(path(d.ID, "/mailboxes"), nil), http.StatusNotFound)

	// Only the owner (or a global admin) grants; bad targets are refused.
	var e apptest.APIError
	wantCode(t, "owner as admin", s.c.Do(http.MethodPost, path(d.ID, "/admins"), map[string]string{"email": "ann@uplance.test"}, nil, &e), http.StatusUnprocessableEntity)
	grantVia(t, s.c, bob, d.ID, "bob@uplance.test")
	wantCode(t, "add bob twice", s.c.Do(http.MethodPost, path(d.ID, "/admins"), map[string]string{"email": "bob@uplance.test"}, nil, &e), http.StatusConflict)
	if auditCount(t, st, "domain.admin.add") != 1 {
		t.Fatal("grant not audited")
	}
	var admins struct {
		Items []struct {
			UserID  int64  `json:"userId"`
			Email   string `json:"email"`
			AddedBy string `json:"addedBy"`
		} `json:"items"`
	}
	if code := s.c.Get(path(d.ID, "/admins"), &admins); code != http.StatusOK || len(admins.Items) != 1 ||
		admins.Items[0].Email != "bob@uplance.test" || admins.Items[0].AddedBy != "ann@uplance.test" {
		t.Fatalf("admins: HTTP %d %+v", code, admins)
	}

	// bob's domain list shows the domain with role admin, without the verify token.
	ld := listDomains(t, bob)
	if got := ld["team.example"]; got.Role != domains.RoleAdmin || got.VerifyToken != "" {
		t.Fatalf("bob's list: %+v", ld)
	}
	if _, ok := ld["other.example"]; ok {
		t.Fatal("bob lists a domain he does not administer")
	}
	if got := listDomains(t, s.c)["team.example"]; got.Role != domains.RoleOwner {
		t.Fatalf("ann's role: %+v", got)
	}
	wantCode(t, "bob views dns", bob.Get(path(d.ID, "/dns"), nil), http.StatusOK)
	var lim struct {
		Role          string `json:"role"`
		MaxQuotaBytes int64  `json:"maxQuotaBytes"`
	}
	if code := bob.Get(path(d.ID, "/limits"), &lim); code != http.StatusOK || lim.Role != domains.RoleAdmin {
		t.Fatalf("limits: HTTP %d %+v", code, lim)
	}

	// bob manages mailboxes, within ann's storage pool.
	var mb mailboxDTO
	wantCode(t, "bob creates mailbox", bob.Post(path(d.ID, "/mailboxes"), map[string]any{"localPart": "info", "password": pw, "quotaBytes": 100 << 20}, &mb), http.StatusCreated)
	info, _ := st.UserByID(ctx, mb.ID)
	it, _ := st.TierByID(ctx, info.TierID)
	if it.Name != domains.MailboxTierName {
		t.Fatalf("mailbox tier %q", it.Name)
	}
	annAfter, _ := st.UserByID(ctx, ann.ID)
	if annAfter.QuotaBytes != ann.QuotaBytes-100<<20 {
		t.Fatalf("pool not charged: %d -> %d", ann.QuotaBytes, annAfter.QuotaBytes)
	}
	tier, _ := st.TierByID(ctx, ann.TierID)
	wantCode(t, "quota over the pool", bob.Do(http.MethodPatch, mbPath(d, mb.ID, ""), map[string]any{"quotaBytes": tier.QuotaBytes * 2}, nil, &e), http.StatusUnprocessableEntity)
	wantCode(t, "quota within", bob.Patch(mbPath(d, mb.ID, ""), map[string]any{"quotaBytes": 200 << 20}, nil), http.StatusOK)
	wantCode(t, "suspend", bob.Patch(mbPath(d, mb.ID, ""), map[string]any{"suspended": true}, nil), http.StatusOK)
	wantCode(t, "unsuspend", bob.Patch(mbPath(d, mb.ID, ""), map[string]any{"suspended": false}, nil), http.StatusOK)
	wantCode(t, "password", bob.Post(mbPath(d, mb.ID, "/password"), map[string]any{"password": "another good password"}, nil), http.StatusNoContent)

	// Aliases, with the confirmed-target rule for outside forwards.
	var al struct {
		ID int64 `json:"id"`
	}
	wantCode(t, "alias", bob.Post(path(d.ID, "/aliases"), map[string]any{"localPart": "hello", "targets": []string{"info@team.example"}}, &al), http.StatusCreated)
	wantCode(t, "catch-all", bob.Post(path(d.ID, "/aliases"), map[string]any{"localPart": "*", "targets": []string{"info@team.example"}}, nil), http.StatusCreated)
	if code := bob.Do(http.MethodPost, path(d.ID, "/aliases"), map[string]any{"localPart": "out", "targets": []string{"x@outside.example"}}, nil, &e); code != http.StatusUnprocessableEntity ||
		e.Error.Code != "forward_target_unconfirmed" {
		t.Fatalf("unconfirmed forward: HTTP %d %+v", code, e)
	}
	confirmTarget(t, st, ann.ID, "x@outside.example")
	wantCode(t, "forward confirmed by owner", bob.Post(path(d.ID, "/aliases"), map[string]any{"localPart": "out", "targets": []string{"x@outside.example"}}, nil), http.StatusCreated)
	wantCode(t, "alias update", bob.Put(path(d.ID, "/aliases/"+strconv.FormatInt(al.ID, 10)), map[string]any{"targets": []string{"info@team.example"}, "enabled": false}, nil), http.StatusOK)

	// Never: the domain itself, its admins, other domains.
	wantCode(t, "delete domain", bob.Delete(path(d.ID, "")), http.StatusNotFound)
	wantCode(t, "verify", bob.Post(path(d.ID, "/verify"), nil, nil), http.StatusNotFound)
	s.env.User("carl@uplance.test", pw)
	wantCode(t, "grant more", bob.Do(http.MethodPost, path(d.ID, "/admins"), map[string]string{"email": "carl@uplance.test"}, nil, &e), http.StatusForbidden)
	wantCode(t, "other domain", bob.Get(path(other.ID, "/mailboxes"), nil), http.StatusNotFound)
	// "+" is subaddressing, never part of a new address.
	if code := bob.Do(http.MethodPost, path(d.ID, "/mailboxes"), map[string]any{"localPart": "info+x", "password": pw}, nil, &e); code != http.StatusUnprocessableEntity ||
		!strings.Contains(e.Error.Fields["localPart"], "+") {
		t.Fatalf("mailbox with plus: HTTP %d %+v", code, e)
	}
	if code := bob.Do(http.MethodPost, path(d.ID, "/aliases"), map[string]any{"localPart": "info+y", "targets": []string{"info@team.example"}}, nil, &e); code != http.StatusUnprocessableEntity ||
		!strings.Contains(e.Error.Fields["localPart"], "+") {
		t.Fatalf("alias with plus: HTTP %d %+v", code, e)
	}
	wantCode(t, "other domain create", bob.Do(http.MethodPost, path(other.ID, "/mailboxes"), map[string]any{"localPart": "x", "password": pw}, nil, &e), http.StatusNotFound)

	// Protected accounts: other domain admins, the owner, global admins, himself.
	var mb2 mailboxDTO
	wantCode(t, "owner creates mailbox", s.c.Post(path(d.ID, "/mailboxes"), map[string]any{"localPart": "boss", "password": pw, "quotaBytes": 50 << 20}, &mb2), http.StatusCreated)
	boss := s.env.Setup(mb2.SetupURL, pw)
	grantVia(t, s.c, boss, d.ID, "boss@team.example")
	if code := bob.Do(http.MethodPost, mbPath(d, mb2.ID, "/password"), map[string]any{"password": "taken over password"}, nil, &e); code != http.StatusForbidden ||
		e.Error.Code != "protected_account" {
		t.Fatalf("reset a fellow admin: HTTP %d %+v", code, e)
	}
	wantCode(t, "suspend a fellow admin", bob.Do(http.MethodPatch, mbPath(d, mb2.ID, ""), map[string]any{"suspended": true}, nil, &e), http.StatusForbidden)
	wantCode(t, "delete a fellow admin", bob.Do(http.MethodDelete, mbPath(d, mb2.ID, ""), nil, nil, &e), http.StatusForbidden)
	wantCode(t, "remove a fellow admin", bob.Do(http.MethodDelete, path(d.ID, "/admins/"+strconv.FormatInt(mb2.ID, 10)), nil, nil, &e), http.StatusForbidden)
	// An alias that delivers to a protected account stays untouched.
	var bossAl struct {
		ID int64 `json:"id"`
	}
	wantCode(t, "owner alias to boss", s.c.Post(path(d.ID, "/aliases"), map[string]any{"localPart": "ceo", "targets": []string{"boss@team.example"}}, &bossAl), http.StatusCreated)
	wantCode(t, "repoint protected alias", bob.Do(http.MethodPut, path(d.ID, "/aliases/"+strconv.FormatInt(bossAl.ID, 10)), map[string]any{"targets": []string{"bob@uplance.test"}}, nil, &e), http.StatusForbidden)
	// A global admin's mailbox on the domain.
	var mb3 mailboxDTO
	wantCode(t, "owner creates mailbox 3", s.c.Post(path(d.ID, "/mailboxes"), map[string]any{"localPart": "ops", "password": pw, "quotaBytes": 50 << 20}, &mb3), http.StatusCreated)
	yes := true
	if err := st.UpdateUser(ctx, mb3.ID, store.UserUpdate{IsAdmin: &yes}); err != nil {
		t.Fatal(err)
	}
	wantCode(t, "reset global admin", bob.Do(http.MethodPost, mbPath(d, mb3.ID, "/password"), map[string]any{"password": "taken over password"}, nil, &e), http.StatusForbidden)
	wantCode(t, "delete global admin", bob.Do(http.MethodDelete, mbPath(d, mb3.ID, ""), nil, nil, &e), http.StatusForbidden)

	wantCode(t, "delete mailbox", bob.Delete(mbPath(d, mb.ID, "")), http.StatusNoContent)
	if auditCount(t, st, "domain.mailbox.delete") != 1 {
		t.Fatal("delete not audited")
	}
	var role string
	if err := st.Reader().QueryRow(`SELECT json_extract(detail, '$.role') FROM audit_log WHERE action = 'domain.mailbox.delete'`).Scan(&role); err != nil || role != domains.RoleAdmin {
		t.Fatalf("audit role %q %v", role, err)
	}

	// Removal revokes access immediately.
	wantCode(t, "remove bob", s.c.Delete(path(d.ID, "/admins/"+strconv.FormatInt(bobU.ID, 10))), http.StatusNoContent)
	wantCode(t, "bob after removal", bob.Get(path(d.ID, "/mailboxes"), nil), http.StatusNotFound)
	wantCode(t, "bob after removal (write)", bob.Do(http.MethodPost, path(d.ID, "/mailboxes"), map[string]any{"localPart": "late", "password": pw}, nil, &e), http.StatusNotFound)
	if _, ok := listDomains(t, bob)["team.example"]; ok {
		t.Fatal("removed admin still lists the domain")
	}
	// A domain admin may resign.
	wantCode(t, "resign", boss.Delete(path(d.ID, "/admins/"+strconv.FormatInt(mb2.ID, 10))), http.StatusNoContent)
	wantCode(t, "after resign", boss.Get(path(d.ID, "/mailboxes"), nil), http.StatusNotFound)

	// Someone else's domain: no grants.
	wantCode(t, "carl grants on ann's domain", s.env.Login("carl@uplance.test", pw).Do(http.MethodPost, path(d.ID, "/admins"),
		map[string]string{"email": "carl@uplance.test"}, nil, &e), http.StatusNotFound)
}

// A global admin makes a user domain admin of a platform domain; the
// platform tier's limits and the reserved names apply.
func TestDomainAdminOnPlatformDomain(t *testing.T) {
	s := start(t)
	ctx := context.Background()
	st := s.env.App.Store
	plat, err := st.DomainByName(ctx, "uplance.test")
	if err != nil {
		t.Fatal(err)
	}
	pd := domainDTO{ID: plat.ID}
	s.addVerified(t, "anns.example") // ann owns a domain: protected
	s.env.Admin("root@uplance.test", pw)
	root := s.env.Login("root@uplance.test", pw)
	s.env.User("dave@uplance.test", pw)
	dave := s.env.Login("dave@uplance.test", pw)
	daveU, _ := st.UserByEmail(ctx, "dave@uplance.test")
	s.env.User("eve@uplance.test", pw)
	eve, _ := st.UserByEmail(ctx, "eve@uplance.test")
	ann, _ := st.UserByEmail(ctx, "ann@uplance.test")
	rootU, _ := st.UserByEmail(ctx, "root@uplance.test")

	var e apptest.APIError
	// Ordinary users cannot grant on a platform domain.
	wantCode(t, "ann grants", s.c.Do(http.MethodPost, path(plat.ID, "/admins"), map[string]string{"email": "ann@uplance.test"}, nil, &e), http.StatusNotFound)
	wantCode(t, "dave before", dave.Get(path(plat.ID, "/mailboxes"), nil), http.StatusNotFound)
	grantVia(t, root, dave, plat.ID, "dave@uplance.test")
	if got := listDomains(t, dave)["uplance.test"]; got.Role != domains.RoleAdmin {
		t.Fatalf("dave's list: %+v", got)
	}

	// Mailboxes on the platform domain, within the platform tier.
	tier, _ := st.DefaultTier(ctx)
	var mb mailboxDTO
	wantCode(t, "create", dave.Post(path(plat.ID, "/mailboxes"), map[string]any{"localPart": "desk", "password": pw}, &mb), http.StatusCreated)
	nu, _ := st.UserByID(ctx, mb.ID)
	if nu.TierID != tier.ID || (tier.QuotaBytes > 0 && nu.QuotaBytes != tier.QuotaBytes) {
		t.Fatalf("new mailbox: tier %d quota %d (tier %d, %d)", nu.TierID, nu.QuotaBytes, tier.ID, tier.QuotaBytes)
	}
	if tier.QuotaBytes > 0 {
		wantCode(t, "quota over tier", dave.Do(http.MethodPatch, mbPath(pd, mb.ID, ""), map[string]any{"quotaBytes": tier.QuotaBytes + 1}, nil, &e), http.StatusUnprocessableEntity)
	}
	wantCode(t, "reserved name", dave.Do(http.MethodPost, path(plat.ID, "/mailboxes"), map[string]any{"localPart": "postmaster", "password": pw}, nil, &e), http.StatusUnprocessableEntity)
	wantCode(t, "reserved alias", dave.Do(http.MethodPost, path(plat.ID, "/aliases"), map[string]any{"localPart": "abuse", "targets": []string{"dave@uplance.test"}}, nil, &e), http.StatusUnprocessableEntity)
	wantCode(t, "alias", dave.Post(path(plat.ID, "/aliases"), map[string]any{"localPart": "team", "targets": []string{"desk@uplance.test"}}, nil), http.StatusCreated)
	wantCode(t, "unconfirmed forward", dave.Do(http.MethodPost, path(plat.ID, "/aliases"), map[string]any{"localPart": "fw", "targets": []string{"y@outside.example"}}, nil, &e), http.StatusUnprocessableEntity)
	confirmTarget(t, st, daveU.ID, "y@outside.example")
	wantCode(t, "own confirmed forward", dave.Post(path(plat.ID, "/aliases"), map[string]any{"localPart": "fw", "targets": []string{"y@outside.example"}}, nil), http.StatusCreated)

	// Ordinary accounts on the domain: managed. Protected ones: not.
	wantCode(t, "suspend eve", dave.Patch(mbPath(pd, eve.ID, ""), map[string]any{"suspended": true}, nil), http.StatusOK)
	wantCode(t, "reset ann (owns a domain)", dave.Do(http.MethodPost, mbPath(pd, ann.ID, "/password"), map[string]any{"password": "taken over password"}, nil, &e), http.StatusForbidden)
	wantCode(t, "reset root", dave.Do(http.MethodPost, mbPath(pd, rootU.ID, "/password"), map[string]any{"password": "taken over password"}, nil, &e), http.StatusForbidden)
	wantCode(t, "own quota", dave.Do(http.MethodPatch, mbPath(pd, daveU.ID, ""), map[string]any{"quotaBytes": 1 << 40}, nil, &e), http.StatusForbidden)
	wantCode(t, "delete platform domain", dave.Delete(path(plat.ID, "")), http.StatusNotFound)

	// The platform tier's mailbox limit binds what administrators create.
	if err := domains.SetMaxMailboxes(ctx, st, tier.ID, 1); err != nil {
		t.Fatal(err)
	}
	if code := dave.Do(http.MethodPost, path(plat.ID, "/mailboxes"), map[string]any{"localPart": "second", "password": pw}, nil, &e); code != http.StatusForbidden ||
		e.Error.Code != "limit_reached" {
		t.Fatalf("platform limit: HTTP %d %+v", code, e)
	}
	// Global admins stay unrestricted.
	wantCode(t, "root creates", root.Post(path(plat.ID, "/mailboxes"), map[string]any{"localPart": "second", "password": pw}, nil), http.StatusCreated)

	// Revocation by the global admin.
	wantCode(t, "revoke", root.Delete(path(plat.ID, "/admins/"+strconv.FormatInt(daveU.ID, 10))), http.StatusNoContent)
	wantCode(t, "dave after", dave.Get(path(plat.ID, "/mailboxes"), nil), http.StatusNotFound)
}
