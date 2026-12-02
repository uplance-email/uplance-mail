package admin_test

import (
	"context"
	"net/http"
	"strconv"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/store"
)

// Deleting a user's own domain is a change of their account: it needs a
// rank above the domain owner's.
func TestDeleteDomainRank(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("uplance.test")
	owner := env.Admin("owner@uplance.test", pw)
	admin := env.Admin("admin@uplance.test", pw)
	other := env.Admin("other@uplance.test", pw)
	ann := env.User("ann@uplance.test", pw)
	setRole(t, env, owner, store.RoleOwner)
	asOwner, asAdmin := env.Login("owner@uplance.test", pw), env.Login("admin@uplance.test", pw)

	own := func(name string, u *store.User) string {
		t.Helper()
		d, err := env.App.Store.CreateDomain(context.Background(), store.CreateDomainParams{Name: name, Kind: store.DomainUser, OwnerUserID: u.ID})
		if err != nil {
			t.Fatal(err)
		}
		return "/api/admin/domains/" + strconv.FormatInt(d.ID, 10)
	}
	del := func(c *apptest.Client, path string) (int, string) {
		var e apptest.APIError
		code := c.Do(http.MethodDelete, path, nil, nil, &e)
		return code, e.Error.Code
	}

	colleague := own("other.example", other)
	if code, ec := del(asAdmin, colleague); code != http.StatusForbidden || ec != "rank" {
		t.Fatalf("admin deleting another admin's domain: %d %q, want 403 rank", code, ec)
	}
	if code, ec := del(asAdmin, own("owner.example", owner)); code != http.StatusForbidden || ec != "rank" {
		t.Fatalf("admin deleting the owner's domain: %d %q, want 403 rank", code, ec)
	}
	if code, _ := del(asAdmin, own("ann.example", ann)); code != http.StatusNoContent {
		t.Fatalf("admin deleting a user's domain: %d, want 204", code)
	}
	if code, _ := del(asAdmin, own("admin.example", admin)); code != http.StatusNoContent {
		t.Fatalf("admin deleting their own domain: %d, want 204", code)
	}
	if code, _ := del(asOwner, colleague); code != http.StatusNoContent {
		t.Fatalf("owner deleting an admin's domain: %d, want 204", code)
	}
	if code, _ := del(asAdmin, "/api/admin/domains/"+strconv.FormatInt(env.Domain("platform.example").ID, 10)); code != http.StatusNoContent {
		t.Fatalf("admin deleting a platform domain: %d, want 204", code)
	}
}
