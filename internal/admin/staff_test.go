package admin_test

import (
	"net/http"
	"strconv"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/store"
)

// The user list shows each account's team role and filters by it; the
// smaller roles see the same list and detail as administrators.
func TestUserListRoles(t *testing.T) {
	env, root, _ := start(t)
	mod := env.User("mod@uplance.test", pw)
	sup := env.User("sup@uplance.test", pw)
	setRole(t, env, mod, store.RoleModerator)
	setRole(t, env, sup, store.RoleSupport)

	type row struct {
		Email     string `json:"email"`
		StaffRole string `json:"staffRole"`
		IsAdmin   bool   `json:"isAdmin"`
	}
	list := func(c *apptest.Client, query string) []row {
		t.Helper()
		var page struct {
			Items []row `json:"items"`
		}
		if code := c.Get("/api/admin/users"+query, &page); code != http.StatusOK {
			t.Fatalf("list %s: HTTP %d", query, code)
		}
		return page.Items
	}
	emails := func(rows []row) map[string]string {
		out := map[string]string{}
		for _, r := range rows {
			out[r.Email] = r.StaffRole
		}
		return out
	}
	for q, want := range map[string]map[string]string{
		"?role=staff":     {"root@uplance.test": "admin", "mod@uplance.test": "moderator", "sup@uplance.test": "support"},
		"?role=support":   {"sup@uplance.test": "support"},
		"?role=moderator": {"mod@uplance.test": "moderator"},
		"?role=admin":     {"root@uplance.test": "admin"},
		"?role=none":      {"ann@uplance.test": ""},
		"?admin=1":        {"root@uplance.test": "admin"},
	} {
		got := emails(list(root, q))
		if len(got) != len(want) {
			t.Errorf("%s = %v, want %v", q, got, want)
			continue
		}
		for e, r := range want {
			if role, ok := got[e]; !ok || role != r {
				t.Errorf("%s = %v, want %v", q, got, want)
			}
		}
	}
	var e apptest.APIError
	if code := root.Do(http.MethodGet, "/api/admin/users?role=boss", nil, nil, &e); code != http.StatusUnprocessableEntity || e.Error.Fields["role"] == "" {
		t.Errorf("unknown role: HTTP %d %+v", code, e)
	}

	// A moderator looks accounts up like an administrator.
	asMod := env.Login("mod@uplance.test", pw)
	if got := emails(list(asMod, "")); len(got) != 4 || got["sup@uplance.test"] != "support" {
		t.Fatalf("moderator's list: %v", got)
	}
	var detail struct {
		User struct {
			Email     string `json:"email"`
			StaffRole string `json:"staffRole"`
		} `json:"user"`
	}
	if code := asMod.Get("/api/admin/users/"+strconv.FormatInt(sup.ID, 10), &detail); code != http.StatusOK || detail.User.StaffRole != "support" {
		t.Fatalf("moderator's detail: HTTP %d %+v", code, detail)
	}
	if code := asMod.Get("/api/admin/stats", nil); code != http.StatusForbidden {
		t.Errorf("moderator reads the dashboard: HTTP %d", code)
	}

	// Roles are not set through the old switch any more.
	if code := root.Do(http.MethodPatch, "/api/admin/users/"+strconv.FormatInt(sup.ID, 10), map[string]any{"isAdmin": true}, nil, &e); code != http.StatusBadRequest ||
		e.Error.Code != "use_role" || roleOf(t, env, sup.ID) != store.RoleSupport {
		t.Errorf("isAdmin: HTTP %d %+v", code, e)
	}
}
