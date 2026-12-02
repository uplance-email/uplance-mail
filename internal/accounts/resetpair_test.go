package accounts_test

import (
	"context"
	"net/http"
	"strconv"
	"testing"

	_ "uplancemail/internal/admin" // POST /api/admin/users/{id}/password
	"uplancemail/internal/apptest"
	"uplancemail/internal/store"
)

// Pre-audit L4 (rest): one support member must not take a customer account
// over alone. After the team reset one factor (password or 2FA), the other
// needs an administrator for a week.
func TestStaffResetPairNeedsAdmin(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	env.Admin("root@example.test", pw)
	sup := env.User("sup@example.test", pw)
	if _, err := env.App.Store.SetStaffRole(context.Background(), sup.ID, store.RoleSupport); err != nil {
		t.Fatal(err)
	}
	ann := env.User("ann@example.test", pw)
	bob := env.User("bob@example.test", pw)
	support := env.Login("sup@example.test", pw)
	root := env.Login("root@example.test", pw)
	path := func(u *store.User, what string) string {
		return "/api/admin/users/" + strconv.FormatInt(u.ID, 10) + what
	}
	newPw := map[string]string{"password": "a fresh long password 42"}

	// Password first, then 2FA.
	if st := support.Post(path(ann, "/password"), newPw, nil); st != http.StatusNoContent {
		t.Fatalf("support password reset: HTTP %d", st)
	}
	var e apptest.APIError
	if st := support.Do(http.MethodPost, path(ann, "/2fa/reset"), map[string]any{}, nil, &e); st != http.StatusForbidden || e.Error.Code != "reset_needs_admin" {
		t.Fatalf("support 2FA reset after a password reset: HTTP %d %+v", st, e)
	}
	if st := root.Post(path(ann, "/2fa/reset"), map[string]any{}, nil); st != http.StatusOK {
		t.Fatalf("administrator 2FA reset: HTTP %d", st)
	}

	// 2FA first, then the password.
	if st := support.Post(path(bob, "/2fa/reset"), map[string]any{}, nil); st != http.StatusOK {
		t.Fatalf("support 2FA reset: HTTP %d", st)
	}
	e = apptest.APIError{}
	if st := support.Do(http.MethodPost, path(bob, "/password"), newPw, nil, &e); st != http.StatusForbidden || e.Error.Code != "reset_needs_admin" {
		t.Fatalf("support password reset after a 2FA reset: HTTP %d %+v", st, e)
	}
	if st := root.Post(path(bob, "/password"), newPw, nil); st != http.StatusNoContent {
		t.Fatalf("administrator password reset: HTTP %d", st)
	}
}
