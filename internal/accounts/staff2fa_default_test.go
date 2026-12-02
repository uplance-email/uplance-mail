package accounts_test

import (
	"context"
	"net/http"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/auth"
)

// Pre-audit L4: staff need two-factor sign-in by default. An administrator
// (here the only one, the owner) without it keeps the account and can still
// turn 2FA on, but reaches no staff route until then; nobody is locked out.
func TestStaff2FARequiredByDefault(t *testing.T) {
	env := apptest.Start(t, apptest.WithStaff2FADefault())
	env.Domain("example.test")
	env.Admin("root@example.test", pw)
	root := env.Login("root@example.test", pw)

	on, err := env.App.Auth.RequireAdminMFA(context.Background())
	if err != nil || !on {
		t.Fatalf("fresh install: require 2FA = %v (%v), want on", on, err)
	}
	var e apptest.APIError
	if st := root.Do(http.MethodGet, "/api/admin/2fa/settings", nil, nil, &e); st != http.StatusForbidden || e.Error.Code != "admin_2fa_required" {
		t.Fatalf("staff route without 2FA: HTTP %d %+v", st, e)
	}
	// The account itself works, and so does the way to turn 2FA on.
	if st := root.Get("/api/me", nil); st != http.StatusOK {
		t.Fatalf("/api/me: HTTP %d", st)
	}
	if st := root.Get("/api/account/2fa", nil); st != http.StatusOK {
		t.Fatalf("2FA status: HTTP %d", st)
	}
	// An explicit "0" (the CLI's way out) turns it off.
	if err := env.App.Store.SetSetting(context.Background(), auth.SettingRequireAdminMFA, "0"); err != nil {
		t.Fatal(err)
	}
	if st := root.Get("/api/admin/2fa/settings", nil); st != http.StatusOK {
		t.Fatalf("staff route with the rule off: HTTP %d", st)
	}
}
