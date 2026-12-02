package accounts_test

import (
	"context"
	"net/http"
	"testing"

	"uplancemail/internal/store"
)

// A self-service change and a recovery reset both revoke app passwords.
func TestPasswordChangeVsResetAppPasswords(t *testing.T) {
	env, out := start(t)
	ctx := context.Background()
	// An account still on sign-in v1 (made before v2; sign-up makes none).
	u := env.User("alice@uplance.test", pw)
	addr := "alice@elsewhere.test"
	if err := env.App.Store.UpdateUser(ctx, u.ID, store.UserUpdate{RecoveryEmail: &addr}); err != nil {
		t.Fatal(err)
	}
	c := env.Login("alice@uplance.test", pw)
	appPw, _, err := env.App.Auth.CreateAppPassword(ctx, u.ID, "phone")
	if err != nil {
		t.Fatal(err)
	}

	if status := c.Post("/api/auth/password", map[string]string{"currentPassword": pw, "newPassword": "a changed password"}, nil); status != http.StatusNoContent {
		t.Fatalf("change: %d", status)
	}
	if status := c.Get("/api/me", nil); status != http.StatusOK {
		t.Fatalf("current session ended by the change: %d", status)
	}
	if _, err := env.App.Auth.AuthenticateProtocol(ctx, "imap", "alice@uplance.test", appPw, "192.0.2.1"); err == nil {
		t.Fatal("app password still works after a self-service change")
	}
	if appPw, _, err = env.App.Auth.CreateAppPassword(ctx, u.ID, "phone"); err != nil {
		t.Fatal(err)
	}

	anon := env.Client()
	if status := anon.Post("/api/auth/recover", map[string]string{"email": "alice@uplance.test"}, nil); status != http.StatusNoContent {
		t.Fatalf("recover: %d", status)
	}
	_, token := out.waitToken(t, "alice@elsewhere.test", 1)
	if status := anon.Post("/api/auth/recover/reset", map[string]string{"token": token, "password": "a recovered password"}, nil); status != http.StatusOK {
		t.Fatalf("reset: %d", status)
	}
	if aps, _ := env.App.Store.ListAppPasswords(ctx, u.ID); len(aps) != 0 {
		t.Fatalf("%d app passwords survived the recovery reset", len(aps))
	}
	if _, err := env.App.Auth.AuthenticateProtocol(ctx, "imap", "alice@uplance.test", appPw, "192.0.2.1"); err == nil {
		t.Fatal("app password still works after the recovery reset")
	}
	if status := c.Get("/api/me", nil); status != http.StatusUnauthorized {
		t.Fatalf("old session survived the reset: %d", status)
	}
}
