package accounts_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/auth"
)

// The web app makes an app password for the protocols the user picked; a
// request without scopes (an older web app, like one in a desktop app not
// yet updated) gets all of them, an empty or unknown set is refused.
func TestAppPasswordScopesAPI(t *testing.T) {
	env, _ := start(t)
	env.User("alice@uplance.test", pw)
	c := env.Login("alice@uplance.test", pw)
	ctx := context.Background()

	type answer struct {
		AppPassword struct {
			ID     int64
			Scopes []string
		}
		Password string
	}
	for _, bad := range [][]string{{}, {"pop3"}, {"imap", "web"}} {
		var e apptest.APIError
		body := map[string]any{"name": "Bad", "password": pw, "scopes": bad}
		if status := c.Do(http.MethodPost, "/api/account/app-passwords", body, nil, &e); status != http.StatusUnprocessableEntity || e.Error.Fields["scopes"] == "" {
			t.Fatalf("scopes %q: %d %+v", bad, status, e)
		}
	}

	var cal answer
	if status := c.Post("/api/account/app-passwords", map[string]any{"name": "Calendar", "password": pw, "scopes": []string{"dav"}}, &cal); status != http.StatusCreated {
		t.Fatalf("create: %d", status)
	}
	if !slices.Equal(cal.AppPassword.Scopes, []string{"dav"}) {
		t.Fatalf("scopes %v", cal.AppPassword.Scopes)
	}
	if _, err := env.App.Auth.AuthenticateProtocol(ctx, "imap", "alice@uplance.test", cal.Password, "127.0.0.1"); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("calendar app password over IMAP: %v", err)
	}
	if _, err := env.App.Auth.AuthenticateProtocol(ctx, "dav", "alice@uplance.test", cal.Password, "127.0.0.2"); err != nil {
		t.Fatalf("calendar app password over DAV: %v", err)
	}

	var old answer
	if status := c.Post("/api/account/app-passwords", map[string]string{"name": "Phone", "password": pw}, &old); status != http.StatusCreated {
		t.Fatalf("create without scopes: %d", status)
	}
	if !slices.Equal(old.AppPassword.Scopes, []string{"imap", "smtp", "dav"}) {
		t.Fatalf("default scopes %v", old.AppPassword.Scopes)
	}
	var list []struct {
		Name   string
		Scopes []string
	}
	if c.Get("/api/account/app-passwords", &list); len(list) != 2 || !slices.Equal(list[0].Scopes, []string{"dav"}) {
		t.Fatalf("list %+v", list)
	}
}
