package admin_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// switchV2 signs in like the browser to an account on sign-in v1: the auth
// key alone is a 409 password_required, then the password along with it
// switches the account to v2 (docs/E2EE.md, "Retiring v1").
func switchV2(t *testing.T, env *apptest.Env, login, password string) {
	t.Helper()
	c := env.Client()
	var pre struct {
		Salt []byte          `json:"salt"`
		KDF  json.RawMessage `json:"kdf"`
	}
	if code := c.Post("/api/auth/prelogin", map[string]string{"login": login}, &pre); code != http.StatusOK {
		t.Fatalf("prelogin %s: HTTP %d", login, code)
	}
	body := map[string]any{"login": login, "authKey": env.AuthKey(password, pre.Salt, pre.KDF)}
	var e apptest.APIError
	if code := c.Do(http.MethodPost, "/api/auth/login", body, nil, &e); code != http.StatusConflict || e.Error.Code != "password_required" {
		t.Fatalf("auth key alone for a v1 account: HTTP %d %+v", code, e)
	}
	body["password"] = password
	var sess httpapi.SessionDTO
	if code := c.Do(http.MethodPost, "/api/auth/login", body, &sess, &e); code != http.StatusOK {
		t.Fatalf("switching sign-in %s: HTTP %d %+v", login, code, e)
	}
}

// TestSignInV1Count: the overview counts the accounts still on sign-in v1
// that switch at their next web sign-in, and the users list filters them,
// for administrators only. A switched account and an exempt one (DMARC
// report mailbox, stays on v1 by design) are not counted.
func TestSignInV1Count(t *testing.T) {
	env, root, ann := start(t)
	ctx := context.Background()
	env.User("bea@uplance.test", pw)
	env.User("dmarc@uplance.test", pw)

	type page struct {
		Items []user `json:"items"`
	}
	check := func(want int64, emails ...string) {
		t.Helper()
		var s struct {
			SignInV1 int64 `json:"signInV1"`
		}
		if code := root.Get("/api/admin/stats", &s); code != http.StatusOK || s.SignInV1 != want {
			t.Fatalf("stats: HTTP %d, signInV1 = %d, want %d", code, s.SignInV1, want)
		}
		var p page
		if code := root.Get("/api/admin/users?signin=v1", &p); code != http.StatusOK || len(p.Items) != len(emails) {
			t.Fatalf("users?signin=v1: HTTP %d, %+v, want %v", code, p.Items, emails)
		}
		for _, e := range emails {
			found := false
			for _, u := range p.Items {
				found = found || u.Email == e
			}
			if !found {
				t.Fatalf("users?signin=v1 = %+v, want %v", p.Items, emails)
			}
		}
	}
	// apptest's accounts are on v1 (a password hash).
	check(4, "root@uplance.test", "ann@uplance.test", "bea@uplance.test", "dmarc@uplance.test")

	if err := env.App.Store.SetSetting(ctx, "dmarcreports.mailboxes", `["dmarc@uplance.test"]`); err != nil {
		t.Fatal(err)
	}
	check(3, "root@uplance.test", "ann@uplance.test", "bea@uplance.test")

	switchV2(t, env, "bea@uplance.test", pw)
	if u, err := env.App.Store.UserByEmail(ctx, "bea@uplance.test"); err != nil || u.AuthVersion != 2 {
		t.Fatalf("bea after the switch: %+v %v", u, err)
	}
	check(2, "root@uplance.test", "ann@uplance.test")

	// An account made with a setup link waits on v2 without a credential.
	var created struct {
		SetupURL string `json:"setupUrl"`
	}
	if code := root.Post("/api/admin/users", map[string]any{"email": "cleo@uplance.test", "setup": "link"}, &created); code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("create with setup link: HTTP %d", code)
	}
	check(2, "root@uplance.test", "ann@uplance.test")

	if code := root.Get("/api/admin/users?signin=v3", nil); code != http.StatusBadRequest && code != http.StatusUnprocessableEntity {
		t.Errorf("signin=v3: HTTP %d", code)
	}
	if code := ann.Get("/api/admin/users?signin=v1", nil); code != http.StatusForbidden {
		t.Errorf("user GET users?signin=v1: HTTP %d", code)
	}
	// A moderator sees the users list but not the overview, nor this filter.
	setRole(t, env, env.User("mod@uplance.test", pw), store.RoleModerator)
	if code := env.Login("mod@uplance.test", pw).Get("/api/admin/users?signin=v1", nil); code != http.StatusForbidden {
		t.Errorf("moderator GET users?signin=v1: HTTP %d", code)
	}
}
