package accounts_test

import (
	"net/http"
	"testing"

	"uplancemail/internal/httpapi"
)

// GET /api/session is the web app's probe: the session while signed in, 200
// {"user": null} without one (no error for a signed-out page load). GET
// /api/me keeps answering 401 to clients without a session.
func TestSessionProbe(t *testing.T) {
	env, _ := start(t)
	anon := env.Client()
	var none map[string]any
	if status := anon.Get("/api/session", &none); status != http.StatusOK {
		t.Fatalf("signed out: %d", status)
	}
	if u, ok := none["user"]; !ok || u != nil || len(none) != 1 {
		t.Fatalf("signed out answer: %+v", none)
	}
	if status := anon.Get("/api/me", nil); status != http.StatusUnauthorized {
		t.Fatalf("/api/me signed out: %d", status)
	}

	c, status, e := signup(t, env, signupReq("alice", pw))
	if status != http.StatusOK {
		t.Fatalf("signup: %d %+v", status, e)
	}
	var probe, me httpapi.SessionDTO
	if status := c.Get("/api/session", &probe); status != http.StatusOK {
		t.Fatalf("signed in: %d", status)
	}
	c.Get("/api/me", &me)
	if probe.User.Email != "alice@uplance.test" || probe.CSRFToken == "" || probe.CSRFToken != me.CSRFToken || probe.User.ID != me.User.ID {
		t.Fatalf("signed in answer: %+v, /api/me %+v", probe, me)
	}
}
