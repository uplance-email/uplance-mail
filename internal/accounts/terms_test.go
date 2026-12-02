package accounts_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"uplancemail/internal/legal/terms"
)

// A sign-up stores the version of the terms it accepted and when (no other
// data); a page that showed other terms is sent back to read them again.
func TestSignupStoresTermsVersion(t *testing.T) {
	env, _ := start(t)
	var cfg struct{ TermsVersion string }
	if env.Client().Get("/api/auth/signup/config", &cfg); cfg.TermsVersion != terms.Version {
		t.Fatalf("config terms version %q", cfg.TermsVersion)
	}
	b := signupReq("stale", pw)
	b["termsVersion"] = "1999-01-01"
	if _, status, e := signup(t, env, b); status != http.StatusUnprocessableEntity || e.Error.Fields["acceptTerms"] == "" {
		t.Fatalf("stale terms: %d %+v", status, e)
	}
	before := time.Now().Add(-time.Second)
	b = signupReq("carla", pw)
	b["termsVersion"] = terms.Version
	if _, status, e := signup(t, env, b); status != http.StatusOK {
		t.Fatalf("signup: %d %+v", status, e)
	}
	u, err := env.App.Store.UserByEmail(context.Background(), "carla@uplance.test")
	if err != nil {
		t.Fatal(err)
	}
	a, err := env.App.Store.LatestTermsAcceptance(context.Background(), u.ID)
	if err != nil || a == nil || a.Version != terms.Version || a.AcceptedAt.Before(before) || a.AcceptedAt.After(time.Now()) {
		t.Fatalf("acceptance: %+v %v", a, err)
	}
	// An older page without the field accepted the current terms.
	if _, status, e := signup(t, env, signupReq("dora", pw)); status != http.StatusOK {
		t.Fatalf("signup without a version: %d %+v", status, e)
	}
	var n int
	env.App.Store.Reader().QueryRowContext(context.Background(), `SELECT count(*) FROM user_terms`).Scan(&n)
	if n != 2 {
		t.Errorf("acceptances: %d", n)
	}
}
