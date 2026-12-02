package auth

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"uplancemail/internal/store"
)

// An app password signs in to the protocols it was made for and to no other
// (audit P-I3): one made for a calendar app does not open the mailbox over
// IMAP or send mail over SMTP. The refusal is a wrong password.
func TestAppPasswordScopes(t *testing.T) {
	svc, st, u := setup(t)
	ctx := context.Background()

	davOnly, ap, err := svc.CreateAppPassword(ctx, u.ID, "calendar", store.ScopeDAV)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ap.Scopes, []string{store.ScopeDAV}) {
		t.Fatalf("scopes %v", ap.Scopes)
	}
	all, _, err := svc.CreateAppPassword(ctx, u.ID, "phone")
	if err != nil {
		t.Fatal(err)
	}
	mail, _, err := svc.CreateAppPassword(ctx, u.ID, "mail", store.ScopeSMTP, store.ScopeIMAP, store.ScopeIMAP)
	if err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct {
		pw, proto string
		ok        bool
	}{
		{davOnly, "dav", true}, {davOnly, "imap", false}, {davOnly, "smtp", false},
		{all, "dav", true}, {all, "imap", true}, {all, "smtp", true},
		{mail, "imap", true}, {mail, "smtp", true}, {mail, "dav", false},
	} {
		_, err := svc.AuthenticateProtocol(ctx, tc.proto, "alice@example.org", tc.pw, fmt.Sprintf("198.51.100.%d", i+1))
		if tc.ok && err != nil {
			t.Errorf("%d: %s refused: %v", i, tc.proto, err)
		}
		if !tc.ok && !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("%d: %s: %v, want ErrInvalidCredentials", i, tc.proto, err)
		}
	}

	list, err := st.ListAppPasswords(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, ap := range list {
		got[ap.Name] = ap.Scopes
	}
	if !slices.Equal(got["mail"], []string{"imap", "smtp"}) || !slices.Equal(got["phone"], store.AppScopes) {
		t.Fatalf("stored scopes %v", got)
	}

	for _, bad := range [][]string{{"pop3"}, {"imap", "web"}, {""}} {
		if _, _, err := svc.CreateAppPassword(ctx, u.ID, "bad", bad...); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("scopes %q: %v", bad, err)
		}
	}
	if _, err := store.NormalizeAppScopes(nil); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("no scope accepted: %v", err)
	}
}

// An app password from before scopes existed keeps signing in everywhere.
func TestAppPasswordScopesDefaultForOldRows(t *testing.T) {
	svc, st, u := setup(t)
	ctx := context.Background()
	plain, hash, err := GenerateAppPassword()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO app_passwords (user_id, name, secret_hash, created_at) VALUES (?, 'old', ?, 0)`, u.ID, hash)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for i, proto := range store.AppScopes {
		if _, err := svc.AuthenticateProtocol(ctx, proto, "alice@example.org", plain, fmt.Sprintf("198.51.100.%d", i+1)); err != nil {
			t.Errorf("%s: %v", proto, err)
		}
	}
}

// Failed attempts under one login name do not slow down a sign-in under
// another (audit P-I5): a mail app retrying a stale password on the address
// leaves the web sign-in with the account number alone, and that sign-in
// answers like one of an unknown account number.
func TestAccountBackoffPerLoginName(t *testing.T) {
	svc, _, u := setup(t)
	ctx := context.Background()
	limited := false
	for i := 0; i < 40 && !limited; i++ {
		_, err := svc.AuthenticateProtocol(ctx, "imap", "alice@example.org", "wrong", fmt.Sprintf("192.0.2.%d", i/5+1))
		var r *RateLimitedError
		if errors.As(err, &r) {
			limited = true
		} else if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatal(err)
		}
	}
	if !limited {
		t.Fatal("the address was never limited: the test proves nothing")
	}
	c := Client{IP: "203.0.113.50"}
	if _, _, _, err := svc.Login(ctx, u.AccountNumber, "wrong", c); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("account number after failures on the address: %v, want ErrInvalidCredentials", err)
	}
	if _, _, _, err := svc.Login(ctx, u.AccountNumber, "Hello world!", c); err != nil {
		t.Fatalf("right password under the account number: %v", err)
	}
}

// The account-wide bucket still caps a guesser who spreads over many login
// names: with the per-name buckets fresh, it alone answers "slow down".
func TestAccountWideBackoff(t *testing.T) {
	svc, _, u := setup(t)
	ctx := context.Background()
	wide := accountWide(svc.opts.PerAccount)
	soft := wide.Max / 10
	now := svc.now()
	for range soft {
		if _, err := svc.mem.reserve(now, []check{{accountBucket(u.ID), wide, true}}); err != nil {
			t.Fatal(err)
		}
	}
	_, err := svc.AuthenticateProtocol(ctx, "imap", "alice@example.org", "wrong", "192.0.2.77")
	var r *RateLimitedError
	if !errors.As(err, &r) {
		t.Fatalf("after %d failures over other names: %v, want RateLimitedError", soft, err)
	}
}
