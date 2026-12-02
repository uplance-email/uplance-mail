package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/accountnum"
	"uplancemail/internal/store"
)

// The web sign-in takes the account number in any of the forms people
// write it; mail apps keep using the email address.
func TestLoginByAccountNumber(t *testing.T) {
	svc, _, u := setup(t)
	ctx := context.Background()
	c := Client{IP: "203.0.113.7", UserAgent: "test"}
	if !accountnum.Valid(u.AccountNumber) {
		t.Fatalf("new user has no account number: %q", u.AccountNumber)
	}
	grouped := accountnum.Format(u.AccountNumber)
	for _, login := range []string{
		u.AccountNumber, strings.ToLower(u.AccountNumber), grouped,
		strings.ReplaceAll(grouped, " ", "-"), " " + strings.ToLower(grouped) + "\t",
	} {
		_, sess, got, err := svc.Login(ctx, login, "Hello world!", c)
		if err != nil || sess == nil || got.ID != u.ID {
			t.Fatalf("Login(%q): %v", login, err)
		}
	}
	// A wrong password, a number nobody has, half a number.
	for _, login := range []string{u.AccountNumber, accountnum.New(), u.AccountNumber[:20]} {
		pw := "nope"
		if login != u.AccountNumber {
			pw = "Hello world!"
		}
		if _, _, _, err := svc.Login(ctx, login, pw, c); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("Login(%q, %q): %v", login, pw, err)
		}
	}
	// Mail apps sign in with the address, never with the number.
	if _, err := svc.AuthenticateProtocol(ctx, "imap", "alice@example.org", "Hello world!", "203.0.113.7"); err != nil {
		t.Fatalf("IMAP with the address: %v", err)
	}
	if _, err := svc.AuthenticateProtocol(ctx, "imap", u.AccountNumber, "Hello world!", "203.0.113.7"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("IMAP with the account number: %v", err)
	}
	// ResolveLogin is the one place that knows the identifiers.
	if got, err := svc.ResolveLogin(ctx, grouped, true); err != nil || got.ID != u.ID {
		t.Fatalf("ResolveLogin(number, web): %v", err)
	}
	if _, err := svc.ResolveLogin(ctx, u.AccountNumber, false); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("ResolveLogin(number, protocol): %v", err)
	}
}

// auth.web_email_login: on (and unset) the web sign-in still takes the email
// address; off it refuses addresses with ErrEmailLoginDisabled whether or not
// the account exists. Account numbers and mail apps are not affected.
func TestWebEmailLoginSwitch(t *testing.T) {
	svc, _, u := setup(t)
	ctx := context.Background()
	c := Client{IP: "203.0.113.8"}
	if on, err := svc.WebEmailLogin(ctx); err != nil || !on {
		t.Fatalf("default: on=%v err=%v", on, err)
	}
	if _, _, _, err := svc.Login(ctx, "alice@example.org", "Hello world!", c); err != nil {
		t.Fatalf("email while on: %v", err)
	}
	if err := svc.SetWebEmailLogin(ctx, false); err != nil {
		t.Fatal(err)
	}
	if on, _ := svc.WebEmailLogin(ctx); on {
		t.Fatal("switch did not turn off")
	}
	for _, login := range []string{"alice@example.org", "ghost@example.org"} {
		if _, _, _, err := svc.Login(ctx, login, "Hello world!", c); !errors.Is(err, ErrEmailLoginDisabled) {
			t.Fatalf("email %s while off: %v", login, err)
		}
	}
	if _, _, _, err := svc.Login(ctx, u.AccountNumber, "Hello world!", c); err != nil {
		t.Fatalf("number while email is off: %v", err)
	}
	if _, err := svc.AuthenticateProtocol(ctx, "smtp", "alice@example.org", "Hello world!", "203.0.113.8"); err != nil {
		t.Fatalf("SMTP while web email login is off: %v", err)
	}
	// Refused addresses are not guesses: they do not use up the limits.
	for range 20 {
		_, _, _, _ = svc.Login(ctx, "alice@example.org", "x", c)
	}
	if _, _, _, err := svc.Login(ctx, u.AccountNumber, "Hello world!", c); err != nil {
		t.Fatalf("number after refused addresses: %v", err)
	}
	if err := svc.SetWebEmailLogin(ctx, true); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := svc.Login(ctx, "alice@example.org", "Hello world!", c); err != nil {
		t.Fatalf("email after turning it back on: %v", err)
	}
}

// Rate limits and lockouts are kept in memory only: nothing about logins
// (client addresses, typed names, account numbers) reaches the database, and
// a restart (a new Service) forgets them.
func TestLimitsInMemoryOnly(t *testing.T) {
	svc, st, u := setup(t)
	ctx := context.Background()
	svc.opts.PerClientAccount = Limit{Max: 3, Window: 15 * time.Minute}
	c := Client{IP: "198.51.100.23"}
	for range 3 {
		if _, _, _, err := svc.Login(ctx, u.AccountNumber, "wrong", c); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("wrong password: %v", err)
		}
	}
	var rl *RateLimitedError
	if _, _, _, err := svc.Login(ctx, accountnum.Format(u.AccountNumber), "Hello world!", c); !errors.As(err, &rl) {
		t.Fatalf("fourth try on the same number (other spelling): %v", err)
	}
	if _, _, _, err := svc.Login(ctx, u.AccountNumber, "Hello world!", Client{IP: "198.51.100.24"}); err != nil {
		t.Fatalf("another client: %v", err)
	}
	if ok, _ := svc.Allow(ctx, "test:x:198.51.100.23", Limit{Max: 1, Window: time.Hour}); !ok {
		t.Fatal("empty bucket refused")
	}
	_ = svc.Hit(ctx, "test:x:198.51.100.23")
	if ok, _ := svc.Allow(ctx, "test:x:198.51.100.23", Limit{Max: 1, Window: time.Hour}); ok {
		t.Fatal("full bucket allowed")
	}

	var n int
	if err := st.Reader().QueryRowContext(ctx, `SELECT count(*) FROM rate_limit_events`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rate_limit_events has %d rows (%v): limits must stay in memory", n, err)
	}
	var tables int
	_ = st.Reader().QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE name = 'auth_known_clients'`).Scan(&tables)
	if tables != 0 {
		t.Fatal("auth_known_clients still exists")
	}

	// A restart forgets the lockout.
	fresh := New(st, Options{PerClientAccount: Limit{Max: 3, Window: 15 * time.Minute}})
	if _, _, _, err := fresh.Login(ctx, u.AccountNumber, "Hello world!", c); err != nil {
		t.Fatalf("after restart: %v", err)
	}
}
