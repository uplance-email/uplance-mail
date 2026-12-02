package store

import (
	"context"
	"errors"
	"testing"
)

// New accounts are on sign-in v2: a password hash needs AllowV1; an account
// waiting for its setup has a salt and nothing to sign in with, until
// CompleteSetup gives it the browser's credential, once.
func TestPendingSetupAccount(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.s.CreateUser(ctx, CreateUserParams{Email: "v1@example.org", PasswordHash: "x"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("v1 account without AllowV1: %v", err)
	}
	if _, err := f.s.CreateUser(ctx, CreateUserParams{Email: "both@example.org", PendingSetup: true, PasswordHash: "x", AllowV1: true}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("pending account with a hash: %v", err)
	}
	u, err := f.s.CreateUser(ctx, CreateUserParams{Email: "neu@example.org", PendingSetup: true, AuthKDF: `{"alg":"argon2id"}`})
	if err != nil {
		t.Fatal(err)
	}
	if !u.SetupPending() || u.AuthVersion != 2 || len(u.AuthSalt) != 16 || len(u.AuthVerifier) != 0 || u.PasswordHash != "" {
		t.Fatalf("pending account: %+v", u)
	}
	if f.user.SetupPending() {
		t.Fatal("a v1 account counts as waiting for its setup")
	}
	// No v1 password for it, ever (ChangeUserPassword refuses v2 accounts).
	if err := f.s.SetUserPassword(ctx, u.ID, "hash"); !errors.Is(err, ErrAuthV2) {
		t.Fatalf("v1 password on a pending account: %v", err)
	}
	salt, verifier := make([]byte, 16), make([]byte, 32)
	salt[0], verifier[0] = 1, 2
	complete := func() error {
		return f.s.Write(ctx, func(tx *Tx) error { return tx.CompleteSetup(ctx, u.ID, salt, `{"alg":"argon2id"}`, verifier) })
	}
	if err := complete(); err != nil {
		t.Fatal(err)
	}
	got, _ := f.s.UserByID(ctx, u.ID)
	if got.SetupPending() || string(got.AuthVerifier) != string(verifier) || string(got.AuthSalt) != string(salt) || got.AuthEpoch != u.AuthEpoch+1 {
		t.Fatalf("after setup: %+v", got)
	}
	if err := complete(); !errors.Is(err, ErrSetupDone) {
		t.Fatalf("second setup: %v", err)
	}
	if err := f.s.Write(ctx, func(tx *Tx) error { return tx.CompleteSetup(ctx, f.user.ID, salt, "", verifier) }); !errors.Is(err, ErrSetupDone) {
		t.Fatalf("setup of a v1 account: %v", err)
	}
	if err := f.s.Write(ctx, func(tx *Tx) error { return tx.CompleteSetup(ctx, 9999, salt, "", verifier) }); !errors.Is(err, ErrNotFound) {
		t.Fatalf("setup of no account: %v", err)
	}
}

// The first password someone else sets checks the account in its own write
// (TakeSetup): after the setup link it is refused and writes nothing, also
// for an exempt account's v1 hash (SetExemptInitialPassword).
func TestInitialPasswordAfterSetup(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	u, err := f.s.CreateUser(ctx, CreateUserParams{Email: "neu@example.org", PendingSetup: true})
	if err != nil {
		t.Fatal(err)
	}
	salt, verifier := make([]byte, 16), make([]byte, 32)
	verifier[0] = 7
	if err := f.s.Write(ctx, func(tx *Tx) error { return tx.CompleteSetup(ctx, u.ID, salt, "", verifier) }); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Write(ctx, func(tx *Tx) error { return tx.TakeSetup(ctx, u.ID) }); !errors.Is(err, ErrSetupDone) {
		t.Fatalf("take after setup: %v", err)
	}
	if err := f.s.SetExemptInitialPassword(ctx, u.ID, "hash"); !errors.Is(err, ErrSetupDone) {
		t.Fatalf("exempt first password after setup: %v", err)
	}
	if got, _ := f.s.UserByID(ctx, u.ID); got.PasswordHash != "" || string(got.AuthVerifier) != string(verifier) {
		t.Fatalf("the setup credential was overwritten: %+v", got)
	}
	// While it waits, the exempt first password is written.
	v, _ := f.s.CreateUser(ctx, CreateUserParams{Email: "dmarc@example.org", PendingSetup: true})
	if err := f.s.SetExemptInitialPassword(ctx, v.ID, "hash"); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.s.UserByID(ctx, v.ID); got.PasswordHash != "hash" || got.SetupPending() {
		t.Fatalf("exempt first password: %+v", got)
	}
}
