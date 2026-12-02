package auth

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"uplancemail/internal/store"
)

func TestFullCostHash(t *testing.T) {
	cur, err := HashPassword("a password")
	if err != nil {
		t.Fatal(err)
	}
	c := currentHashCost()
	argon := func(m, tm uint32, p int) string {
		return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g", m, tm, p)
	}
	for stored, want := range map[string]bool{
		cur:                                  true,
		"{ARGON2ID}" + cur:                   true,
		argon(2*c.MemoryKiB, c.Time, 1):      true,
		argon(c.MemoryKiB, c.Time+1, 1):      true,
		argon(c.MemoryKiB/2, c.Time, 1):      false, // an older, cheaper profile
		argon(c.MemoryKiB, c.Time, 4):        false, // runs in parallel, finishes sooner
		argon(c.MemoryKiB, c.Time, 1)[1:]:    false,
		"$6$saltstring$svn8UoSVapNtMuq1ukKS": false,
		"{SHA512-CRYPT}$6$saltstring$x":      false,
		"$2y$10$abcdefghijklmnopqrstuv":      false,
		"":                                   false,
	} {
		if got := fullCostHash(stored); got != want {
			t.Errorf("fullCostHash(%q) = %v, want %v", stored, got, want)
		}
	}
}

// A v1 account whose hash is cheaper than the dummy check of an unknown
// login (an imported $6$ or bcrypt hash, an Argon2id hash from before the
// cost went up) pays that check on top, right password or wrong (audit:
// such accounts answered about 100 times faster over IMAP, SMTP and DAV,
// which told that they exist). Counted, not timed: every answer costs one
// check at the current cost, as for a login that names no account.
func TestCheapHashPaysTheDummyCheck(t *testing.T) {
	svc, st, alice := setup(t) // alice: an imported $6$ hash of "Hello world!"
	ctx := context.Background()
	bh, err := bcrypt.GenerateFromPassword([]byte("bcrypt password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser(ctx, store.CreateUserParams{Email: "bert@example.org", AllowV1: true, PasswordHash: string(bh)}); err != nil {
		t.Fatal(err)
	}
	ip := 0
	runs := func(login, password string, want error) int64 {
		t.Helper()
		ip++
		before := fullCostRuns.Load()
		_, err := svc.AuthenticateProtocol(ctx, "imap", login, password, fmt.Sprintf("198.51.100.%d", ip))
		if (want == nil && err != nil) || (want != nil && !errors.Is(err, want)) {
			t.Fatalf("%s with %q: %v, want %v", login, password, err, want)
		}
		return fullCostRuns.Load() - before
	}
	unknown := runs("nobody@example.org", "wrong password", ErrInvalidCredentials)
	if unknown != 1 {
		t.Fatalf("unknown login: %d checks at full cost", unknown)
	}
	check := func(what string, n int64) {
		t.Helper()
		if n != unknown {
			t.Errorf("%s: %d checks at full cost, an unknown login: %d", what, n, unknown)
		}
	}
	check("$6$, wrong", runs("alice@example.org", "wrong password", ErrInvalidCredentials))
	check("$6$, right", runs("alice@example.org", "Hello world!", nil))
	check("bcrypt, wrong", runs("bert@example.org", "wrong password", ErrInvalidCredentials))
	check("bcrypt, right", runs("bert@example.org", "bcrypt password", nil))

	// The right password replaced the $6$ hash by one at the current cost:
	// no dummy check on top any more.
	u, err := st.UserByID(ctx, alice.ID)
	if err != nil || !fullCostHash(u.PasswordHash) {
		t.Fatalf("hash after the sign-in: %q %v", u.PasswordHash, err)
	}
	check("argon2id at the current cost, wrong", runs("alice@example.org", "wrong password", ErrInvalidCredentials))
	check("argon2id at the current cost, right", runs("alice@example.org", "Hello world!", nil))

	// The cost went up since: the stored hash is an older profile.
	useCost(t, HashCost{MemoryKiB: 2 * testHashCost.MemoryKiB, Time: testHashCost.Time})
	if fullCostHash(u.PasswordHash) {
		t.Fatal("the older profile counts as full cost")
	}
	if unknown = runs("nobody@example.org", "wrong password", ErrInvalidCredentials); unknown != 1 {
		t.Fatalf("unknown login at the new cost: %d", unknown)
	}
	check("older argon2id profile, wrong", runs("alice@example.org", "wrong password", ErrInvalidCredentials))
	check("older argon2id profile, right", runs("alice@example.org", "Hello world!", nil))
}
