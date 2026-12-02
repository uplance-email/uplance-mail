package auth

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"uplancemail/internal/crypt"
	"uplancemail/internal/store"
)

// v2User adds an account on sign-in v2 to the setup of setup().
func v2User(t *testing.T, st *store.Store) *store.User {
	t.Helper()
	ctx := context.Background()
	u, err := st.CreateUser(ctx, store.CreateUserParams{Email: "carol@example.org", PasswordHash: dummyHash(), AllowV1: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Write(ctx, func(tx *store.Tx) error {
		return tx.SetAuthV2(ctx, u.ID, make([]byte, 16), `{"alg":"argon2id","t":3,"m":65536,"p":1}`, make([]byte, 32), "")
	}); err != nil {
		t.Fatal(err)
	}
	return u
}

// pendingUser adds an account waiting for its setup link: on sign-in v2,
// without a credential (store.CreateUserParams.PendingSetup).
func pendingUser(t *testing.T, st *store.Store) *store.User {
	t.Helper()
	u, err := st.CreateUser(context.Background(), store.CreateUserParams{Email: "dora@example.org", PendingSetup: true,
		AuthKDF: `{"alg":"argon2id","t":3,"m":65536,"p":1}`})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// An account waiting for its setup link signs in nowhere, and answers like
// any v2 account: prelogin gives its real salt and the stored KDF; an auth
// key, the all-zero one included, fails as a wrong key does.
func TestPendingSetupSignsInNowhere(t *testing.T) {
	svc, st, _ := setup(t)
	u := pendingUser(t, st)
	ctx := context.Background()
	if !u.SetupPending() || u.AuthVersion != 2 || len(u.AuthSalt) != 16 || u.PasswordHash != "" {
		t.Fatalf("pending account: %+v", u)
	}
	pre, err := svc.Prelogin(ctx, "dora@example.org", "198.51.100.1", crypt.PasswordKDF.String())
	if err != nil || pre.Version != 2 || string(pre.Salt) != string(u.AuthSalt) || pre.KDF != normalKDF(u.AuthKDF) {
		t.Fatalf("prelogin: %+v %v", pre, err)
	}
	for i, key := range [][]byte{make([]byte, 32), dummyVerifier[:]} {
		_, _, _, err := svc.LoginWith(ctx, "dora@example.org", Credentials{AuthKey: key}, Client{IP: fmt.Sprintf("198.51.100.%d", 10+i)})
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("sign-in with key %d: %v", i, err)
		}
	}
	if ok, err := VerifyCredential(ctx, u, "", make([]byte, 32)); ok || err != nil {
		t.Fatalf("re-authentication: %v %v", ok, err)
	}
	if _, err := svc.AuthenticateProtocol(ctx, "imap", "dora@example.org", "", "198.51.100.20"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("imap: %v", err)
	}
}

// A wrong sign-in costs the same hashing work whether the login names no
// account, an account on v1 or one on v2: the cost follows the credentials
// alone (audit: a v2 account answered {password, authKey} without the
// Argon2id an unknown login paid, a timing oracle).
func TestSignInWorkDoesNotDependOnTheAccount(t *testing.T) {
	svc, st, _ := setup(t)
	v2User(t, st)
	pendingUser(t, st)
	ctx := context.Background()
	key := make([]byte, 32)
	key[0] = 1
	shapes := map[string]Credentials{
		"password":         {Password: "wrong password"},
		"password+authKey": {Password: "wrong password", AuthKey: key},
		"authKey":          {AuthKey: key},
		"short authKey":    {AuthKey: key[:16]},
	}
	logins := []string{"nobody@example.org", "alice@example.org", "carol@example.org", "dora@example.org"}
	ip := 0
	runs := func(f func(c Client) error) int64 {
		ip++
		before := fullCostRuns.Load()
		err := f(Client{IP: fmt.Sprintf("198.51.100.%d", ip)})
		if !errors.Is(err, ErrInvalidCredentials) && !errors.Is(err, ErrPasswordRequired) {
			t.Fatalf("unexpected answer: %v", err)
		}
		return fullCostRuns.Load() - before
	}
	for name, cr := range shapes {
		want := int64(-1)
		for _, login := range logins {
			if login == "alice@example.org" && cr.Password == "" {
				continue // v1 asks for the password (docs/E2EE.md, residual oracle)
			}
			got := runs(func(c Client) error { _, _, _, err := svc.LoginWith(ctx, login, cr, c); return err })
			if want < 0 {
				want = got
			}
			if got != want {
				t.Errorf("web %s, %s: %d hash runs, unknown login: %d", name, login, got, want)
			}
		}
	}
	for _, pw := range []string{"wrong password", ""} {
		want := int64(-1)
		for _, login := range logins {
			got := runs(func(c Client) error { _, err := svc.AuthenticateProtocol(ctx, "imap", login, pw, c.IP); return err })
			if want < 0 {
				want = got
			}
			if got != want {
				t.Errorf("imap %q, %s: %d hash runs, unknown login: %d", pw, login, got, want)
			}
		}
	}
}

// The per-account backoff answers the same for a login that names no
// account as for one that does (audit: only existing accounts were slowed
// down, so a 429 told that the account exists).
func TestBackoffDoesNotRevealAccounts(t *testing.T) {
	svc, st, _ := setup(t)
	v2User(t, st)
	ctx := context.Background()
	probe := func(login string) (limited int) {
		for i := 0; i < 25; i++ {
			ip := fmt.Sprintf("192.0.2.%d", i/5+1) // 5 tries per client: under every per-client limit
			_, _, _, err := svc.Login(ctx, login, "wrong", Client{IP: ip})
			var r *RateLimitedError
			if errors.As(err, &r) {
				limited++
			} else if !errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("%s: %v", login, err)
			}
		}
		return limited
	}
	existing, unknown := probe("alice@example.org"), probe("nobody@example.org")
	if existing == 0 || existing != unknown {
		t.Fatalf("429s: existing account %d, unknown login %d", existing, unknown)
	}
	// Over a protocol too, and for another unknown name (its own bucket).
	limited := 0
	for i := 0; i < 25; i++ {
		_, err := svc.AuthenticateProtocol(ctx, "smtp", "ghost@example.org", "wrong", fmt.Sprintf("192.0.2.%d", 100+i/5))
		var r *RateLimitedError
		if errors.As(err, &r) {
			limited++
		}
	}
	if limited != existing {
		t.Fatalf("smtp: %d 429s for an unknown login, %d for an account", limited, existing)
	}
}

// Prelogin answers the KDF in crypt's own form for every login, never the
// stored text as is, so a known account and an unknown login answer alike.
func TestPreloginNormalisesKDF(t *testing.T) {
	svc, st, _ := setup(t)
	ctx := context.Background()
	u := v2User(t, st)
	if err := st.Write(ctx, func(tx *store.Tx) error {
		return tx.SetAuthV2(ctx, u.ID, make([]byte, 16), `{"p":1, "m":65536, "t":3, "alg":"argon2id", "extra":"x"}`, make([]byte, 32), "")
	}); err != nil {
		t.Fatal(err)
	}
	def := crypt.PasswordKDF.String()
	known, err := svc.Prelogin(ctx, "carol@example.org", "198.51.100.9", def)
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := svc.Prelogin(ctx, "nobody@example.org", "198.51.100.9", def)
	if err != nil {
		t.Fatal(err)
	}
	if known.KDF != def || unknown.KDF != def {
		t.Fatalf("known %s, unknown %s, want %s", known.KDF, unknown.KDF, def)
	}
}
