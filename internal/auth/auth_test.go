package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"uplancemail/internal/store"
)

func TestPasswordHashes(t *testing.T) {
	useCost(t, DefaultHashCost)
	h, err := HashPassword("correct horse")
	if err != nil || !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=1$") {
		t.Fatalf("hash %q: %v", h, err)
	}
	if ok, rehash := VerifyPassword(h, "correct horse"); !ok || rehash {
		t.Fatalf("argon2id verify: %v %v", ok, rehash)
	}
	if ok, _ := VerifyPassword(h, "wrong"); ok {
		t.Fatal("wrong password accepted")
	}
	// SHA512-crypt reference vector from Ulrich Drepper's specification.
	const sha512 = "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"
	for _, stored := range []string{sha512, "{SHA512-CRYPT}" + sha512} {
		if ok, rehash := VerifyPassword(stored, "Hello world!"); !ok || !rehash {
			t.Fatalf("sha512-crypt %q: %v %v", stored[:16], ok, rehash)
		}
		if ok, _ := VerifyPassword(stored, "Hello world"); ok {
			t.Fatal("sha512-crypt accepted a wrong password")
		}
	}
	bc, _ := bcrypt.GenerateFromPassword([]byte("pw12345678"), bcrypt.MinCost)
	for _, stored := range []string{string(bc), "{BLF-CRYPT}$2y$" + string(bc)[4:]} {
		if ok, rehash := VerifyPassword(stored, "pw12345678"); !ok || !rehash {
			t.Fatalf("bcrypt %q: %v %v", stored[:12], ok, rehash)
		}
	}
	// Weaker argon2 parameters verify but ask for an upgrade.
	weak := "$argon2id$v=19$m=1024,t=1,p=1$c29tZXNhbHQxMjM0NTY3OA$"
	if ok, _ := VerifyPassword(weak+"AAAA", "x"); ok {
		t.Fatal("garbage argon2 hash accepted")
	}
	for _, bad := range []string{"", "plain", "$1$abc$def", "$argon2id$v=19$m=0,t=1,p=1$AAAA$AAAA", "{PLAIN}secret"} {
		if ok, _ := VerifyPassword(bad, "secret"); ok {
			t.Fatalf("unsupported hash %q accepted", bad)
		}
	}
	if ValidatePassword("short") == nil || ValidatePassword("long enough") != nil {
		t.Fatal("password policy")
	}
}

func TestAppPasswordFormat(t *testing.T) {
	plain, hash, err := GenerateAppPassword()
	if err != nil || len(plain) != 29 || !looksLikeAppPassword(plain) {
		t.Fatalf("app password %q: %v", plain, err)
	}
	if HashAppPassword(strings.ToUpper(strings.ReplaceAll(plain, "-", " "))) != hash {
		t.Fatal("app password normalization")
	}
	if looksLikeAppPassword("my ordinary password") {
		t.Fatal("ordinary password mistaken for an app password")
	}
}

func setup(t *testing.T) (*Service, *store.Store, *store.User) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, store.Options{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if _, err := st.CreateDomain(ctx, store.CreateDomainParams{Name: "example.org", Kind: store.DomainPlatform, Verified: true}); err != nil {
		t.Fatal(err)
	}
	// Imported Poste.io style hash: password "Hello world!".
	u, err := st.CreateUser(ctx, store.CreateUserParams{Email: "alice@example.org", AllowV1: true,
		PasswordHash: "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"})
	if err != nil {
		t.Fatal(err)
	}
	return New(st, Options{}), st, u
}

func TestLoginSessionAndUpgrade(t *testing.T) {
	svc, st, u := setup(t)
	ctx := context.Background()
	c := Client{IP: "203.0.113.7", UserAgent: "test"}

	if _, _, _, err := svc.Login(ctx, "alice@example.org", "nope", c); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong password: %v", err)
	}
	if _, _, _, err := svc.Login(ctx, "ghost@example.org", "nope", c); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("unknown user: %v", err)
	}
	token, sess, got, err := svc.Login(ctx, "Alice@Example.org", "Hello world!", c)
	if err != nil || got.ID != u.ID || sess.CSRFToken == "" || token == "" || sess.ID == token {
		t.Fatalf("login: %v", err)
	}
	// The legacy hash was replaced by argon2id and still verifies.
	fresh, _ := st.UserByID(ctx, u.ID)
	if !strings.HasPrefix(fresh.PasswordHash, "$argon2id$") || fresh.LastLoginAt.IsZero() {
		t.Fatalf("hash not upgraded: %q", fresh.PasswordHash)
	}
	if _, _, _, err := svc.Login(ctx, "alice@example.org", "Hello world!", c); err != nil {
		t.Fatalf("login after upgrade: %v", err)
	}

	if su, ss, err := svc.Session(ctx, token); err != nil || su.ID != u.ID || ss.ID != sess.ID {
		t.Fatalf("session: %v", err)
	}
	if _, _, err := svc.Session(ctx, "forged"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("forged token: %v", err)
	}
	// Changing the password ends other sessions.
	if err := svc.SetPassword(ctx, u.ID, "short", ""); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("weak password: %v", err)
	}
	if err := svc.SetPassword(ctx, u.ID, "a new long password", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Session(ctx, token); !errors.Is(err, ErrNoSession) {
		t.Fatalf("session survived password change: %v", err)
	}
	token, _, _, err = svc.Login(ctx, "alice@example.org", "a new long password", c)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Logout(ctx, token); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Session(ctx, token); !errors.Is(err, ErrNoSession) {
		t.Fatalf("session survived logout: %v", err)
	}
	// Suspended accounts cannot log in and existing sessions stop working.
	token, _, _, _ = svc.Login(ctx, "alice@example.org", "a new long password", c)
	status := store.UserSuspended
	st.UpdateUser(ctx, u.ID, store.UserUpdate{Status: &status})
	if _, _, err := svc.Session(ctx, token); !errors.Is(err, ErrNoSession) {
		t.Fatalf("suspended user's session: %v", err)
	}
	if _, _, _, err := svc.Login(ctx, "alice@example.org", "a new long password", c); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("suspended login: %v", err)
	}
}

func TestRateLimit(t *testing.T) {
	svc, _, _ := setup(t)
	ctx := context.Background()
	svc.opts.PerClientAccount = Limit{3, time.Minute}
	c := Client{IP: "2001:db8::1"}
	for i := 0; i < 3; i++ {
		if _, _, _, err := svc.Login(ctx, "alice@example.org", "bad", c); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	var rl *RateLimitedError
	// Even the correct password is refused once limited, from the same /64.
	if _, _, _, err := svc.Login(ctx, "alice@example.org", "Hello world!", Client{IP: "2001:db8::2"}); !errors.As(err, &rl) {
		t.Fatalf("want rate limit, got %v", err)
	}
	if _, _, _, err := svc.Login(ctx, "alice@example.org", "Hello world!", Client{IP: "198.51.100.1"}); err != nil {
		t.Fatalf("other client must not be locked out: %v", err)
	}
	// The window slides.
	svc.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	if _, _, _, err := svc.Login(ctx, "alice@example.org", "Hello world!", c); err != nil {
		t.Fatalf("after window: %v", err)
	}
}

func TestProtocolAuth(t *testing.T) {
	svc, _, u := setup(t)
	ctx := context.Background()
	plain, ap, err := svc.CreateAppPassword(ctx, u.ID, "Phone")
	if err != nil || ap.ID == 0 {
		t.Fatal(err)
	}
	if got, err := svc.AuthenticateProtocol(ctx, "imap", "alice@example.org", plain, "203.0.113.7"); err != nil || got.ID != u.ID {
		t.Fatalf("app password: %v", err)
	}
	if _, err := svc.AuthenticateProtocol(ctx, "imap", "alice@example.org", "Hello world!", "203.0.113.7"); err != nil {
		t.Fatalf("account password over IMAP (migration default): %v", err)
	}
	if _, err := svc.AuthenticateProtocol(ctx, "smtp", "alice@example.org", "aaaa-bbbb-cccc-dddd-eeee-ffff", "203.0.113.7"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("unknown app password: %v", err)
	}
	svc.opts.DisableAccountPasswordForProtocols = true
	if _, err := svc.AuthenticateProtocol(ctx, "imap", "alice@example.org", "Hello world!", "203.0.113.7"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("account password must be refused when disabled: %v", err)
	}
	if err := svc.st.DeleteAppPassword(ctx, u.ID, ap.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AuthenticateProtocol(ctx, "imap", "alice@example.org", plain, "203.0.113.7"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("revoked app password: %v", err)
	}
}

// A web session slides with use, but ends SessionMaxAge after it was created.
func TestSessionMaxAge(t *testing.T) {
	svc, _, _ := setup(t)
	ctx := context.Background()
	start := time.Now()
	clk := start
	svc.now = func() time.Time { return clk }
	token, sess, _, err := svc.Login(ctx, "alice@example.org", "Hello world!", Client{IP: "203.0.113.7"})
	if err != nil {
		t.Fatal(err)
	}
	if !sess.ExpiresAt.Equal(start.Add(svc.opts.SessionTTL)) {
		t.Fatalf("first expiry: %v", sess.ExpiresAt)
	}
	// Used every 20 days, it stays valid up to the cap ...
	for day := 20; day < 90; day += 20 {
		clk = start.Add(time.Duration(day) * 24 * time.Hour)
		_, got, err := svc.Session(ctx, token)
		if err != nil {
			t.Fatalf("day %d: %v", day, err)
		}
		if limit := sess.CreatedAt.Add(SessionMaxAge); got.ExpiresAt.After(limit) {
			t.Fatalf("day %d: expiry %v past the cap %v", day, got.ExpiresAt, limit)
		}
	}
	// ... and not a moment longer, however active.
	clk = start.Add(SessionMaxAge)
	if _, _, err := svc.Session(ctx, token); !errors.Is(err, ErrNoSession) {
		t.Fatalf("after the cap: %v", err)
	}
}
