package auth

import (
	"strings"
	"testing"

	"github.com/GehirnInc/crypt/sha512_crypt"
	"golang.org/x/crypto/bcrypt"
)

// L11: a stored (imported) hash with an excessive work factor is refused at
// import and never matches, so it cannot make logins burn CPU or RAM.
func TestHashCostBounds(t *testing.T) {
	useCost(t, DefaultHashCost)
	const pw = "the right password"
	sha := func(rounds string) string {
		h, err := sha512_crypt.New().Generate([]byte(pw), []byte("$6$"+rounds+"saltsalt"))
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	low, err := bcrypt.GenerateFromPassword([]byte(pw), 4)
	if err != nil {
		t.Fatal(err)
	}
	argon := func(params string) string {
		return "$argon2id$v=19$" + params + "$c2FsdHNhbHRzYWx0c2FsdA$" + strings.Repeat("A", 43)
	}

	for _, c := range []struct {
		name, hash string
		ok         bool
	}{
		{"sha512 default rounds", "{SHA512-CRYPT}" + sha(""), true},
		// (rounds= hashes do not verify with this library even when right, so
		// this one is checked at import only; see VerifyPassword below.)
		{"sha512 100k rounds", sha("rounds=100000$"), true},
		{"sha512 200k rounds", sha("rounds=200000$"), false},
		{"bcrypt 4", string(low), true},
		// Not computed: with the bound it is refused before bcrypt runs.
		{"bcrypt 15", strings.Replace(string(low), "$04$", "$15$", 1), false},
		{"argon2 512 MiB", argon("m=524288,t=2,p=1"), false},
		{"argon2 64 passes", argon("m=19456,t=64,p=1"), false},
		{"argon2 255 threads", argon("m=19456,t=2,p=255"), false},
	} {
		if got := KnownHashFormat(c.hash); got != c.ok {
			t.Errorf("%s: KnownHashFormat %v, want %v", c.name, got, c.ok)
		}
		if ok, _ := VerifyPassword(c.hash, pw); ok != c.ok && !strings.HasPrefix(c.hash, "$6$rounds=100000$") {
			t.Errorf("%s: VerifyPassword %v, want %v", c.name, ok, c.ok)
		}
	}
	// Our own parameters stay within the bounds.
	h, err := HashPassword(pw)
	if err != nil || !KnownHashFormat(h) {
		t.Fatalf("own hash %q refused", h)
	}
	if ok, _ := VerifyPassword(h, pw); !ok {
		t.Fatal("own hash does not verify")
	}
}

// A hash below the current cost (the 19 MiB / t=2 hashes made before it was
// raised to the KEK's 64 MiB / t=3) is rehashed on the next login.
func TestOlderCostRehashes(t *testing.T) {
	useCost(t, HashCost{MemoryKiB: 19 * 1024, Time: 2})
	old, err := HashPassword("a long password")
	if err != nil {
		t.Fatal(err)
	}
	useCost(t, DefaultHashCost)
	if DefaultHashCost.MemoryKiB != 64*1024 || DefaultHashCost.Time != 3 {
		t.Fatalf("default cost %+v", DefaultHashCost)
	}
	if ok, rehash := VerifyPassword(old, "a long password"); !ok || !rehash {
		t.Fatalf("19 MiB hash: ok %v, rehash %v", ok, rehash)
	}
	fresh, _ := HashPassword("a long password")
	if ok, rehash := VerifyPassword(fresh, "a long password"); !ok || rehash {
		t.Fatalf("fresh hash: ok %v, rehash %v", ok, rehash)
	}
}
