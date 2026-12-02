package auth

import (
	"context"
	"fmt"
	"testing"
	"time"

	"uplancemail/internal/crypt"
	"uplancemail/internal/store"
)

// Once the instance KDF is raised, accounts made before still answer their
// stored parameters. Unknown logins must answer those old parameters too
// (audit: they answered only the current default, so the old parameters
// marked an existing account).
func TestPreloginFakeKDFFollowsAccounts(t *testing.T) {
	svc, st, _ := setup(t) // alice: v1, answers the default
	ctx := context.Background()
	v2User(t, st) // carol: v2 on t=3
	old := crypt.PasswordKDF.String()
	raised := crypt.KDF{Alg: "argon2id", Time: 4, MemoryKiB: 64 * 1024, Threads: 1}.String()

	known, err := svc.Prelogin(ctx, "carol@example.org", "198.51.100.1", raised)
	if err != nil {
		t.Fatal(err)
	}
	if known.KDF != old {
		t.Fatalf("carol answers %s, want her stored %s", known.KDF, old)
	}

	seen := map[string]int{}
	for i := range 200 {
		login := fmt.Sprintf("ghost%d@example.org", i)
		a, err := svc.Prelogin(ctx, login, fmt.Sprintf("198.51.100.%d", 2+i%100), raised)
		if err != nil {
			t.Fatal(err)
		}
		b, err := svc.Prelogin(ctx, login, fmt.Sprintf("203.0.113.%d", 1+i%100), raised)
		if err != nil {
			t.Fatal(err)
		}
		if a.KDF != b.KDF || string(a.Salt) != string(b.Salt) {
			t.Fatalf("%s answers differently on a second ask", login)
		}
		seen[a.KDF]++
	}
	if len(seen) != 2 || seen[old] == 0 || seen[raised] == 0 {
		t.Fatalf("unknown logins answer %v, want both %s and %s", seen, old, raised)
	}
	// One account each: roughly half and half.
	if seen[old] < 60 || seen[raised] < 60 {
		t.Fatalf("unknown logins answer %v, want about even", seen)
	}
}

// With every account on the default, unknown logins answer the default
// (the instance never raised it; also the answer of an empty instance).
func TestPreloginFakeKDFDefault(t *testing.T) {
	svc, _, _ := setup(t)
	ctx := context.Background()
	def := crypt.PasswordKDF.String()
	for i := range 20 {
		a, err := svc.Prelogin(ctx, fmt.Sprintf("ghost%d@example.org", i), "198.51.100.1", def)
		if err != nil {
			t.Fatal(err)
		}
		if a.KDF != def {
			t.Fatalf("answers %s, want %s", a.KDF, def)
		}
	}
	if got := pickKDF([]byte("secret"), "x", nil, def); got != def {
		t.Fatalf("empty mix answers %s", got)
	}
}

// kdfsInUse counts accounts by the KDF prelogin answers them with: v1 and
// an empty stored KDF count for the default, stored text normalised.
func TestKDFsInUse(t *testing.T) {
	svc, st, _ := setup(t)
	ctx := context.Background()
	u := v2User(t, st)
	if err := st.Write(ctx, func(tx *store.Tx) error {
		return tx.SetAuthV2(ctx, u.ID, make([]byte, 16), `{"p":1,"m":65536,"t":3,"alg":"argon2id"}`, make([]byte, 32), "")
	}); err != nil {
		t.Fatal(err)
	}
	raised := crypt.KDF{Alg: "argon2id", Time: 4, MemoryKiB: 64 * 1024, Threads: 1}.String()
	set, err := svc.kdfsInUse(ctx, raised)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for _, w := range set {
		got[w.kdf] = w.n
	}
	if len(got) != 2 || got[raised] != 1 || got[crypt.PasswordKDF.String()] != 1 {
		t.Fatalf("mix %v", got)
	}

	// Cached until the TTL ends; a new default counts afresh.
	if _, err := st.CreateUser(ctx, store.CreateUserParams{Email: "dave@example.org", PasswordHash: dummyHash(), AllowV1: true}); err != nil {
		t.Fatal(err)
	}
	if set, _ = svc.kdfsInUse(ctx, raised); total(set) != 2 {
		t.Fatalf("cache not used: %v", set)
	}
	clk := time.Now().Add(kdfMixTTL + time.Second)
	svc.now = func() time.Time { return clk }
	if set, _ = svc.kdfsInUse(ctx, raised); total(set) != 3 {
		t.Fatalf("cache not refreshed: %v", set)
	}
}

func total(set []kdfWeight) (n int64) {
	for _, w := range set {
		n += w.n
	}
	return n
}

// A change of the mix moves only the logins it has to: adding a KDF moves
// logins to it, never between the others; more accounts on one KDF moves
// logins to that one only.
func TestPickKDFStable(t *testing.T) {
	secret := []byte("0123456789abcdef")
	a, b, c := `{"a"}`, `{"b"}`, `{"c"}`
	before := []kdfWeight{{a, 10}, {b, 10}}
	added := []kdfWeight{{a, 10}, {b, 10}, {c, 5}}
	grown := []kdfWeight{{a, 10}, {b, 30}}
	moved := 0
	for i := range 1000 {
		login := fmt.Sprintf("ghost%d", i)
		was := pickKDF(secret, login, before, "def")
		if now := pickKDF(secret, login, added, "def"); now != was {
			if now != c {
				t.Fatalf("%s moved %s -> %s", login, was, now)
			}
			moved++
		}
		if now := pickKDF(secret, login, grown, "def"); now != was && now != b {
			t.Fatalf("%s moved %s -> %s", login, was, now)
		}
	}
	// c holds 5 of 25: about 200 of 1000 logins.
	if moved < 120 || moved > 280 {
		t.Fatalf("%d logins moved to the new KDF, want about 200", moved)
	}
}
