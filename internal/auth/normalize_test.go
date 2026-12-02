package auth

import (
	"context"
	"testing"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/text/unicode/norm"
)

// "café crème" with precomposed (NFC) and decomposed (NFD) accents.
const (
	pwNFC = "café crème 2026"
	pwNFD = "café crème 2026"
)

func TestPasswordNormalisation(t *testing.T) {
	if pwNFC == pwNFD || NormalizePassword(pwNFD) != pwNFC {
		t.Fatal("test strings")
	}
	h, err := HashPassword(pwNFC)
	if err != nil {
		t.Fatal(err)
	}
	for _, pw := range []string{pwNFC, pwNFD} {
		if ok, rehash := VerifyPassword(h, pw); !ok || rehash {
			t.Errorf("hash set in NFC, typed %+q: ok=%v rehash=%v", pw, ok, rehash)
		}
	}
	// Set in NFD (the hash is of the NFC form now), typed in either.
	h, _ = HashPassword(pwNFD)
	if ok, _ := VerifyPassword(h, pwNFC); !ok {
		t.Error("hash set in NFD, typed in NFC")
	}
	if ok, _ := VerifyPassword(h, "cafe cre me 2026"); ok {
		t.Error("a different password was accepted")
	}

	// A hash made before normalisation, of the decomposed form: it is
	// accepted once as typed and then replaced (needsRehash).
	legacy, err := bcrypt.GenerateFromPassword([]byte(pwNFD), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if ok, rehash := VerifyPassword(string(legacy), pwNFD); !ok || !rehash {
		t.Errorf("legacy NFD hash: ok=%v rehash=%v", ok, rehash)
	}
}

// Over the protocol path: the account password works in either form, a
// legacy hash of the decomposed form is upgraded at its first use, and app
// passwords (server-made ASCII) are unaffected by normalisation.
func TestProtocolPasswordNormalisation(t *testing.T) {
	svc, st, u := setup(t)
	ctx := context.Background()
	legacy, _ := bcrypt.GenerateFromPassword([]byte(pwNFD), bcrypt.MinCost)
	if err := st.UpgradeUserPasswordHash(ctx, u.ID, u.PasswordHash, string(legacy)); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AuthenticateProtocol(ctx, "imap", u.Email, pwNFD, "203.0.113.7"); err != nil {
		t.Fatalf("legacy hash, typed as set: %v", err)
	}
	got, err := st.UserByID(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.PasswordHash == string(legacy) {
		t.Fatal("legacy hash not upgraded")
	}
	for _, pw := range []string{pwNFC, pwNFD} {
		if _, err := svc.AuthenticateProtocol(ctx, "imap", u.Email, pw, "203.0.113.7"); err != nil {
			t.Errorf("upgraded hash, typed %+q: %v", pw, err)
		}
	}

	for range 20 {
		plain, _, err := GenerateAppPassword()
		if err != nil {
			t.Fatal(err)
		}
		if !norm.NFC.IsNormalString(plain) || utf8.RuneCountInString(plain) != len(plain) || NormalizeAppPassword(plain) != NormalizeAppPassword(NormalizePassword(plain)) {
			t.Fatalf("app password %q is not plain ASCII", plain)
		}
	}
	plain, _, err := svc.CreateAppPassword(ctx, u.ID, "Phone")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := svc.AuthenticateProtocol(ctx, "imap", u.Email, plain, "203.0.113.8"); err != nil || got.ID != u.ID {
		t.Fatalf("app password: %v", err)
	}
}
