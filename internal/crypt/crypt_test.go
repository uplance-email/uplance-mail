package crypt

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func TestKeySealOpen(t *testing.T) {
	ak := NewAK()
	k, err := GenerateKey(7, 1, "", "anna@example.org", ak, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(k.Fingerprint) != 40 {
		t.Fatalf("fingerprint %q", k.Fingerprint)
	}
	pub, err := ParsePublic(k.Public)
	if err != nil {
		t.Fatal(err)
	}
	if pub.Fingerprint != k.Fingerprint {
		t.Fatalf("fingerprint mismatch %s %s", pub.Fingerprint, k.Fingerprint)
	}
	if !strings.Contains(pub.Armored(), "BEGIN PGP PUBLIC KEY BLOCK") {
		t.Fatal("armor")
	}

	msg := []byte("Subject: hi\r\n\r\nsecret body\r\n")
	sealed, err := pub.SealBytes(msg)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("secret body")) {
		t.Fatal("plaintext in ciphertext")
	}

	ent, err := OpenPrivate(7, 1, k.Fingerprint, ak, k.SealedPrivate)
	if err != nil {
		t.Fatal(err)
	}
	kr := NewKeyring(7, ent)
	got, err := kr.Open(bytes.NewReader(sealed), 0)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("got %q", got)
	}

	// Meta round trip.
	em, err := pub.SealMeta(Meta{Subject: "Grüße", Preview: "hallo"})
	if err != nil {
		t.Fatal(err)
	}
	m, err := kr.OpenMeta(em)
	if err != nil || m.Subject != "Grüße" || m.Preview != "hallo" {
		t.Fatalf("meta %+v %v", m, err)
	}

	// Wrong AK, wrong AAD (other user / generation).
	if _, err := OpenPrivate(7, 1, k.Fingerprint, NewAK(), k.SealedPrivate); !errors.Is(err, ErrWrongSecret) {
		t.Fatalf("wrong ak: %v", err)
	}
	if _, err := OpenPrivate(8, 1, k.Fingerprint, ak, k.SealedPrivate); !errors.Is(err, ErrWrongSecret) {
		t.Fatalf("other user: %v", err)
	}

	// Tampering is detected before anything is returned.
	bad := append([]byte{}, sealed...)
	bad[len(bad)-5] ^= 0x40
	if _, err := kr.Open(bytes.NewReader(bad), 0); err == nil {
		t.Fatal("tampered message opened")
	}

	// Another user's key cannot open it.
	ak2 := NewAK()
	k2, _ := GenerateKey(9, 1, "", "bob@example.org", ak2, time.Now())
	e2, _ := OpenPrivate(9, 1, k2.Fingerprint, ak2, k2.SealedPrivate)
	if _, err := NewKeyring(9, e2).Open(bytes.NewReader(sealed), 0); !errors.Is(err, ErrLocked) {
		t.Fatalf("other key: %v", err)
	}
	if _, err := (*Keyring)(nil).Open(bytes.NewReader(sealed), 0); !errors.Is(err, ErrLocked) {
		t.Fatalf("nil keyring: %v", err)
	}

	// Size bound.
	if _, err := kr.Open(bytes.NewReader(sealed), 5); err == nil {
		t.Fatal("size bound ignored")
	}

	// GnuPG-style consumers: the public key parses with the stock reader.
	if _, err := openpgp.ReadKeyRing(bytes.NewReader(k.Public)); err != nil {
		t.Fatal(err)
	}
}

func TestSlots(t *testing.T) {
	ak := NewAK()
	salt := NewSalt()
	kdf := KDF{Alg: "argon2id", Time: 1, MemoryKiB: 8 * 1024, Threads: 1} // fast for tests
	kek, err := DeriveKEK(SlotPassword, "correct horse", salt, kdf)
	if err != nil {
		t.Fatal(err)
	}
	aad := SlotAAD(3, 1, SlotPassword, "")
	w, err := WrapAK(kek, ak, aad)
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnwrapAK(kek, w, aad)
	if err != nil || !bytes.Equal(got, ak) {
		t.Fatalf("unwrap: %v", err)
	}
	bad, _ := DeriveKEK(SlotPassword, "wrong", salt, kdf)
	if _, err := UnwrapAK(bad, w, aad); !errors.Is(err, ErrWrongSecret) {
		t.Fatalf("wrong password: %v", err)
	}
	if _, err := UnwrapAK(kek, w, SlotAAD(4, 1, SlotPassword, "")); !errors.Is(err, ErrWrongSecret) {
		t.Fatalf("moved slot: %v", err)
	}
	if _, err := DeriveKEK(SlotPassword, "", salt, kdf); !errors.Is(err, ErrWrongSecret) {
		t.Fatal("empty secret accepted")
	}

	// HKDF slots: the same secret with another kind gives another KEK.
	a, _ := DeriveKEK(SlotApp, "abcd-efgh", salt, SecretKDF)
	r, _ := DeriveKEK(SlotRecovery, "abcd-efgh", salt, SecretKDF)
	if bytes.Equal(a, r) {
		t.Fatal("kinds share a KEK")
	}

	// KDF records round-trip and weak ones are refused.
	k, err := ParseKDF(PasswordKDF.String())
	if err != nil || k != PasswordKDF {
		t.Fatalf("kdf %v %v", k, err)
	}
	// The floor is the browser's (kdf.ts KDF_FLOOR): just below it in any
	// parameter is refused, so a database write cannot cheapen a slot.
	for _, s := range []string{
		`{"alg":"argon2id","t":1,"m":1024,"p":1}`,
		`{"alg":"argon2id","t":3,"m":8192,"p":1}`,
		`{"alg":"argon2id","t":2,"m":65536,"p":1}`,
		`{"alg":"argon2id","t":3,"m":65535,"p":1}`,
		`{"alg":"argon2id","t":3,"m":65536,"p":0}`,
	} {
		if _, err := ParseKDF(s); err == nil {
			t.Fatalf("weak kdf accepted: %s", s)
		}
	}
	if _, err := ParseKDF(`{"alg":"argon2id","t":4,"m":131072,"p":2}`); err != nil {
		t.Fatalf("stronger kdf refused: %v", err)
	}
}

func TestRecoveryKey(t *testing.T) {
	k := NewRecoveryKey()
	if len(k) != 39 || strings.Count(k, "-") != 7 {
		t.Fatalf("format %q", k)
	}
	n, err := NormalizeRecoveryKey(strings.ToLower(strings.ReplaceAll(k, "-", " ")))
	if err != nil || n != strings.ReplaceAll(k, "-", "") {
		t.Fatalf("normalize %q %v", n, err)
	}
	if _, err := NormalizeRecoveryKey("short"); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestSessionUnlock(t *testing.T) {
	key := SessionKey("cookie-token")
	aks := []Unlocked{{Generation: 1, AK: NewAK()}, {Generation: 2, AK: NewAK()}}
	box, err := SealSession(key, "sid", aks)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenSession(key, "sid", box)
	if err != nil || len(got) != 2 || !bytes.Equal(got[1].AK, aks[1].AK) {
		t.Fatalf("open %v", err)
	}
	if _, err := OpenSession(SessionKey("other"), "sid", box); err == nil {
		t.Fatal("other cookie opened the session")
	}
	if _, err := OpenSession(key, "sid2", box); err == nil {
		t.Fatal("box moved to another session")
	}
}

func TestContext(t *testing.T) {
	ak := NewAK()
	k, _ := GenerateKey(5, 1, "", "c@example.org", ak, time.Now())
	e, _ := OpenPrivate(5, 1, k.Fingerprint, ak, k.SealedPrivate)
	ctx := WithKeyring(context.Background(), NewKeyring(5, e))
	if _, ok := KeyringFrom(ctx, 5); !ok {
		t.Fatal("keyring missing")
	}
	if _, ok := KeyringFrom(ctx, 6); ok {
		t.Fatal("keyring for the wrong user")
	}
}

type nopCloser struct{ *bytes.Buffer }

func (nopCloser) Close() error { return nil }

// Open accepts only encrypted messages: literal data or a message that is
// only signed parses as well, but is never what sealing wrote.
func TestOpenRejectsUnencrypted(t *testing.T) {
	ak := NewAK()
	k, err := GenerateKey(5, 1, "", "c@example.org", ak, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	e, err := OpenPrivate(5, 1, k.Fingerprint, ak, k.SealedPrivate)
	if err != nil {
		t.Fatal(err)
	}
	kr := NewKeyring(5, e)

	var lit bytes.Buffer
	w, err := packet.SerializeLiteral(nopCloser{&lit}, true, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("From: forged@example.org\r\n\r\nnot sealed\r\n"))
	w.Close()
	if _, err := kr.Open(bytes.NewReader(lit.Bytes()), 0); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("literal data: %v", err)
	}

	var signed bytes.Buffer
	sw, err := openpgp.Sign(&signed, e, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	sw.Write([]byte("signed only"))
	sw.Close()
	if _, err := kr.Open(bytes.NewReader(signed.Bytes()), 0); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("signed message: %v", err)
	}
	if _, err := kr.OpenMeta(lit.Bytes()); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("meta: %v", err)
	}

	pub, _ := ParsePublic(k.Public)
	sealed, _ := pub.SealBytes([]byte("sealed"))
	if got, err := kr.Open(bytes.NewReader(sealed), 0); err != nil || string(got) != "sealed" {
		t.Fatalf("sealed: %q %v", got, err)
	}
}

// TestValidateAccountKeyLimits: only the key shape setup.ts makes, few user
// IDs and a bounded size are accepted.
func TestValidateAccountKeyLimits(t *testing.T) {
	now := time.Now().Add(-time.Hour)
	serialize := func(e *openpgp.Entity) ([]byte, string) {
		t.Helper()
		var b bytes.Buffer
		if err := e.Serialize(&b); err != nil {
			t.Fatal(err)
		}
		return b.Bytes(), strings.ToUpper(hex.EncodeToString(e.PrimaryKey.Fingerprint))
	}
	newEntity := func(cfg *packet.Config) *openpgp.Entity {
		t.Helper()
		e, err := openpgp.NewEntity("", "", "anna@example.org", cfg)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}

	raw, fp := serialize(newEntity(pgpConfig(now)))
	if _, err := ValidateAccountKey(raw, fp, "anna@example.org"); err != nil {
		t.Fatalf("normal key: %v", err)
	}

	rsaCfg := &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 2048, Time: func() time.Time { return now }}
	raw, fp = serialize(newEntity(rsaCfg))
	if _, err := ValidateAccountKey(raw, fp, "anna@example.org"); err == nil || !strings.Contains(err.Error(), "Ed25519") {
		t.Fatalf("RSA key: %v", err)
	}

	p256 := pgpConfig(now)
	p256.Algorithm, p256.Curve = packet.PubKeyAlgoECDSA, packet.CurveNistP256
	raw, fp = serialize(newEntity(p256))
	if _, err := ValidateAccountKey(raw, fp, "anna@example.org"); err == nil {
		t.Fatal("P-256 key accepted")
	}

	many := newEntity(pgpConfig(now))
	for i := range MaxAccountKeyUIDs {
		if err := many.AddUserId("", "", fmt.Sprintf("alias%d@example.org", i), pgpConfig(now)); err != nil {
			t.Fatal(err)
		}
	}
	raw, fp = serialize(many)
	if _, err := ValidateAccountKey(raw, fp, "anna@example.org"); err == nil || !strings.Contains(err.Error(), "user IDs") {
		t.Fatalf("%d user IDs: %v", len(many.Identities), err)
	}

	raw, fp = serialize(newEntity(pgpConfig(now)))
	big := append(append([]byte{}, raw...), make([]byte, MaxAccountKeyBytes)...)
	if _, err := ValidateAccountKey(big, fp, "anna@example.org"); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatalf("oversized key: %v", err)
	}
}
