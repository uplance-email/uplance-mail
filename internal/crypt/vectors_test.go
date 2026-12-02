package crypt

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Test vectors for the browser half of sign-in v2 (web/src/crypto/kdf.ts):
// web/scripts/crypto-check.mjs checks the TypeScript against this file.
// The file is made once (or again with UPLANCE_WRITE_VECTORS=1); every run
// checks that Go still agrees with it.

const vectorsPath = "../../web/src/crypto/testdata/vectors.json"

type vectors struct {
	Password    string   `json:"password"`
	Salt        []byte   `json:"salt"`
	KDF         KDF      `json:"kdf"`
	AuthKey     []byte   `json:"authKey"`
	KEK         []byte   `json:"kek"`
	Verifier    []byte   `json:"verifier"`
	UserID      int64    `json:"userId"`
	Generation  int      `json:"generation"`
	AK          []byte   `json:"ak"`
	SlotAAD     string   `json:"slotAAD"`
	Wrapped     []byte   `json:"wrapped"`
	Fingerprint string   `json:"fingerprint"`
	PrivateAAD  string   `json:"privateAAD"`
	Sealed      []byte   `json:"sealedPrivate"`
	PublicKey   []byte   `json:"publicKey"`
	BoxKey      []byte   `json:"boxKey"`
	BoxAAD      string   `json:"boxAAD"`
	ClientBox   []byte   `json:"clientBox"`
	Recovery    secretV  `json:"recovery"`
	App         secretV  `json:"app"`
	Unlocked    Unlocked `json:"unlocked"`
	// PasswordV1 is a stage A password slot (kdf argon2id, its own salt and
	// parameters): the unlock dialog opens it like crypt.DeriveKEK.
	PasswordV1 passwordV1 `json:"passwordV1"`
}

type passwordV1 struct {
	Password string `json:"password"`
	Salt     []byte `json:"salt"`
	KDF      KDF    `json:"kdf"`
	KEK      []byte `json:"kek"`
	AAD      string `json:"aad"`
	Wrapped  []byte `json:"wrapped"`
}

// makePasswordV1 makes the stage A slot vector (small Argon2id parameters,
// so the check stays quick).
func makePasswordV1(t *testing.T, v *vectors) passwordV1 {
	p := passwordV1{Password: "an earlier password ✓", Salt: bytes.Repeat([]byte{0x44}, 16),
		KDF: KDF{Alg: "argon2id", Time: 2, MemoryKiB: 4 * 1024, Threads: 1}, AAD: SlotAAD(v.UserID, v.Generation-1, SlotPassword, "")}
	var err error
	if p.KEK, err = DeriveKEK(SlotPassword, p.Password, p.Salt, p.KDF); err != nil {
		t.Fatal(err)
	}
	if p.Wrapped, err = WrapAK(p.KEK, v.AK, p.AAD); err != nil {
		t.Fatal(err)
	}
	return p
}

type secretV struct {
	Secret     string `json:"secret"`     // as the user types it
	Normalized string `json:"normalized"` // what the KEK is derived from
	Salt       []byte `json:"salt"`
	KEK        []byte `json:"kek"`
	AAD        string `json:"aad"`
	Wrapped    []byte `json:"wrapped"`
}

func makeVectors(t *testing.T) *vectors {
	v := &vectors{
		Password: "correct horse battery ✓", Salt: bytes.Repeat([]byte{0x5a}, 16),
		KDF:    KDF{Alg: "argon2id", Time: 1, MemoryKiB: 8 * 1024, Threads: 1},
		UserID: 42, Generation: 3, AK: bytes.Repeat([]byte{0xa5}, 32),
		BoxKey: bytes.Repeat([]byte{0x11}, 32),
	}
	master, err := DeriveMaster(v.Password, v.Salt, v.KDF)
	if err != nil {
		t.Fatal(err)
	}
	v.AuthKey, v.KEK = AuthKey(master, v.Salt), KEKv2(master, v.Salt)
	v.Verifier = Verifier(v.AuthKey)
	v.SlotAAD = SlotAAD(v.UserID, v.Generation, SlotPassword, "")
	if v.Wrapped, err = WrapAK(v.KEK, v.AK, v.SlotAAD); err != nil {
		t.Fatal(err)
	}
	k, err := GenerateKey(v.UserID, v.Generation, "", "anna@example.org", v.AK, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	v.Fingerprint, v.Sealed, v.PublicKey = k.Fingerprint, k.SealedPrivate, k.Public
	v.PrivateAAD = PrivateAAD(v.UserID, v.Generation, v.Fingerprint)
	v.BoxAAD = ClientBoxAAD(v.UserID)
	v.Unlocked = Unlocked{Generation: v.Generation, AK: v.AK}
	if v.ClientBox, err = SealClientBox(v.BoxKey, v.UserID, []Unlocked{v.Unlocked}); err != nil {
		t.Fatal(err)
	}
	mk := func(kind, typed, norm, ref string, saltByte byte) secretV {
		s := secretV{Secret: typed, Normalized: norm, Salt: bytes.Repeat([]byte{saltByte}, 16), AAD: SlotAAD(v.UserID, v.Generation, kind, ref)}
		if s.KEK, err = DeriveKEK(kind, norm, s.Salt, SecretKDF); err != nil {
			t.Fatal(err)
		}
		if s.Wrapped, err = WrapAK(s.KEK, v.AK, s.AAD); err != nil {
			t.Fatal(err)
		}
		return s
	}
	rk := "abcd efgh-ijkl mnop 2345 67ab cdef ghij"
	norm, err := NormalizeRecoveryKey(rk)
	if err != nil {
		t.Fatal(err)
	}
	v.Recovery = mk(SlotRecovery, rk, norm, "", 0x22)
	v.App = mk(SlotApp, "Abcd Efgh-ijkl mnop qrst uvwx", "abcdefghijklmnopqrstuvwx", "7", 0x33)
	v.PasswordV1 = makePasswordV1(t, v)
	return v
}

func TestBrowserVectors(t *testing.T) {
	path := filepath.FromSlash(vectorsPath)
	if _, err := os.Stat(path); os.IsNotExist(err) || os.Getenv("UPLANCE_WRITE_VECTORS") == "1" {
		b, err := json.MarshalIndent(makeVectors(t), "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.PasswordV1.Wrapped) == 0 {
		// An older file: add the stage A slot, keep everything else.
		v.PasswordV1 = makePasswordV1(t, &v)
		out, err := json.MarshalIndent(&v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("added passwordV1 to %s", path)
	}
	if kek, err := DeriveKEK(SlotPassword, v.PasswordV1.Password, v.PasswordV1.Salt, v.PasswordV1.KDF); err != nil || !bytes.Equal(kek, v.PasswordV1.KEK) {
		t.Fatalf("stage A password KEK: %v", err)
	}
	if ak, err := UnwrapAK(v.PasswordV1.KEK, v.PasswordV1.Wrapped, v.PasswordV1.AAD); err != nil || !bytes.Equal(ak, v.AK) {
		t.Fatalf("stage A password slot: %v", err)
	}
	master, err := DeriveMaster(v.Password, v.Salt, v.KDF)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(AuthKey(master, v.Salt), v.AuthKey) || !bytes.Equal(KEKv2(master, v.Salt), v.KEK) || !bytes.Equal(Verifier(v.AuthKey), v.Verifier) {
		t.Fatal("derivation differs from the vectors")
	}
	if v.SlotAAD != SlotAAD(v.UserID, v.Generation, SlotPassword, "") || v.PrivateAAD != PrivateAAD(v.UserID, v.Generation, v.Fingerprint) ||
		v.BoxAAD != ClientBoxAAD(v.UserID) {
		t.Fatal("AAD strings differ")
	}
	if ak, err := UnwrapAK(v.KEK, v.Wrapped, v.SlotAAD); err != nil || !bytes.Equal(ak, v.AK) {
		t.Fatalf("wrapped AK: %v", err)
	}
	if _, err := OpenPrivate(v.UserID, v.Generation, v.Fingerprint, v.AK, v.Sealed); err != nil {
		t.Fatalf("sealed private key: %v", err)
	}
	if aks, err := OpenClientBox(v.BoxKey, v.UserID, v.ClientBox); err != nil || len(aks) != 1 || !bytes.Equal(aks[0].AK, v.AK) {
		t.Fatalf("client box: %v", err)
	}
	for kind, s := range map[string]secretV{SlotRecovery: v.Recovery, SlotApp: v.App} {
		kek, err := DeriveKEK(kind, s.Normalized, s.Salt, SecretKDF)
		if err != nil || !bytes.Equal(kek, s.KEK) {
			t.Fatalf("%s KEK: %v", kind, err)
		}
		if ak, err := UnwrapAK(kek, s.Wrapped, s.AAD); err != nil || !bytes.Equal(ak, v.AK) {
			t.Fatalf("%s slot: %v", kind, err)
		}
	}
	if n, err := NormalizeRecoveryKey(v.Recovery.Secret); err != nil || n != v.Recovery.Normalized {
		t.Fatal("recovery key normalization differs")
	}
	if _, err := ValidateAccountKey(v.PublicKey, v.Fingerprint, "anna@example.org"); err != nil {
		t.Fatal(err)
	}
}

// TestBrowserKey checks a key OpenPGP.js made as web/src/crypto/setup.ts
// does (written by web/scripts/crypto-check.mjs): the setup validation
// accepts it, and Go opens its sealed private key and decrypts with it.
func TestBrowserKey(t *testing.T) {
	b, err := os.ReadFile(filepath.FromSlash("../../web/src/crypto/testdata/browser-key.json"))
	if os.IsNotExist(err) {
		t.Skip("no browser key fixture: run node web/scripts/crypto-check.mjs")
	}
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		Email         string `json:"email"`
		Fingerprint   string `json:"fingerprint"`
		PublicKey     []byte `json:"publicKey"`
		SealedPrivate []byte `json:"sealedPrivate"`
	}
	if err := json.Unmarshal(b, &fx); err != nil {
		t.Fatal(err)
	}
	v := makeVectors(t)
	pk, err := ValidateAccountKey(fx.PublicKey, fx.Fingerprint, fx.Email)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateAccountKey(fx.PublicKey, fx.Fingerprint, "eve@example.org"); err == nil {
		t.Fatal("a foreign address was accepted")
	}
	e, err := OpenPrivate(v.UserID, v.Generation, fx.Fingerprint, v.AK, fx.SealedPrivate)
	if err != nil {
		t.Fatal(err)
	}
	box, err := pk.SealBytes([]byte("hello from go"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := NewKeyring(v.UserID, e).Open(bytes.NewReader(box), 1<<20)
	if err != nil || string(got) != "hello from go" {
		t.Fatalf("decrypt with the browser key: %q %v", got, err)
	}
}
