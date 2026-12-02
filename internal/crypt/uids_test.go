package crypt

import (
	"bytes"
	"crypto"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// newEntity makes an account key like crypt.GenerateKey (Ed25519 +
// Curve25519), one user ID for email.
func newEntity(t *testing.T, email string) *openpgp.Entity {
	t.Helper()
	e, err := openpgp.NewEntity("", "", email, pgpConfig(time.Now().Add(-time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func pubBytes(t *testing.T, e *openpgp.Entity) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := e.Serialize(&b); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// certify returns the packets of user ID id with a self-certification by
// e's primary key, with the key properties of e's primary user (as the
// browser makes it); mut may change the signature before it is signed.
func certify(t *testing.T, e *openpgp.Entity, id string, mut func(*packet.Signature)) []byte {
	t.Helper()
	keyID := e.PrimaryKey.KeyId
	ref := e.PrimaryIdentity().SelfSignature
	sig := &packet.Signature{Version: 4, SigType: packet.SigTypePositiveCert, PubKeyAlgo: e.PrimaryKey.PubKeyAlgo,
		Hash: crypto.SHA256, CreationTime: time.Now().Add(-time.Minute), IssuerKeyId: &keyID,
		IssuerFingerprint: e.PrimaryKey.Fingerprint, FlagsValid: ref.FlagsValid, FlagSign: ref.FlagSign,
		FlagCertify: ref.FlagCertify, KeyLifetimeSecs: ref.KeyLifetimeSecs, SEIPDv1: ref.SEIPDv1, SEIPDv2: ref.SEIPDv2,
		PreferredSymmetric: ref.PreferredSymmetric, PreferredHash: ref.PreferredHash, PreferredCompression: ref.PreferredCompression,
		PreferredCipherSuites: ref.PreferredCipherSuites}
	if mut != nil {
		mut(sig)
	}
	if err := sig.SignUserId(id, e.PrimaryKey, e.PrivateKey, nil); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := (&packet.UserId{Id: id}).Serialize(&b); err != nil {
		t.Fatal(err)
	}
	if err := sig.Serialize(&b); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// rawUserID serializes a bare user ID packet.
func rawUserID(t *testing.T, id string) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := (&packet.UserId{Id: id}).Serialize(&b); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// withUIDs inserts extra (user ID packets with their signatures) before the
// first subkey of key.
func withUIDs(t *testing.T, key []byte, extra ...[]byte) []byte {
	t.Helper()
	pkts, err := splitPackets(key)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	done := false
	for _, p := range pkts {
		if p.tag == tagPublicSubkey && !done {
			for _, x := range extra {
				b.Write(x)
			}
			done = true
		}
		b.Write(p.raw)
	}
	if !done {
		for _, x := range extra {
			b.Write(x)
		}
	}
	return b.Bytes()
}

func allow(list ...string) func(string) bool {
	return func(e string) bool {
		for _, x := range list {
			if x == e {
				return true
			}
		}
		return false
	}
}

func mustRefuse(t *testing.T, name string, stored, upload []byte, allowed func(string) bool, want string) {
	t.Helper()
	m, err := MergeUserIDs(stored, upload, allowed, time.Now())
	if err == nil {
		t.Fatalf("%s: accepted (added %v)", name, m.Added)
	}
	if !IsUIDError(err) || !strings.Contains(err.Error(), want) {
		t.Fatalf("%s: %v, want a UIDError with %q", name, err, want)
	}
}

func TestMergeUserIDs(t *testing.T) {
	e := newEntity(t, "anna@uplance.cloud")
	stored := pubBytes(t, e)
	own := allow("anna@uplance.cloud", "anna@uplance.email", "work@anna.test")

	// The browser's way: user IDs with fresh self-certifications.
	upload := withUIDs(t, stored, certify(t, e, "<anna@uplance.email>", nil), certify(t, e, "<work@anna.test>", nil))
	m, err := MergeUserIDs(stored, upload, own, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(m.Added, ",") != "anna@uplance.email,work@anna.test" || m.Stripped != 0 {
		t.Fatalf("added %v stripped %d", m.Added, m.Stripped)
	}
	got, err := openpgp.ReadEntity(packet.NewReader(bytes.NewReader(m.Key)))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.PrimaryKey.Fingerprint, e.PrimaryKey.Fingerprint) || len(got.Subkeys) != 1 ||
		!bytes.Equal(got.Subkeys[0].PublicKey.Fingerprint, e.Subkeys[0].PublicKey.Fingerprint) || len(got.Identities) != 3 {
		t.Fatalf("merged key: %+v", got)
	}
	if p := got.PrimaryIdentity(); p.UserId.Email != "anna@uplance.cloud" {
		t.Fatalf("primary user ID is %q", p.Name)
	}
	if _, ok := got.EncryptionKey(time.Now()); !ok {
		t.Fatal("merged key cannot encrypt")
	}
	// The stored packets stay as they were, byte for byte, in order.
	sp, _ := splitPackets(stored)
	mp, _ := splitPackets(m.Key)
	if len(mp) != len(sp)+4 {
		t.Fatalf("%d packets, want %d", len(mp), len(sp)+4)
	}
	j := 0
	for _, p := range mp {
		if j < len(sp) && bytes.Equal(p.raw, sp[j].raw) {
			j++
		}
	}
	if j != len(sp) {
		t.Fatal("stored packets changed")
	}
	if emails, _ := KeyUIDEmails(m.Key); strings.Join(emails, ",") != "anna@uplance.cloud,anna@uplance.email,work@anna.test" {
		t.Fatalf("KeyUIDEmails = %v", emails)
	}

	// Idempotent: the same upload again (or the merged key itself) adds nothing.
	for name, up := range map[string][]byte{"same upload": upload, "merged key": m.Key} {
		again, err := MergeUserIDs(m.Key, up, own, time.Now())
		if err != nil || len(again.Added) != 0 || !bytes.Equal(again.Key, m.Key) {
			t.Fatalf("%s: %v %+v", name, err, again)
		}
	}
	// An upload of the stored key as it is: nothing to add.
	if same, err := MergeUserIDs(stored, stored, own, time.Now()); err != nil || len(same.Added) != 0 || !bytes.Equal(same.Key, stored) {
		t.Fatalf("unchanged: %v", err)
	}
	// go-crypto's own AddUserId gives the same result shape.
	e2 := newEntity(t, "bob@uplance.cloud")
	if err := e2.AddUserId("", "", "bob@uplance.email", pgpConfig(time.Now().Add(-time.Minute))); err != nil {
		t.Fatal(err)
	}
	if m2, err := MergeUserIDs(pubBytes(t, newEntityCopy(t, e2)), pubBytes(t, e2), allow("bob@uplance.cloud", "bob@uplance.email"), time.Now()); err != nil || len(m2.Added) != 1 {
		t.Fatalf("AddUserId: %v", err)
	}
}

// newEntityCopy returns e's public key with only its primary user ID, as
// stored before the browser added more.
func newEntityCopy(t *testing.T, e *openpgp.Entity) *openpgp.Entity {
	t.Helper()
	full := pubBytes(t, e)
	k, err := parseKeyParts(full, false)
	if err != nil {
		t.Fatal(err)
	}
	first := k.uids[0]
	for _, u := range k.uids {
		if u.id == e.PrimaryIdentity().Name {
			first = u
		}
	}
	var b bytes.Buffer
	b.Write(k.packets[0].raw)
	b.Write(first.raw.raw)
	for _, s := range first.sigs {
		b.Write(s.raw)
	}
	for _, p := range k.packets[k.firstSub:] {
		b.Write(p.raw)
	}
	out, err := openpgp.ReadEntity(packet.NewReader(bytes.NewReader(b.Bytes())))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestMergeUserIDsRefusals(t *testing.T) {
	e := newEntity(t, "anna@uplance.cloud")
	stored := pubBytes(t, e)
	own := allow("anna@uplance.cloud", "anna@uplance.email", "b@anna.test")
	good := certify(t, e, "<anna@uplance.email>", nil)

	// Wrong primary key: another key with the same user IDs.
	other := newEntity(t, "anna@uplance.cloud")
	mustRefuse(t, "wrong primary", stored, withUIDs(t, pubBytes(t, other), certify(t, other, "<anna@uplance.email>", nil)), own, "primary key")

	// A changed subkey set: one added, or one swapped for another key's.
	more := newEntity(t, "anna@uplance.cloud")
	*more = *e
	more.Subkeys = append([]openpgp.Subkey(nil), e.Subkeys...)
	if err := more.AddEncryptionSubkey(pgpConfig(time.Now())); err != nil {
		t.Fatal(err)
	}
	mustRefuse(t, "subkey added", stored, withUIDs(t, pubBytes(t, more), good), own, "subkeys")
	swapped := *e
	swapped.Subkeys = []openpgp.Subkey{other.Subkeys[0]}
	mustRefuse(t, "subkey swapped", stored, withUIDs(t, pubBytes(t, &swapped), good), own, "subkeys")
	noSub := *e
	noSub.Subkeys = nil
	mustRefuse(t, "subkey removed", stored, withUIDs(t, pubBytes(t, &noSub), good), own, "subkeys")

	// An address the account does not own (another account's, or a
	// hide-my-email alias: allowed says no to both).
	mustRefuse(t, "foreign address", stored, withUIDs(t, stored, certify(t, e, "<carol@uplance.cloud>", nil)), own, "not an address of this account")
	mustRefuse(t, "alias", stored, withUIDs(t, stored, certify(t, e, "<x7k2p9@uplance.cloud>", nil)), own, "not an address of this account")
	mustRefuse(t, "nil allowed", stored, withUIDs(t, stored, good), nil, "not an address of this account")

	// User IDs other than a plain lower-case "<address>".
	for _, id := range []string{"Anna <anna@uplance.email>", "anna@uplance.email", "<Anna@uplance.email>", "<anna@uplance.email> x", "<a b@uplance.email>"} {
		mustRefuse(t, "uid "+id, stored, withUIDs(t, stored, certify(t, e, id, nil)), own, "plain address")
	}
	// Twice.
	mustRefuse(t, "twice", stored, withUIDs(t, stored, good, good), own, "twice")

	// Missing self-certification.
	mustRefuse(t, "no signature", stored, withUIDs(t, stored, rawUserID(t, "<anna@uplance.email>")), own, "no self-certification")
	// A self-certification of another user ID moved under this one.
	moved := certify(t, e, "<b@anna.test>", nil)
	mp, _ := splitPackets(moved)
	mustRefuse(t, "moved signature", stored, withUIDs(t, stored, rawUserID(t, "<anna@uplance.email>"), mp[1].raw), own, "does not verify")
	// A corrupted signature.
	bad := append([]byte(nil), good...)
	bad[len(bad)-5] ^= 0x55
	mustRefuse(t, "corrupted signature", stored, withUIDs(t, stored, bad), own, "")
	// A certification by another key only: stripped, then none is left.
	third := certify(t, other, "<anna@uplance.email>", nil)
	tp, _ := splitPackets(third)
	mustRefuse(t, "third party only", stored, withUIDs(t, stored, rawUserID(t, "<anna@uplance.email>"), tp[1].raw), own, "no self-certification")
	// Self-certifications that verify but are not acceptable.
	mustRefuse(t, "primary flag", stored, withUIDs(t, stored, certify(t, e, "<anna@uplance.email>", func(s *packet.Signature) {
		v := true
		s.IsPrimaryId = &v
	})), own, "primary user ID")
	mustRefuse(t, "weak hash", stored, withUIDs(t, stored, certify(t, e, "<anna@uplance.email>", func(s *packet.Signature) {
		s.Hash = crypto.SHA224
	})), own, "weak hash")
	mustRefuse(t, "future", stored, withUIDs(t, stored, certify(t, e, "<anna@uplance.email>", func(s *packet.Signature) {
		s.CreationTime = time.Now().Add(time.Hour)
	})), own, "impossible date")
	mustRefuse(t, "expired", stored, withUIDs(t, stored, certify(t, e, "<anna@uplance.email>", func(s *packet.Signature) {
		s.CreationTime = time.Now().Add(-30 * time.Minute)
		life := uint32(60)
		s.SigLifetimeSecs = &life
	})), own, "expire")
	mustRefuse(t, "wrong type", stored, withUIDs(t, stored, certify(t, e, "<anna@uplance.email>", func(s *packet.Signature) {
		s.SigType = packet.SigTypeDirectSignature
	})), own, "wrong type")

	// Secret key material, anywhere.
	var sec bytes.Buffer
	if err := e.SerializePrivate(&sec, nil); err != nil {
		t.Fatal(err)
	}
	mustRefuse(t, "secret key", stored, sec.Bytes(), own, "private key material")
	var secSub bytes.Buffer
	if err := e.Subkeys[0].PrivateKey.Serialize(&secSub); err != nil {
		t.Fatal(err)
	}
	mustRefuse(t, "secret subkey", stored, append(withUIDs(t, stored, good), secSub.Bytes()...), own, "private key material")

	// Revocations: of the key, and of a user ID.
	rev := newEntity(t, "anna@uplance.cloud")
	*rev = *e
	if err := rev.RevokeKey(packet.NoReason, "", nil); err != nil {
		t.Fatal(err)
	}
	mustRefuse(t, "key revocation", stored, withUIDs(t, pubBytes(t, rev), good), own, "revocations")
	uidRev := certify(t, e, "<anna@uplance.email>", func(s *packet.Signature) { s.SigType = packet.SigTypeCertificationRevocation; s.IsPrimaryId = nil })
	mustRefuse(t, "uid revocation", stored, withUIDs(t, stored, uidRev), own, "revocations")

	// A user attribute (photo ID) or any other packet.
	ua := []byte{0xc0 | 17, 3, 1, 0, 0}
	mustRefuse(t, "user attribute", stored, withUIDs(t, stored, good, ua), own, "type 17")

	// Too large.
	huge := withUIDs(t, stored, good, bytes.Repeat(append([]byte{0xcd, 0x05}, []byte("<a@b>")...), MaxAccountKeyBytes/7+1))
	mustRefuse(t, "oversized", stored, huge, own, "larger than")
	// Not OpenPGP, truncated.
	mustRefuse(t, "garbage", stored, []byte("hello"), own, "not an OpenPGP key")
	mustRefuse(t, "truncated", stored, stored[:len(stored)-3], own, "truncated")

	// Too many user IDs.
	var many [][]byte
	var addrs []string
	for i := 0; i < MaxAccountKeyUIDs; i++ {
		a := "u" + string(rune('a'+i)) + "@anna.test"
		addrs = append(addrs, a)
		many = append(many, certify(t, e, "<"+a+">", nil))
	}
	mustRefuse(t, "too many", stored, withUIDs(t, stored, many...), allow(addrs...), "more than")
}

// Certifications by other keys on a new user ID are stripped; the newest
// valid self-certification is the one kept.
func TestMergeUserIDsStrips(t *testing.T) {
	e := newEntity(t, "anna@uplance.cloud")
	other := newEntity(t, "eve@evil.test")
	stored := pubBytes(t, e)
	older := certify(t, e, "<anna@uplance.email>", func(s *packet.Signature) { s.CreationTime = time.Now().Add(-20 * time.Minute) })
	newer := certify(t, e, "<anna@uplance.email>", nil)
	third := certify(t, other, "<anna@uplance.email>", nil)
	op, _ := splitPackets(older)
	np, _ := splitPackets(newer)
	tp, _ := splitPackets(third)
	upload := withUIDs(t, stored, op[0].raw, op[1].raw, tp[1].raw, np[1].raw)
	m, err := MergeUserIDs(stored, upload, allow("anna@uplance.email"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if m.Stripped != 1 || len(m.Added) != 1 {
		t.Fatalf("%+v", m)
	}
	k, _ := parseKeyParts(m.Key, true)
	var added *uidPart
	for _, u := range k.uids {
		if u.id == "<anna@uplance.email>" {
			added = u
		}
	}
	if added == nil || len(added.sigs) != 1 || !bytes.Equal(added.sigs[0].raw, np[1].raw) {
		t.Fatalf("kept signatures: %+v", added)
	}
	// Existing user IDs keep what the server has, whatever the upload says:
	// a certification by another key added to the sign-up user ID is not taken.
	signup := certify(t, other, "<anna@uplance.cloud>", nil)
	sp, _ := splitPackets(signup)
	parts, _ := parseKeyParts(stored, false)
	var b bytes.Buffer
	for i, p := range parts.packets {
		b.Write(p.raw)
		if p.tag == tagSignature && i == 2 {
			b.Write(sp[1].raw)
		}
	}
	if m, err := MergeUserIDs(stored, b.Bytes(), allow(), time.Now()); err != nil || !bytes.Equal(m.Key, stored) {
		t.Fatalf("third-party signature on the stored user ID: %v", err)
	}
}

// TestBrowserUserIDs checks uploads OpenPGP.js made as
// web/src/crypto/uids.ts does (written by web/scripts/crypto-check.mjs), for
// a key OpenPGP.js made and one go-crypto made: MergeUserIDs takes exactly
// the new user IDs, and a second merge adds nothing.
func TestBrowserUserIDs(t *testing.T) {
	b, err := os.ReadFile(filepath.FromSlash("../../web/src/crypto/testdata/browser-uids.json"))
	if os.IsNotExist(err) {
		t.Skip("no browser user-ID fixture: run node web/scripts/crypto-check.mjs")
	}
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		Cases []struct {
			Kind        string   `json:"kind"`
			Fingerprint string   `json:"fingerprint"`
			Stored      []byte   `json:"stored"`
			Upload      []byte   `json:"upload"`
			Added       []string `json:"added"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(b, &fx); err != nil {
		t.Fatal(err)
	}
	if len(fx.Cases) != 2 {
		t.Fatalf("%d cases", len(fx.Cases))
	}
	for _, c := range fx.Cases {
		m, err := MergeUserIDs(c.Stored, c.Upload, allow(c.Added...), time.Now())
		if err != nil {
			t.Fatalf("%s: %v", c.Kind, err)
		}
		if strings.Join(m.Added, ",") != strings.Join(c.Added, ",") || m.Stripped != 0 {
			t.Fatalf("%s: added %v", c.Kind, m.Added)
		}
		pk, err := ParsePublic(m.Key)
		if err != nil || pk.Fingerprint != c.Fingerprint {
			t.Fatalf("%s: %v %s", c.Kind, err, pk.Fingerprint)
		}
		emails, _ := KeyUIDEmails(m.Key)
		if _, err := ValidateAccountKey(m.Key, c.Fingerprint, emails[0], c.Added...); err != nil {
			t.Fatalf("%s: merged key: %v", c.Kind, err)
		}
		if again, err := MergeUserIDs(m.Key, c.Upload, allow(c.Added...), time.Now()); err != nil || len(again.Added) != 0 {
			t.Fatalf("%s: again: %v", c.Kind, err)
		}
		// Without the addresses allowed, it is refused.
		if _, err := MergeUserIDs(c.Stored, c.Upload, allow(), time.Now()); !IsUIDError(err) {
			t.Fatalf("%s: foreign: %v", c.Kind, err)
		}
	}
}
