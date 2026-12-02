package crypt

// Second review round: duplicate subpackets and the raw comparison of the
// key properties (docs/E2EE.md, "User IDs for the paired address").

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"math/bits"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/eddsa"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func mpi(b []byte) []byte {
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	bl := 0
	if len(b) > 0 {
		bl = 8*(len(b)-1) + bits.Len8(b[0])
	}
	return append([]byte{byte(bl >> 8), byte(bl)}, b...)
}

// sub encodes one subpacket (payload under 191 bytes).
func sub(typ byte, payload ...byte) []byte {
	return append([]byte{byte(len(payload) + 1), typ}, payload...)
}

// handCert returns a user ID packet for id and a positive certification by
// e's (Ed25519) primary key whose hashed subpacket area is edit(the area
// certify makes), signed by hand, so the signature is valid whatever the
// area holds.
func handCert(t *testing.T, e *openpgp.Entity, id string, edit func(hashed []byte) []byte) (uid, sig []byte) {
	t.Helper()
	cp, _ := splitPackets(certify(t, e, id, nil))
	orig := packetBody(cp[1].raw)
	hl := int(orig[4])<<8 | int(orig[5])
	hashed := edit(append([]byte{}, orig[6:6+hl]...))
	ul := int(orig[6+hl])<<8 | int(orig[7+hl])
	unhashed := orig[8+hl : 8+hl+ul]
	head := []byte{4, 0x13, orig[2], orig[3], byte(len(hashed) >> 8), byte(len(hashed))}

	var keyBody bytes.Buffer
	e.PrimaryKey.Serialize(&keyBody)
	kb := packetBody(keyBody.Bytes())
	h := sha256.New()
	h.Write([]byte{0x99, byte(len(kb) >> 8), byte(len(kb))})
	h.Write(kb)
	l := make([]byte, 4)
	binary.BigEndian.PutUint32(l, uint32(len(id)))
	h.Write(append([]byte{0xb4}, l...))
	h.Write([]byte(id))
	h.Write(head)
	h.Write(hashed)
	binary.BigEndian.PutUint32(l, uint32(len(head)+len(hashed)))
	h.Write(append([]byte{0x04, 0xff}, l...))
	digest := h.Sum(nil)
	r, s, err := eddsa.Sign(e.PrivateKey.PrivateKey.(*eddsa.PrivateKey), digest)
	if err != nil {
		t.Fatal(err)
	}
	body := append(append([]byte{}, head...), hashed...)
	body = append(body, byte(len(unhashed)>>8), byte(len(unhashed)))
	body = append(body, unhashed...)
	body = append(body, digest[0], digest[1])
	body = append(body, mpi(r)...)
	body = append(body, mpi(s)...)
	sig = newPacket(tagSignature, body)
	p, err := readPacket(sig)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.PrimaryKey.VerifyUserIdSignature(id, e.PrimaryKey, p.(*packet.Signature)); err != nil {
		t.Fatalf("hand-made signature does not verify: %v", err)
	}
	return cp[0].raw, sig
}

// replaceSub replaces the payload of the subpacket typ in a hashed area.
func replaceSub(t *testing.T, area []byte, typ int, payload []byte) []byte {
	t.Helper()
	sps, err := parseSubpackets(area)
	if err != nil {
		t.Fatal(err)
	}
	var out []byte
	found := false
	for _, sp := range sps {
		if sp.typ == typ {
			out = append(out, sub(byte(typ), payload...)...)
			found = true
		} else {
			out = append(out, sub(byte(sp.typ)|map[bool]byte{true: 0x80}[sp.critical], sp.payload...)...)
		}
	}
	if !found {
		out = append(out, sub(byte(typ), payload...)...)
	}
	return out
}

func TestReviewDuplicateAndRawSubpackets(t *testing.T) {
	e := newEntity(t, "anna@uplance.cloud")
	stored := pubBytes(t, e)
	const id = "<anna@uplance.email>"
	own := allow("anna@uplance.email")
	try := func(name, want string, edit func([]byte) []byte) {
		t.Helper()
		u, s := handCert(t, e, id, edit)
		mustRefuse(t, name, stored, withUIDs(t, stored, u, s), own, want)
	}
	// The PoC: key expiry 60 s first (GnuPG reads the first), 0 last (go-crypto reads the last).
	exp := func(v uint32) []byte {
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, v)
		return sub(spKeyExpiration, b...)
	}
	try("key expiry twice", "twice", func(h []byte) []byte { return append(append(exp(60), h...), exp(0)...) })
	// Primary-user-ID flag 1 then 0, and once with 0.
	try("primary flag twice", "primary", func(h []byte) []byte {
		return append(append(sub(spPrimaryUserID, 1), h...), sub(spPrimaryUserID, 0)...)
	})
	try("primary flag 0", "primary", func(h []byte) []byte { return append(h, sub(spPrimaryUserID, 0)...) })
	// Key flags twice (go-crypto ORs them).
	try("key flags twice", "twice", func(h []byte) []byte { return append(append(sub(spKeyFlags, 0x0c), h...), sub(spKeyFlags, 0x03)...) })
	// Values go-crypto does not read: feature bits 0x02/0x04, v5 AEAD preferences.
	try("features 0x03", "type 30", func(h []byte) []byte { return replaceSub(t, h, spFeatures, []byte{0x03}) })
	try("v5 AEAD prefs", "type 34", func(h []byte) []byte { return append(h, sub(spPrefAEADv5, 2)...) })
	try("key flags two octets", "type 27", func(h []byte) []byte { return replaceSub(t, h, spKeyFlags, []byte{0x03, 0x08}) })
	// The reference has no key-expiry subpacket: one on the new
	// certification is refused even with the value 0 ("never").
	try("key expiry where the reference has none", "type 9", func(h []byte) []byte { return append(h, exp(0)...) })
	// Unhashed duplicates.
	cp, _ := splitPackets(certify(t, e, id, nil))
	b := packetBody(cp[1].raw)
	hl := int(b[4])<<8 | int(b[5])
	ul := int(b[6+hl])<<8 | int(b[7+hl])
	un := b[8+hl : 8+hl+ul]
	kid := make([]byte, 8)
	binary.BigEndian.PutUint64(kid, e.PrimaryKey.KeyId)
	issuer := sub(spIssuer, kid...)
	dupUn := append(append(append([]byte{}, un...), issuer...), issuer...)
	nb := append(append([]byte{}, b[:6+hl]...), byte(len(dupUn)>>8), byte(len(dupUn)))
	nb = append(append(nb, dupUn...), b[8+hl+ul:]...)
	mustRefuse(t, "unhashed twice", stored, withUIDs(t, stored, cp[0].raw, newPacket(tagSignature, nb)), own, "twice")

	// The unchanged area, signed by hand: accepted.
	u, s := handCert(t, e, id, func(h []byte) []byte { return h })
	if m, err := MergeUserIDs(stored, withUIDs(t, stored, u, s), own, time.Now()); err != nil || len(m.Added) != 1 {
		t.Fatalf("unchanged: %v", err)
	}
}

// browser-uids-review.json (written by web/scripts/crypto-check.mjs from
// testdata/go-keys.json): OpenPGP.js keys as setup.ts makes them and
// go-crypto keys as crypt.GenerateKey makes them, each with the upload
// addPairedUserID makes, which must all merge (no legitimate key may be
// locked out); and OpenPGP.js uploads with features 0x03 plus OCB and with
// two key-flag octets, which must not.
type reviewFixture struct {
	Compat []struct {
		Kind        string `json:"kind"`
		Fingerprint string `json:"fingerprint"`
		Stored      []byte `json:"stored"`
		Upload      []byte `json:"upload"`
	} `json:"compat"`
	Residual struct {
		Stored  []byte            `json:"stored"`
		Uploads map[string][]byte `json:"uploads"`
	} `json:"residual"`
}

const goKeysPath = "../../web/src/crypto/testdata/go-keys.json"

// TestWriteGoKeys writes go-crypto account keys (with and without a name)
// with their private keys, for crypto-check to add the paired user ID to
// (made once, or again with UPLANCE_WRITE_VECTORS=1).
func TestWriteGoKeys(t *testing.T) {
	path := filepath.FromSlash(goKeysPath)
	if _, err := os.Stat(path); err == nil && os.Getenv("UPLANCE_WRITE_VECTORS") != "1" {
		t.Skip("exists")
	}
	var out []map[string]any
	for i := range 12 {
		name := ""
		if i%2 == 0 {
			name = "Anna Example"
		}
		ak := NewAK()
		k, err := GenerateKey(1, 1, name, "anna@uplance.cloud", ak, time.Now().Add(-time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		e, err := OpenPrivate(1, 1, k.Fingerprint, ak, k.SealedPrivate)
		if err != nil {
			t.Fatal(err)
		}
		var sec bytes.Buffer
		if err := e.SerializePrivateWithoutSigning(&sec, nil); err != nil {
			t.Fatal(err)
		}
		out = append(out, map[string]any{"fingerprint": k.Fingerprint, "stored": k.Public, "private": sec.Bytes()})
	}
	b, _ := json.MarshalIndent(out, "", " ")
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestBrowserReviewFixture(t *testing.T) {
	b, err := os.ReadFile(filepath.FromSlash("../../web/src/crypto/testdata/browser-uids-review.json"))
	if os.IsNotExist(err) {
		t.Skip("no fixture: run node web/scripts/crypto-check.mjs")
	}
	if err != nil {
		t.Fatal(err)
	}
	var fx reviewFixture
	if err := json.Unmarshal(b, &fx); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	ok := allow("anna@uplance.cloud", "anna@uplance.email")
	for i, c := range fx.Compat {
		kinds[c.Kind]++
		if c.Kind == "openpgpjs" {
			if _, err := ValidateAccountKey(c.Stored, c.Fingerprint, "anna@uplance.cloud", "anna@uplance.email"); err != nil {
				t.Errorf("case %d: setup refused: %v", i, err)
			}
			if _, err := ValidateAccountKey(c.Stored, c.Fingerprint, "Anna@Uplance.Cloud"); err != nil {
				t.Errorf("case %d: setup (mixed case, no partner) refused: %v", i, err)
			}
		}
		m, err := MergeUserIDs(c.Stored, c.Upload, ok, time.Now())
		if err != nil || len(m.Added) != 1 || m.Added[0] != "anna@uplance.email" {
			t.Errorf("case %d (%s): merge: %v", i, c.Kind, err)
			continue
		}
		if c.Kind == "openpgpjs" {
			if _, err := ValidateAccountKey(m.Key, c.Fingerprint, "anna@uplance.cloud", "anna@uplance.email"); err != nil {
				t.Errorf("case %d: merged key fails setup validation: %v", i, err)
			}
		}
	}
	if kinds["openpgpjs"] < 20 || kinds["go"] < 10 {
		t.Fatalf("fixture has %v cases", kinds)
	}
	if len(fx.Residual.Uploads) != 2 {
		t.Fatalf("residual uploads: %d", len(fx.Residual.Uploads))
	}
	for name, up := range fx.Residual.Uploads {
		_, err := MergeUserIDs(fx.Residual.Stored, up, allow("anna@uplance.email"), time.Now())
		if !IsUIDError(err) || !strings.Contains(err.Error(), "subpacket type") {
			t.Errorf("%s: %v, want refused", name, err)
		}
	}
}
