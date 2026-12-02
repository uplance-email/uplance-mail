package crypt

// Regression tests from the security review of the user-ID upload
// (docs/E2EE.md, "User IDs for the paired address").

import (
	"bytes"
	"crypto"
	"sync"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// newPacket wraps body in a new-format header with a 4-octet length.
func newPacket(tag byte, body []byte) []byte {
	n := len(body)
	return append([]byte{0xc0 | tag, 0xff, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}, body...)
}

// smuggle returns sig (a whole packet) with hidden appended inside the same
// packet, after the signature's MPIs, where go-crypto's signature parser
// stops reading.
func smuggle(sig, hidden []byte) []byte {
	return newPacket(tagSignature, append(append([]byte{}, packetBody(sig)...), hidden...))
}

// A key holder hides a foreign encryption subkey (with a valid binding by
// the account key) and a second primary key in the slack of the new user
// ID's self-certification. Before the fix the merge took it and the server
// then sealed new mail to the foreign subkey.
func TestReviewSubkeySwapRefused(t *testing.T) {
	e := newEntity(t, "anna@uplance.cloud")
	stored := pubBytes(t, e)
	other := newEntity(t, "eve@evil.test")
	cert, _ := splitPackets(certify(t, e, "<anna@uplance.email>", nil))

	sub := other.Subkeys[0].PublicKey
	keyID := e.PrimaryKey.KeyId
	bind := &packet.Signature{Version: 4, SigType: packet.SigTypeSubkeyBinding, PubKeyAlgo: e.PrimaryKey.PubKeyAlgo,
		Hash: crypto.SHA256, CreationTime: time.Now().Add(-time.Minute), IssuerKeyId: &keyID, IssuerFingerprint: e.PrimaryKey.Fingerprint,
		FlagsValid: true, FlagEncryptCommunications: true, FlagEncryptStorage: true}
	if err := bind.SignKey(sub, e.PrivateKey, nil); err != nil {
		t.Fatal(err)
	}
	var hidden bytes.Buffer
	sub.Serialize(&hidden)
	bind.Serialize(&hidden)
	other.PrimaryKey.Serialize(&hidden)
	upload := withUIDs(t, stored, cert[0].raw, smuggle(cert[1].raw, hidden.Bytes()))
	mustRefuse(t, "subkey swap", stored, upload, allow("anna@uplance.email"), "does not read")

	// The setup validator refuses the same bytes.
	pk, _ := ParsePublic(upload)
	if _, err := ValidateAccountKey(upload, pk.Fingerprint, "anna@uplance.cloud", "anna@uplance.email"); err == nil {
		t.Fatal("ValidateAccountKey took a key with hidden packets")
	}
}

// User IDs for other addresses hidden in the slack of the new
// self-certification (an alias, another account, an external address, and
// enough of them to pass the user-ID limit).
func TestReviewSmuggledUserIDsRefused(t *testing.T) {
	e := newEntity(t, "anna@uplance.cloud")
	stored := pubBytes(t, e)
	cert, _ := splitPackets(certify(t, e, "<anna@uplance.email>", nil))
	var hidden []byte
	for _, id := range []string{"<mellow.storm.1443@uplance.cloud>", "<bob@uplance.cloud>", "<ceo@bank.example>"} {
		hidden = append(hidden, certify(t, e, id, nil)...)
	}
	for i := range 20 {
		hidden = append(hidden, certify(t, e, "<x"+string(rune('a'+i))+"@cap.example>", nil)...)
	}
	upload := withUIDs(t, stored, cert[0].raw, smuggle(cert[1].raw, hidden))
	mustRefuse(t, "smuggled user IDs", stored, upload, allow("anna@uplance.email"), "does not read")

	// Any packet with bytes its parser leaves unread is refused, also a
	// single trailing byte, also in a user ID's place.
	mustRefuse(t, "one trailing byte", stored, withUIDs(t, stored, cert[0].raw, smuggle(cert[1].raw, []byte{0})), allow("anna@uplance.email"), "does not read")
}

// The new self-certification may not change what implementations derive
// from the key: GnuPG takes key expiry and flags from the newest user ID
// self-signature, so a 60-second key lifetime on it expired the whole key.
func TestReviewKeyPropertiesPinned(t *testing.T) {
	e := newEntity(t, "anna@uplance.cloud")
	stored := pubBytes(t, e)
	own := allow("anna@uplance.email")
	for name, mut := range map[string]func(*packet.Signature){
		"key lifetime":       func(s *packet.Signature) { l := uint32(60); s.KeyLifetimeSecs = &l },
		"no certify flag":    func(s *packet.Signature) { s.FlagCertify = false },
		"encrypt flag":       func(s *packet.Signature) { s.FlagEncryptCommunications = true },
		"symmetric prefs":    func(s *packet.Signature) { s.PreferredSymmetric = []uint8{uint8(packet.CipherAES128)} },
		"hash prefs":         func(s *packet.Signature) { s.PreferredHash = []uint8{2} },
		"compression prefs":  func(s *packet.Signature) { s.PreferredCompression = []uint8{1} },
		"AEAD":               func(s *packet.Signature) { s.SEIPDv2 = true; s.PreferredCipherSuites = [][2]uint8{{9, 2}} },
		"signature lifetime": func(s *packet.Signature) { l := uint32(3600); s.SigLifetimeSecs = &l },
	} {
		mustRefuse(t, name, stored, withUIDs(t, stored, certify(t, e, "<anna@uplance.email>", mut)), own, "")
	}
	for name, c := range map[string]struct {
		mut  func(*packet.Signature)
		want string
	}{
		"policy URI":       {func(s *packet.Signature) { s.PolicyURI = "https://evil.test/policy" }, "type 26"},
		"preferred keysrv": {func(s *packet.Signature) { s.PreferredKeyserver = "hkps://evil.test" }, "type 24"},
		"signer user ID":   {func(s *packet.Signature) { id := "x"; s.SignerUserId = &id }, "type 28"},
		// go-crypto adds its own salt notation, so this one is there twice too.
		"foreign notation": {func(s *packet.Signature) { s.Notations = []*packet.Notation{{Name: "x@evil.test", Value: []byte("1")}} }, ""},
		"keyserver no-mod": {func(s *packet.Signature) { s.KeyserverPrefsValid = true; s.KeyserverPrefNoModify = true }, "type 23"},
	} {
		mustRefuse(t, name, stored, withUIDs(t, stored, certify(t, e, "<anna@uplance.email>", c.mut)), own, c.want)
	}
	// A non-critical salt notation (what OpenPGP.js adds) is fine.
	ok := certify(t, e, "<anna@uplance.email>", func(s *packet.Signature) {
		s.Notations = []*packet.Notation{{Name: saltNotation, Value: bytes.Repeat([]byte{7}, 32)}}
	})
	if _, err := MergeUserIDs(stored, withUIDs(t, stored, ok), own, time.Now()); err != nil {
		t.Fatalf("salt notation: %v", err)
	}
}

// checkSubpackets refuses subpackets go-crypto cannot even write, such as a
// revocation key (type 12) and unknown critical ones.
func TestReviewCheckSubpackets(t *testing.T) {
	body := func(hashed, unhashed []byte) []byte {
		b := []byte{4, 0x13, 22, 8, byte(len(hashed) >> 8), byte(len(hashed))}
		b = append(b, hashed...)
		b = append(b, byte(len(unhashed)>>8), byte(len(unhashed)))
		b = append(b, unhashed...)
		return newPacket(tagSignature, append(b, 0, 0))
	}
	creation := []byte{5, spCreationTime, 0, 0, 0, 1}
	sig := &packet.Signature{}
	for name, c := range map[string]struct {
		raw  []byte
		want string
	}{
		"revocation key":   {body(append(append([]byte{}, creation...), 23, 12, 0x80, 22, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20), nil), "type 12"},
		"critical unknown": {body(append(append([]byte{}, creation...), 2, 0x80|100, 0), nil), "type 100"},
		"unknown":          {body(append(append([]byte{}, creation...), 2, 101, 0), nil), "type 101"},
		"unhashed other":   {body(creation, []byte{2, 27, 3}), "unhashed"},
		"truncated":        {body(append(append([]byte{}, creation...), 9, 27), nil), "truncated"},
		// A notation subpacket with the critical bit (go-crypto does not write one).
		"critical notation": {body(append(append([]byte{}, creation...), 3, 0x80|spNotation, 0, 0), nil), "critical notation"},
	} {
		if err := checkSubpackets(c.raw, c.raw, sig, "a@b"); err == nil || !bytes.Contains([]byte(err.Error()), []byte(c.want)) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	plain := body(creation, []byte{9, spIssuer, 1, 2, 3, 4, 5, 6, 7, 8})
	if err := checkSubpackets(plain, plain, sig, "a@b"); err != nil {
		t.Fatalf("plain: %v", err)
	}
}

// Setup takes only the sign-up address and its paired partner as user IDs.
func TestReviewSetupAllowlist(t *testing.T) {
	e := newEntity(t, "anna@uplance.cloud")
	stored := pubBytes(t, e)
	pk, _ := ParsePublic(stored)
	if _, err := ValidateAccountKey(stored, pk.Fingerprint, "anna@uplance.cloud"); err != nil {
		t.Fatal(err)
	}
	partner := withUIDs(t, stored, certify(t, e, "<anna@uplance.email>", nil))
	if _, err := ValidateAccountKey(partner, pk.Fingerprint, "anna@uplance.cloud", "anna@uplance.email"); err != nil {
		t.Fatalf("partner: %v", err)
	}
	if _, err := ValidateAccountKey(partner, pk.Fingerprint, "anna@uplance.cloud"); err == nil {
		t.Fatal("the partner was taken without being allowed")
	}
	for _, id := range []string{"<mellow.storm.1443@uplance.cloud>", "<bob@uplance.cloud>", "<ceo@bank.example>"} {
		key := withUIDs(t, stored, certify(t, e, id, nil))
		if _, err := ValidateAccountKey(key, pk.Fingerprint, "anna@uplance.cloud", "anna@uplance.email"); err == nil {
			t.Fatalf("%s accepted at setup", id)
		}
	}
	// Secret key material and revocations are refused at setup too.
	var sec bytes.Buffer
	if err := e.SerializePrivate(&sec, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateAccountKey(sec.Bytes(), pk.Fingerprint, "anna@uplance.cloud"); err == nil {
		t.Fatal("secret key accepted at setup")
	}
}

// ── fuzzing (seeds run as ordinary tests) ──

var (
	fzOnce                           sync.Once
	fzE                              *openpgp.Entity
	fzStored, fzGood, fzGood2, fzBad []byte
)

func fzSetup(t testing.TB) {
	fzOnce.Do(func() {
		tt := &testing.T{}
		e, err := openpgp.NewEntity("", "", "anna@uplance.cloud", pgpConfig(time.Now().Add(-time.Hour)))
		if err != nil {
			panic(err)
		}
		fzE = e
		var b bytes.Buffer
		if err := e.Serialize(&b); err != nil {
			panic(err)
		}
		fzStored = b.Bytes()
		fzGood = withUIDs(tt, fzStored, certify(tt, e, "<anna@uplance.email>", nil))
		fzGood2 = withUIDs(tt, fzStored, append(certify(tt, e, "<anna@uplance.email>", nil), certify(tt, e, "<evil@x.test>", nil)...))
		c, _ := splitPackets(certify(tt, e, "<anna@uplance.email>", nil))
		fzBad = withUIDs(tt, fzStored, c[0].raw, smuggle(c[1].raw, certify(tt, e, "<evil@x.test>", nil)))
	})
}

// Every packet splitPackets cuts reads, with readPacket, to its last byte
// as what its tag says, and the packets concatenate to the input.
func FuzzSplitPackets(f *testing.F) {
	fzSetup(f)
	for _, s := range [][]byte{fzStored, fzGood, fzGood2, fzBad, {0x99, 0x00, 0x01, 0xb4, 0x00}, {0xcd, 0xff, 0, 0, 0, 1, 'a'}, {0xb7, 0x00}} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		pkts, err := splitPackets(b)
		if err != nil {
			return
		}
		var cat []byte
		for _, p := range pkts {
			cat = append(cat, p.raw...)
			if p.tag != tagPublicKey && p.tag != tagPublicSubkey && p.tag != tagUserID && p.tag != tagSignature {
				continue
			}
			pp, err := readPacket(p.raw)
			if err != nil {
				continue
			}
			switch x := pp.(type) {
			case *packet.PublicKey:
				if (p.tag == tagPublicKey) == x.IsSubkey {
					t.Fatalf("tag %d but PublicKey subkey=%v", p.tag, x.IsSubkey)
				}
			case *packet.UserId:
				if p.tag != tagUserID {
					t.Fatalf("tag %d but UserId", p.tag)
				}
			case *packet.Signature:
				if p.tag != tagSignature {
					t.Fatalf("tag %d but Signature", p.tag)
				}
			}
		}
		if !bytes.Equal(cat, b) {
			t.Fatal("packets do not concatenate to the input")
		}
	})
}

// Whatever MergeUserIDs accepts is the stored key with only allowed user
// IDs added, each with one self-certification that verifies, and it reads
// to its end as exactly that key.
func FuzzMergeUserIDs(f *testing.F) {
	fzSetup(f)
	for _, s := range [][]byte{fzGood, fzGood2, fzStored, fzBad} {
		f.Add(s)
	}
	allowed := func(e string) bool { return e == "anna@uplance.cloud" || e == "anna@uplance.email" }
	now := time.Now()
	f.Fuzz(func(t *testing.T, up []byte) {
		m, err := MergeUserIDs(fzStored, up, allowed, now)
		if err != nil {
			if !IsUIDError(err) {
				t.Fatalf("non-UID error: %v", err)
			}
			return
		}
		if len(m.Added) == 0 {
			if !bytes.Equal(m.Key, fzStored) {
				t.Fatal("nothing added but the key changed")
			}
			return
		}
		st, _ := splitPackets(fzStored)
		res, err := splitPackets(m.Key)
		if err != nil || len(res) != len(st)+2*len(m.Added) {
			t.Fatalf("result: %v, %d packets", err, len(res))
		}
		e, err := readEntityToEnd(m.Key)
		if err != nil || len(e.Identities) != 1+len(m.Added) || len(e.Subkeys) != len(fzE.Subkeys) ||
			!bytes.Equal(e.Subkeys[0].PublicKey.Fingerprint, fzE.Subkeys[0].PublicKey.Fingerprint) {
			t.Fatalf("merged key: %v", err)
		}
		for _, p := range res {
			if p.tag == tagUserID {
				pp, err := readPacket(p.raw)
				if err != nil {
					t.Fatal(err)
				}
				if id := pp.(*packet.UserId).Id; id != "<anna@uplance.cloud>" && id != "<anna@uplance.email>" {
					t.Fatalf("user ID %q", id)
				}
			}
		}
	})
}

// TestReviewSeedsRefused: the seeds that must not merge.
func TestReviewSeedsRefused(t *testing.T) {
	fzSetup(t)
	allowed := allow("anna@uplance.cloud", "anna@uplance.email")
	for name, b := range map[string][]byte{"foreign user ID": fzGood2, "smuggled": fzBad} {
		if _, err := MergeUserIDs(fzStored, b, allowed, time.Now()); !IsUIDError(err) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if m, err := MergeUserIDs(fzStored, fzGood, allowed, time.Now()); err != nil || len(m.Added) != 1 {
		t.Fatalf("good: %v", err)
	}
}
