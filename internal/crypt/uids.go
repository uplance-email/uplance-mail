package crypt

// User IDs for the paired address (docs/E2EE.md, "User IDs for the paired
// address"). The browser, which alone holds the private key, adds a user ID
// with a fresh self-certification for each address the server allows (the
// paired partner of the sign-up address) and uploads the public key;
// MergeUserIDs checks that upload against the stored key and builds the key
// the server keeps.
//
// The server never takes the uploaded key as it is. It keeps every packet it
// already had, byte for byte (primary key, direct signatures, the existing
// user IDs with all their signatures, the subkeys with their bindings), and
// takes from the upload only the new user IDs, each with exactly one
// self-certification (the newest valid one, as go-crypto serializes it),
// whose key expiry, flags, features and preferences must equal those of the
// primary user's self-certification. So an upload adds user IDs and changes
// nothing that an implementation derives from the key.

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"slices"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// UIDError is a refused user-ID upload; Msg is safe to show.
type UIDError struct{ Msg string }

func (e *UIDError) Error() string { return "crypt: " + e.Msg }

func uidErr(format string, a ...any) error { return &UIDError{Msg: fmt.Sprintf(format, a...)} }

// Two reasons an upload is refused that callers may want to tell apart.
var (
	errSecretPacket = &UIDError{Msg: "the upload contains private key material"}
	errRevocation   = &UIDError{Msg: "revocations cannot be uploaded"}
)

// OpenPGP packet tags (RFC 4880 4.3).
const (
	tagSignature    = 2
	tagSecretKey    = 5
	tagPublicKey    = 6
	tagSecretSubkey = 7
	tagUserID       = 13
	tagPublicSubkey = 14
)

// rawPacket is one packet of a serialized key: its tag and its complete
// bytes (header and body), so it can be copied unchanged.
type rawPacket struct {
	tag int
	raw []byte
}

// splitPackets cuts b into packets without interpreting them. Partial and
// indeterminate lengths are refused: a key never has them.
func splitPackets(b []byte) ([]rawPacket, error) {
	var out []rawPacket
	for len(b) > 0 {
		if b[0]&0x80 == 0 {
			return nil, uidErr("not an OpenPGP key")
		}
		var tag, hdr, n int
		if b[0]&0x40 != 0 { // new format
			tag = int(b[0] & 0x3f)
			if len(b) < 2 {
				return nil, uidErr("truncated packet")
			}
			switch l0 := int(b[1]); {
			case l0 < 192:
				hdr, n = 2, l0
			case l0 < 224:
				if len(b) < 3 {
					return nil, uidErr("truncated packet")
				}
				hdr, n = 3, (l0-192)<<8+int(b[2])+192
			case l0 == 255:
				if len(b) < 6 {
					return nil, uidErr("truncated packet")
				}
				hdr, n = 6, int(b[2])<<24|int(b[3])<<16|int(b[4])<<8|int(b[5])
			default:
				return nil, uidErr("partial packet lengths are not allowed in a key")
			}
		} else { // old format
			tag = int(b[0]>>2) & 0x0f
			switch b[0] & 3 {
			case 0:
				hdr = 2
			case 1:
				hdr = 3
			case 2:
				hdr = 5
			default:
				return nil, uidErr("indeterminate packet lengths are not allowed in a key")
			}
			if len(b) < hdr {
				return nil, uidErr("truncated packet")
			}
			for _, c := range b[1:hdr] {
				n = n<<8 | int(c)
			}
		}
		if n < 0 || n > len(b)-hdr {
			return nil, uidErr("truncated packet")
		}
		out = append(out, rawPacket{tag: tag, raw: b[:hdr+n]})
		b = b[hdr+n:]
	}
	return out, nil
}

// readPacket parses one packet and requires the parser to have consumed all
// of it: go-crypto stops reading a signature after its MPIs, and bytes left
// in the packet would be read as packets of their own by every streaming
// parser later (packets smuggled past the checks).
func readPacket(raw []byte) (packet.Packet, error) {
	r := bytes.NewReader(raw)
	p, err := packet.Read(r)
	if err != nil {
		return nil, uidErr("a packet does not parse: %v", err)
	}
	if r.Len() != 0 {
		return nil, uidErr("a packet has %d bytes its parser does not read", r.Len())
	}
	return p, nil
}

// packetBody strips the header of one complete packet (as splitPackets cut it).
func packetBody(raw []byte) []byte {
	if raw[0]&0x40 != 0 {
		switch l0 := raw[1]; {
		case l0 < 192:
			return raw[2:]
		case l0 < 224:
			return raw[3:]
		default:
			return raw[6:]
		}
	}
	return raw[[]int{2, 3, 5}[raw[0]&3]:]
}

// Subpacket types (RFC 4880 5.2.3.1) a new self-certification may carry.
const (
	spCreationTime    = 2
	spKeyExpiration   = 9
	spPrefSymmetric   = 11
	spIssuer          = 16
	spNotation        = 20
	spPrefHash        = 21
	spPrefCompression = 22
	spPrimaryUserID   = 25
	spKeyFlags        = 27
	spFeatures        = 30
	spIssuerFpr       = 33
	spPrefAEADv5      = 34
	spPrefCipherSuite = 39
)

// saltNotation is the random salt OpenPGP.js puts into every signature
// (config.nonDeterministicSignaturesViaNotation).
const saltNotation = "salt@notations.openpgpjs.org"

// subpacket is one signature subpacket: its type (without the critical
// bit), the critical bit and its payload.
type subpacket struct {
	typ      int
	critical bool
	payload  []byte
}

// parseSubpackets cuts a subpacket area into its subpackets.
func parseSubpackets(area []byte) ([]subpacket, error) {
	var out []subpacket
	for len(area) > 0 {
		var hdr, n int
		switch l0 := int(area[0]); {
		case l0 < 192:
			hdr, n = 1, l0
		case l0 < 255:
			if len(area) < 2 {
				return nil, uidErr("truncated subpacket")
			}
			hdr, n = 2, (l0-192)<<8+int(area[1])+192
		default:
			if len(area) < 5 {
				return nil, uidErr("truncated subpacket")
			}
			hdr, n = 5, int(area[1])<<24|int(area[2])<<16|int(area[3])<<8|int(area[4])
		}
		if n < 1 || n > len(area)-hdr {
			return nil, uidErr("truncated subpacket")
		}
		out = append(out, subpacket{typ: int(area[hdr] & 0x7f), critical: area[hdr]&0x80 != 0, payload: area[hdr+1 : hdr+n]})
		area = area[hdr+n:]
	}
	return out, nil
}

// sigAreas returns the hashed and unhashed subpackets of a v4 signature
// packet (raw: header and body).
func sigAreas(raw []byte) (hashed, unhashed []subpacket, err error) {
	b := packetBody(raw)
	if len(b) < 8 || b[0] != 4 {
		return nil, nil, uidErr("not a v4 signature")
	}
	hl := int(b[4])<<8 | int(b[5])
	if len(b) < 8+hl {
		return nil, nil, uidErr("truncated signature")
	}
	ul := int(b[6+hl])<<8 | int(b[7+hl])
	if len(b) < 8+hl+ul {
		return nil, nil, uidErr("truncated signature")
	}
	if hashed, err = parseSubpackets(b[6 : 6+hl]); err != nil {
		return nil, nil, err
	}
	if unhashed, err = parseSubpackets(b[8+hl : 8+hl+ul]); err != nil {
		return nil, nil, err
	}
	return hashed, unhashed, nil
}

// keyPropertyTypes are the subpackets that carry what implementations
// derive from a user ID's self-certification: key expiry, the preferred
// algorithms (symmetric, hash, compression, v5 AEAD, cipher suites), key
// flags and features.
var keyPropertyTypes = []int{spKeyExpiration, spPrefSymmetric, spPrefHash, spPrefCompression, spKeyFlags, spFeatures, spPrefAEADv5, spPrefCipherSuite}

// checkSubpackets checks the subpackets of a new self-certification (raw:
// the whole v4 signature packet) against ref, the raw self-certification of
// the primary user ID:
//
//   - no subpacket type appears twice, in either area (implementations
//     disagree on which of two wins: GnuPG takes the first, go-crypto the
//     last or ORs flags);
//   - the hashed area holds only creation time, issuer, issuer fingerprint,
//     the OpenPGP.js salt notation (not critical) and the key-property
//     subpackets; the unhashed area only issuer and issuer fingerprint. No
//     primary-user-ID subpacket (the sign-up address stays primary), no
//     revocation key, key server, policy URI or anything unknown;
//   - each key-property subpacket is there exactly when ref has it, with
//     the very same payload bytes (not go-crypto's reading of them, which
//     drops unknown feature bits and the v5 AEAD preferences).
//
// So GnuPG, which takes key expiry, flags and preferences from the newest
// user-ID self-signature, sees the same key as before.
func checkSubpackets(raw, ref []byte, sig *packet.Signature, email string) error {
	hashed, unhashed, err := sigAreas(raw)
	if err != nil {
		return uidErr("the self-certification of %s: %s", email, strings.TrimPrefix(err.Error(), "crypt: "))
	}
	refHashed, _, err := sigAreas(ref)
	if err != nil {
		return fmt.Errorf("crypt: the primary user's self-certification: %w", err)
	}
	mine := map[int][]byte{}
	for _, sp := range hashed {
		if _, dup := mine[sp.typ]; dup {
			return uidErr("the self-certification of %s has the subpacket type %d twice", email, sp.typ)
		}
		mine[sp.typ] = sp.payload
		switch {
		case sp.typ == spCreationTime || sp.typ == spIssuer || sp.typ == spIssuerFpr || slices.Contains(keyPropertyTypes, sp.typ):
		case sp.typ == spNotation:
			if sp.critical {
				return uidErr("the self-certification of %s has a critical notation", email)
			}
		case sp.typ == spPrimaryUserID:
			return uidErr("the self-certification of %s may not carry the primary-user-ID flag", email)
		default:
			return uidErr("the self-certification of %s carries a subpacket of type %d", email, sp.typ)
		}
	}
	for _, n := range sig.Notations {
		if n.Name != saltNotation || n.IsCritical {
			return uidErr("the self-certification of %s carries the notation %q", email, n.Name)
		}
	}
	seen := map[int]bool{}
	for _, sp := range unhashed {
		if seen[sp.typ] {
			return uidErr("the self-certification of %s has the unhashed subpacket type %d twice", email, sp.typ)
		}
		seen[sp.typ] = true
		if sp.typ != spIssuer && sp.typ != spIssuerFpr {
			return uidErr("the self-certification of %s carries an unhashed subpacket of type %d", email, sp.typ)
		}
	}
	theirs := map[int][]byte{}
	for _, sp := range refHashed {
		if _, dup := theirs[sp.typ]; !dup {
			theirs[sp.typ] = sp.payload
		}
	}
	for _, t := range keyPropertyTypes {
		a, inMine := mine[t]
		b, inRef := theirs[t]
		if inMine != inRef || !bytes.Equal(a, b) {
			return uidErr("the self-certification of %s does not carry the key's expiry, flags, features and preferences (subpacket type %d)", email, t)
		}
	}
	return nil
}

// readEntityToEnd reads raw as exactly one key and nothing after it.
func readEntityToEnd(raw []byte) (*openpgp.Entity, error) {
	r := packet.NewReader(bytes.NewReader(raw))
	e, err := openpgp.ReadEntity(r)
	if err != nil {
		return nil, uidErr("the key does not read: %v", err)
	}
	if _, err := r.Next(); err != io.EOF {
		return nil, uidErr("there is more than one key")
	}
	return e, nil
}

// checkEntity requires e (read to its end) to have exactly the primary key
// primaryFpr, the subkeys subs (fingerprints, hex) and the user IDs ids.
func checkEntity(e *openpgp.Entity, primaryFpr []byte, subs map[string]bool, ids map[string]bool) error {
	if !bytes.Equal(e.PrimaryKey.Fingerprint, primaryFpr) {
		return uidErr("the key is not the account's key")
	}
	if len(e.Subkeys) != len(subs) {
		return uidErr("the key's subkeys are not the account's subkeys")
	}
	for _, sk := range e.Subkeys {
		if !subs[fmt.Sprintf("%X", sk.PublicKey.Fingerprint)] {
			return uidErr("the key's subkeys are not the account's subkeys")
		}
	}
	if len(e.Identities) != len(ids) {
		return uidErr("the key's user IDs are not the expected ones")
	}
	for id, ident := range e.Identities {
		if !ids[id] || ident.SelfSignature == nil {
			return uidErr("the key's user IDs are not the expected ones")
		}
	}
	return nil
}

// keyParts is a transferable public key cut into its parts.
type keyParts struct {
	packets  []rawPacket
	primary  *packet.PublicKey
	uids     []*uidPart
	subkeys  map[string]bool // fingerprints (hex)
	firstSub int             // index in packets of the first subkey (len(packets) if none)
	revoked  bool            // has a revocation signature of any kind
	nSubkeys int
}

type uidPart struct {
	id   string
	raw  rawPacket
	sigs []rawPacket
}

// parseKeyParts reads a binary public key. strict (an upload): only public
// key, user ID, subkey and signature packets are allowed; any secret key
// packet, user attribute or other packet is refused, and so is a revocation.
func parseKeyParts(b []byte, strict bool) (*keyParts, error) {
	pkts, err := splitPackets(b)
	if err != nil {
		return nil, err
	}
	if len(pkts) == 0 {
		return nil, uidErr("the key is empty")
	}
	k := &keyParts{packets: pkts, subkeys: map[string]bool{}, firstSub: len(pkts)}
	var cur *uidPart
	inSub := false
	for i, p := range pkts {
		switch p.tag {
		case tagSecretKey, tagSecretSubkey:
			return nil, errSecretPacket
		case tagPublicKey:
			if i != 0 {
				return nil, uidErr("more than one primary key")
			}
			pp, err := readPacket(p.raw)
			if err != nil {
				return nil, err
			}
			pk, ok := pp.(*packet.PublicKey)
			if !ok || pk.IsSubkey {
				return nil, uidErr("the primary key does not parse")
			}
			k.primary = pk
		case tagUserID:
			if i == 0 || inSub {
				return nil, uidErr("a user ID is out of place")
			}
			pp, err := readPacket(p.raw)
			if err != nil {
				return nil, err
			}
			u, ok := pp.(*packet.UserId)
			if !ok {
				return nil, uidErr("a user ID does not parse")
			}
			cur = &uidPart{id: u.Id, raw: p}
			k.uids = append(k.uids, cur)
		case tagPublicSubkey:
			if i == 0 {
				return nil, uidErr("the key starts with a subkey")
			}
			pp, err := readPacket(p.raw)
			if err != nil {
				return nil, err
			}
			sk, ok := pp.(*packet.PublicKey)
			if !ok || !sk.IsSubkey {
				return nil, uidErr("a subkey does not parse")
			}
			if !inSub {
				k.firstSub = i
			}
			inSub, cur = true, nil
			k.subkeys[fmt.Sprintf("%X", sk.Fingerprint)] = true
			k.nSubkeys++
		case tagSignature:
			if i == 0 {
				return nil, uidErr("the key starts with a signature")
			}
			pp, err := readPacket(p.raw)
			if err != nil {
				return nil, err
			}
			sig, ok := pp.(*packet.Signature)
			if !ok {
				return nil, uidErr("a signature does not parse")
			}
			switch sig.SigType {
			case packet.SigTypeKeyRevocation, packet.SigTypeSubkeyRevocation, packet.SigTypeCertificationRevocation:
				k.revoked = true
				if strict {
					return nil, errRevocation
				}
			}
			if cur != nil {
				cur.sigs = append(cur.sigs, p)
			}
		default:
			if strict {
				return nil, uidErr("packets of type %d are not allowed in the key", p.tag)
			}
		}
	}
	if k.primary == nil {
		return nil, uidErr("the key has no primary key")
	}
	return k, nil
}

// uidEmail returns the address of a user ID the browser adds: exactly
// "<address>", the address in lower case, nothing else (no name, no
// comment). ok is false for any other form.
func uidEmail(id string) (string, bool) {
	if len(id) < 3 || id[0] != '<' || id[len(id)-1] != '>' {
		return "", false
	}
	email := id[1 : len(id)-1]
	if email != strings.ToLower(email) || strings.ContainsAny(email, "<> \t\r\n\"()[],;:\\") {
		return "", false
	}
	a, err := mail.ParseAddress(email)
	if err != nil || a.Address != email || a.Name != "" || strings.Count(email, "@") != 1 {
		return "", false
	}
	return email, true
}

// UIDEmail returns the address of a user ID ("<a@b>", "Name <a@b>" or a
// bare address), lower case; "" if it has none.
func UIDEmail(id string) string {
	id = strings.TrimSpace(id)
	if i := strings.LastIndexByte(id, '<'); i >= 0 {
		if j := strings.IndexByte(id[i:], '>'); j > 0 {
			id = id[i+1 : i+j]
		}
	}
	id = strings.ToLower(strings.TrimSpace(id))
	if strings.Count(id, "@") != 1 || strings.ContainsAny(id, " <>") {
		return ""
	}
	return id
}

// strongHash: hashes accepted on a new self-certification.
func strongHash(h crypto.Hash) bool {
	switch h {
	case crypto.SHA256, crypto.SHA384, crypto.SHA512, crypto.SHA3_256, crypto.SHA3_512:
		return true
	}
	return false
}

// issuedBy reports whether sig names primary as its issuer (fingerprint or
// key ID). A signature naming no issuer counts as someone else's.
func issuedBy(sig *packet.Signature, primary *packet.PublicKey) bool {
	if len(sig.IssuerFingerprint) > 0 {
		return bytes.Equal(sig.IssuerFingerprint, primary.Fingerprint)
	}
	return sig.IssuerKeyId != nil && *sig.IssuerKeyId == primary.KeyId
}

// UIDMerge is the result of MergeUserIDs.
type UIDMerge struct {
	Key   []byte   // the key to store (the stored one when Added is empty)
	Added []string // addresses of the new user IDs, in upload order
	// Stripped counts the certifications by other keys that were dropped
	// from the new user IDs.
	Stripped int
}

// MergeUserIDs checks upload, a binary public key from the account's
// browser, against stored (the active key as the server keeps it) and
// returns the key to store: stored with the upload's new user IDs added.
// Refused (a *UIDError) when:
//
//   - the upload is larger than MaxAccountKeyBytes, or the result would be;
//   - it contains a secret key packet, a user attribute or any packet other
//     than public key, subkey, user ID and signature;
//   - it contains a revocation (key, subkey or certification);
//   - its primary key is not the stored one, or its set of subkeys differs
//     (by fingerprint, so by key material and creation time);
//   - a new user ID is not exactly "<address>" in lower case, or allowed
//     says no to its address, or it is there twice;
//   - a new user ID has no valid self-certification, or a certification
//     that names the primary key as issuer does not verify, is expired, is
//     from the future, uses a hash weaker than SHA-256, is not a v4
//     certification (types 0x10-0x13), or claims to be the primary user ID
//     (the sign-up address stays the primary one);
//   - that self-certification has any subpacket type twice, a key-property
//     subpacket (key expiry, key flags, features, preferred algorithms)
//     whose raw payload differs from the primary user's (or is there when
//     that one is not, or the other way round), a primary-user-ID flag, a
//     signature expiry, or any subpacket outside checkSubpackets' list;
//   - any packet holds bytes its parser does not read (readPacket), or the
//     result does not read back as exactly one key with the stored primary
//     key, the stored subkeys and the stored plus the new user IDs;
//   - the result would have more than MaxAccountKeyUIDs user IDs.
//
// Certifications of a new user ID by other keys (third parties, or no
// issuer named) are stripped, not refused; Stripped counts them. Of the
// valid self-certifications only the newest is kept. User IDs the stored
// key has already (by their exact text, or a new one whose address an
// existing user ID carries) are kept as stored, whatever the upload carries
// for them. allowed gets lower-case addresses.
func MergeUserIDs(stored, upload []byte, allowed func(email string) bool, now time.Time) (*UIDMerge, error) {
	if len(upload) > MaxAccountKeyBytes {
		return nil, uidErr("the key is larger than %d bytes", MaxAccountKeyBytes)
	}
	up, err := parseKeyParts(upload, true)
	if err != nil {
		return nil, err
	}
	st, err := parseKeyParts(stored, false)
	if err != nil {
		return nil, fmt.Errorf("crypt: the stored key: %w", err)
	}
	if !bytes.Equal(up.primary.Fingerprint, st.primary.Fingerprint) || up.primary.Version != 4 {
		return nil, uidErr("the primary key is not the account's key")
	}
	if up.nSubkeys != len(up.subkeys) || len(up.subkeys) != len(st.subkeys) {
		return nil, uidErr("the subkeys are not the account's subkeys")
	}
	for fp := range up.subkeys {
		if !st.subkeys[fp] {
			return nil, uidErr("the subkeys are not the account's subkeys")
		}
	}

	// The primary user's self-certification: a new one must carry its key
	// properties (sameKeyProperties).
	se, err := readEntityToEnd(stored)
	if err != nil {
		return nil, fmt.Errorf("crypt: the stored key: %w", err)
	}
	pi := se.PrimaryIdentity()
	if pi == nil || pi.SelfSignature == nil {
		return nil, uidErr("the stored key has no primary user ID")
	}
	// Its raw bytes, for checkSubpackets: go-crypto keeps the subpackets
	// as read, so serializing gives them back unchanged.
	var refRaw bytes.Buffer
	if err := pi.SelfSignature.Serialize(&refRaw); err != nil {
		return nil, err
	}
	ref := refRaw.Bytes()

	have := map[string]bool{}     // exact user ID text
	haveAddr := map[string]bool{} // addresses of stored user IDs
	for _, u := range st.uids {
		have[u.id] = true
		if e := UIDEmail(u.id); e != "" {
			haveAddr[e] = true
		}
	}
	res := &UIDMerge{}
	var insert [][]byte
	seen := map[string]bool{}
	for _, u := range up.uids {
		if have[u.id] {
			continue
		}
		email, ok := uidEmail(u.id)
		if !ok {
			return nil, uidErr("a new user ID is not a plain address: %q", u.id)
		}
		if seen[email] {
			return nil, uidErr("the user ID %s is there twice", email)
		}
		seen[email] = true
		if haveAddr[email] {
			continue
		}
		if allowed == nil || !allowed(email) {
			return nil, uidErr("%s is not an address of this account", email)
		}
		var best *packet.Signature
		var bestRaw []byte
		for _, sp := range u.sigs {
			pp, err := readPacket(sp.raw)
			if err != nil {
				return nil, err
			}
			sig := pp.(*packet.Signature)
			if !issuedBy(sig, st.primary) {
				res.Stripped++
				continue
			}
			switch {
			case sig.Version != 4 || sig.SigType < packet.SigTypeGenericCert || sig.SigType > packet.SigTypePositiveCert:
				return nil, uidErr("the self-certification of %s has the wrong type", email)
			case !strongHash(sig.Hash):
				return nil, uidErr("the self-certification of %s uses a weak hash", email)
			case sig.IsPrimaryId != nil:
				return nil, uidErr("%s cannot become the primary user ID", email)
			case sig.CreationTime.After(now.Add(5*time.Minute)) || sig.CreationTime.Before(st.primary.CreationTime):
				return nil, uidErr("the self-certification of %s has an impossible date", email)
			case sig.SigLifetimeSecs != nil:
				return nil, uidErr("the self-certification of %s expires", email)
			case sig.SigExpired(now):
				return nil, uidErr("the self-certification of %s has expired", email)
			}
			if err := st.primary.VerifyUserIdSignature(u.id, st.primary, sig); err != nil {
				return nil, uidErr("the self-certification of %s does not verify", email)
			}
			if err := checkSubpackets(sp.raw, ref, sig, email); err != nil {
				return nil, err
			}
			if best == nil || sig.CreationTime.After(best.CreationTime) {
				best, bestRaw = sig, sp.raw
			}
		}
		if best == nil {
			return nil, uidErr("%s has no self-certification", email)
		}
		// What goes in is go-crypto's own serialization of the parsed
		// packets, and it must be the very bytes that were checked.
		var uw, sw bytes.Buffer
		if err := (&packet.UserId{Id: u.id}).Serialize(&uw); err != nil {
			return nil, err
		}
		if err := best.Serialize(&sw); err != nil {
			return nil, err
		}
		if !bytes.Equal(packetBody(uw.Bytes()), packetBody(u.raw.raw)) || !bytes.Equal(packetBody(sw.Bytes()), packetBody(bestRaw)) {
			return nil, uidErr("the self-certification of %s does not serialize back to itself", email)
		}
		res.Added = append(res.Added, email)
		insert = append(insert, uw.Bytes(), sw.Bytes())
	}
	if len(res.Added) == 0 {
		res.Key = stored
		return res, nil
	}
	if len(st.uids)+len(res.Added) > MaxAccountKeyUIDs {
		return nil, uidErr("the key would have more than %d user IDs", MaxAccountKeyUIDs)
	}
	var b bytes.Buffer
	for i, p := range st.packets {
		if i == st.firstSub {
			for _, r := range insert {
				b.Write(r)
			}
		}
		b.Write(p.raw)
	}
	if st.firstSub == len(st.packets) {
		for _, r := range insert {
			b.Write(r)
		}
	}
	if b.Len() > MaxAccountKeyBytes {
		return nil, uidErr("the key would be larger than %d bytes", MaxAccountKeyBytes)
	}
	// What is stored must read back, to its end, as exactly one key: the
	// stored primary key and subkeys, the stored user IDs and the new ones.
	if _, err := parseKeyParts(b.Bytes(), false); err != nil {
		return nil, err
	}
	e, err := readEntityToEnd(b.Bytes())
	if err != nil {
		return nil, err
	}
	ids := map[string]bool{}
	for _, u := range st.uids {
		ids[u.id] = true
	}
	for _, email := range res.Added {
		ids["<"+email+">"] = true
	}
	if err := checkEntity(e, st.primary.Fingerprint, st.subkeys, ids); err != nil {
		return nil, err
	}
	res.Key = b.Bytes()
	return res, nil
}

// KeyUIDEmails lists the addresses of a public key's user IDs, lower case,
// in key order (user IDs without an address are left out).
func KeyUIDEmails(raw []byte) ([]string, error) {
	k, err := parseKeyParts(raw, false)
	if err != nil {
		return nil, err
	}
	var out []string
	seen := map[string]bool{}
	for _, u := range k.uids {
		if e := UIDEmail(u.id); e != "" && !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	return out, nil
}

// IsUIDError reports whether err is a refused user-ID upload.
func IsUIDError(err error) bool {
	var e *UIDError
	return errors.As(err, &e)
}
