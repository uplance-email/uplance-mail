package keylookup

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"net/mail"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// maxKeyBytes bounds a public key we parse (WKD answer, import). Keys with
// many signatures from key servers can be large; WKD keys are small.
const maxKeyBytes = 64 << 10

// maxUserIDs bounds the user IDs of a key we keep.
const maxUserIDs = 16

var (
	// ErrNoKey: the data holds no OpenPGP public key.
	ErrNoKey = errors.New("keylookup: no OpenPGP public key")
	// ErrNoUID: no key in the data has a user ID with the asked address.
	ErrNoUID = errors.New("keylookup: no user ID for this address")
	// ErrSecret: the data holds a private key, which is never stored.
	ErrSecret = errors.New("keylookup: private key material")
)

// KeyInfo describes one validated public key for an address.
type KeyInfo struct {
	Fingerprint string   // upper-case hex
	UserIDs     []string // the key's user IDs (as printed)
	Emails      []string // the addresses of its user IDs, lowercase
	Expired     bool     // the key, the user ID or its self-signature has expired
	Revoked     bool     // the key or the user ID is revoked
	CanEncrypt  bool     // a subkey (or the primary key) can encrypt now
	Binary      []byte   // the transferable public key (only the matching entity)
}

// Usable reports whether mail can be encrypted to the key now.
func (k *KeyInfo) Usable() bool { return k != nil && !k.Expired && !k.Revoked && k.CanEncrypt }

// Armored returns the key as an ASCII-armored public key block.
func (k *KeyInfo) Armored() string {
	var b bytes.Buffer
	w, err := armor.Encode(&b, openpgp.PublicKeyType, nil)
	if err != nil {
		return ""
	}
	_, _ = w.Write(k.Binary)
	_ = w.Close()
	return b.String()
}

// readEntities reads binary or ASCII-armored public keys.
func readEntities(data []byte) (openpgp.EntityList, error) {
	if len(data) == 0 || len(data) > maxKeyBytes*4/3+4096 {
		return nil, ErrNoKey
	}
	var r io.Reader = bytes.NewReader(data) // binary: never trimmed
	if trimmed := bytes.TrimSpace(data); bytes.HasPrefix(trimmed, []byte("-----BEGIN")) {
		block, err := armor.Decode(bytes.NewReader(trimmed))
		if err != nil {
			return nil, ErrNoKey
		}
		if block.Type == openpgp.PrivateKeyType {
			return nil, ErrSecret
		}
		if block.Type != openpgp.PublicKeyType {
			return nil, ErrNoKey
		}
		r = io.LimitReader(block.Body, maxKeyBytes+1)
	}
	el, err := openpgp.ReadKeyRing(r)
	if err != nil || len(el) == 0 {
		return nil, ErrNoKey
	}
	for _, e := range el {
		if e.PrivateKey != nil {
			return nil, ErrSecret
		}
	}
	return el, nil
}

// Inspect validates data (binary or armored) as a public key for email
// (lowercase address; "" = the first key) at now. The key with a valid,
// self-signed user ID for the address is chosen; among several, a usable
// one first. ErrNoUID if none has the address.
func Inspect(data []byte, email string, now time.Time) (*KeyInfo, error) {
	el, err := readEntities(data)
	if err != nil {
		return nil, err
	}
	var best *KeyInfo
	for _, e := range el {
		k, ok := inspectEntity(e, email, now)
		if !ok {
			continue
		}
		if best == nil || k.Usable() && !best.Usable() {
			best = k
		}
	}
	if best == nil {
		return nil, ErrNoUID
	}
	return best, nil
}

// InspectAll returns every key of data with at least one user ID address
// (for an import: one entry per key).
func InspectAll(data []byte, now time.Time) ([]*KeyInfo, error) {
	el, err := readEntities(data)
	if err != nil {
		return nil, err
	}
	var out []*KeyInfo
	for _, e := range el {
		if k, ok := inspectEntity(e, "", now); ok && len(k.Emails) > 0 {
			out = append(out, k)
		}
	}
	if len(out) == 0 {
		return nil, ErrNoUID
	}
	return out, nil
}

func inspectEntity(e *openpgp.Entity, email string, now time.Time) (*KeyInfo, bool) {
	k := &KeyInfo{Fingerprint: strings.ToUpper(hex.EncodeToString(e.PrimaryKey.Fingerprint))}
	var match *openpgp.Identity
	for _, id := range e.Identities {
		if id.UserId == nil || id.SelfSignature == nil {
			continue
		}
		if len(k.UserIDs) < maxUserIDs {
			k.UserIDs = append(k.UserIDs, id.Name)
		}
		addr := uidEmail(id.UserId)
		if addr != "" && len(k.Emails) < maxUserIDs {
			k.Emails = append(k.Emails, addr)
		}
		if match == nil && addr != "" && (email == "" || addr == email) {
			match = id
		}
	}
	if match == nil {
		return nil, false
	}
	k.Revoked = e.Revoked(now) || match.Revoked(now)
	k.Expired = match.SelfSignature.SigExpired(now) || e.PrimaryKey.KeyExpired(match.SelfSignature, now)
	if self, _ := e.PrimarySelfSignature(); self != nil && (self.SigExpired(now) || e.PrimaryKey.KeyExpired(self, now)) {
		k.Expired = true
	}
	_, k.CanEncrypt = e.EncryptionKey(now)
	var b bytes.Buffer
	if err := e.Serialize(&b); err != nil {
		return nil, false
	}
	k.Binary = b.Bytes()
	return k, true
}

// uidEmail is the lowercase address of a user ID ("Name <a@b>" or "a@b").
func uidEmail(u *packet.UserId) string {
	s := strings.TrimSpace(u.Email)
	if s == "" {
		if a, err := mail.ParseAddress(u.Id); err == nil {
			s = a.Address
		} else if strings.Contains(u.Id, "@") && !strings.ContainsAny(u.Id, " <>") {
			s = u.Id
		}
	}
	s = strings.ToLower(s)
	if !validEmail(s) {
		return ""
	}
	return s
}

// validEmail is a plausible lowercase address: local@domain.tld, no spaces.
func validEmail(s string) bool {
	if len(s) > 254 || strings.ContainsAny(s, " \t\r\n<>\"(),;:\\[]") {
		return false
	}
	at := strings.LastIndexByte(s, '@')
	if at <= 0 || at > 64 || at == len(s)-1 {
		return false
	}
	return validDomain(s[at+1:])
}

// validDomain is a DNS name with at least two labels (no IP literal).
func validDomain(d string) bool {
	if len(d) > 253 || !strings.Contains(d, ".") || strings.HasPrefix(d, ".") || strings.HasSuffix(d, ".") {
		return false
	}
	for _, l := range strings.Split(d, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c > 0x7f) {
				return false
			}
		}
	}
	// the top-level label is not all digits (an IPv4 literal)
	tld := d[strings.LastIndexByte(d, '.')+1:]
	return strings.Trim(tld, "0123456789") != ""
}
