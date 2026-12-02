package wkd

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"uplancemail/internal/store"
)

// User settings (store.SetUserSetting) of the key-publishing choices.
// Absent = on: publishing is the default (docs/E2EE.md).
const (
	SettingWKD       = "wkd.publish"
	SettingAutocrypt = "wkd.autocrypt"
)

// Prefs are a user's key-publishing choices.
type Prefs struct {
	WKD       bool `json:"wkd"`
	Autocrypt bool `json:"autocrypt"`
}

// LoadPrefs reads a user's choices (defaults: both on).
func LoadPrefs(ctx context.Context, st *store.Store, userID int64) (Prefs, error) {
	m, err := st.UserSettings(ctx, userID)
	if err != nil {
		return Prefs{}, err
	}
	return Prefs{WKD: m[SettingWKD] != "0", Autocrypt: m[SettingAutocrypt] != "0"}, nil
}

// SavePrefs stores a user's choices.
func SavePrefs(ctx context.Context, st *store.Store, userID int64, p Prefs) error {
	b := func(v bool) string {
		if v {
			return "1"
		}
		return "0"
	}
	if err := st.SetUserSetting(ctx, userID, SettingWKD, b(p.WKD)); err != nil {
		return err
	}
	return st.SetUserSetting(ctx, userID, SettingAutocrypt, b(p.Autocrypt))
}

// zbase32 is the z-base-32 alphabet (WKD draft section 3.1).
const zbase32 = "ybndrfg8ejkmcpqxot1uwisza345h769"

// ZBase32 encodes b in z-base-32 without padding.
func ZBase32(b []byte) string {
	var out strings.Builder
	var acc uint32
	bits := 0
	for _, c := range b {
		acc = acc<<8 | uint32(c)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out.WriteByte(zbase32[(acc>>uint(bits))&31])
		}
	}
	if bits > 0 {
		out.WriteByte(zbase32[(acc<<uint(5-bits))&31])
	}
	return out.String()
}

// Hash is the WKD hash of a local part: z-base-32(SHA-1(lowercase local)).
func Hash(local string) string {
	sum := sha1.Sum([]byte(strings.ToLower(local)))
	return ZBase32(sum[:])
}

// ErrNoUID means the key has no valid user ID for the address, or is not
// usable now (expired, or no valid encryption subkey).
var ErrNoUID = errors.New("wkd: the key has no user ID for this address")

// MinimalKey returns the binary transferable public key raw reduced to the
// primary key, the one user ID for addr (with its self-signature only) and
// the subkeys valid now: what WKD and Autocrypt should carry (no other
// addresses, no third-party signatures). ErrNoUID if addr is not one of the
// key's user IDs, the key or that user ID is revoked or expired, or the key
// has no encryption subkey that is valid now.
func MinimalKey(raw []byte, addr string) ([]byte, error) {
	return minimalKeyAt(raw, addr, time.Now())
}

func minimalKeyAt(raw []byte, addr string, now time.Time) ([]byte, error) {
	e, err := openpgp.ReadEntity(packet.NewReader(bytes.NewReader(raw)))
	if err != nil {
		return nil, err
	}
	if len(e.Revocations) > 0 {
		return nil, ErrNoUID
	}
	var id *openpgp.Identity
	for _, i := range e.Identities {
		if i.UserId != nil && i.SelfSignature != nil && len(i.Revocations) == 0 && strings.EqualFold(strings.TrimSpace(i.UserId.Email), addr) {
			id = i
			break
		}
	}
	if id == nil || id.SelfSignature.SigExpired(now) || e.PrimaryKey.KeyExpired(id.SelfSignature, now) {
		return nil, ErrNoUID
	}
	// Checks the primary self-signature's expiry too, and that a subkey
	// can encrypt now.
	if _, ok := e.EncryptionKey(now); !ok {
		return nil, ErrNoUID
	}
	var w bytes.Buffer
	if err := e.PrimaryKey.Serialize(&w); err != nil {
		return nil, err
	}
	for _, s := range e.Signatures {
		if err := s.Serialize(&w); err != nil {
			return nil, err
		}
	}
	if err := id.UserId.Serialize(&w); err != nil {
		return nil, err
	}
	if err := id.SelfSignature.Serialize(&w); err != nil {
		return nil, err
	}
	for _, sk := range e.Subkeys {
		if len(sk.Revocations) > 0 || sk.Sig == nil || sk.Sig.SigExpired(now) || sk.PublicKey.KeyExpired(sk.Sig, now) {
			continue
		}
		if err := sk.PublicKey.Serialize(&w); err != nil {
			return nil, err
		}
		if err := sk.Sig.Serialize(&w); err != nil {
			return nil, err
		}
	}
	return w.Bytes(), nil
}

// publishedKey returns the minimal key of userID for addr, or ErrNoUID /
// store.ErrNotFound (no active key).
func publishedKey(ctx context.Context, st *store.Store, userID int64, addr string) ([]byte, error) {
	pk, err := st.ActivePublicKey(ctx, userID)
	if err != nil {
		return nil, err
	}
	return MinimalKey(pk.Binary(), addr)
}

// AutocryptHeader returns the Autocrypt header field (folded, with CRLF)
// for mail userID sends From addr, or "" when the user has no active key,
// switched Autocrypt off, or addr is not one of the key's user IDs.
func AutocryptHeader(ctx context.Context, st *store.Store, userID int64, addr string) (string, error) {
	addr = strings.ToLower(strings.TrimSpace(addr))
	if userID <= 0 || addr == "" || strings.ContainsAny(addr, " ;\r\n\t") {
		return "", nil
	}
	p, err := LoadPrefs(ctx, st, userID)
	if err != nil || !p.Autocrypt {
		return "", err
	}
	key, err := publishedKey(ctx, st, userID, addr)
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, ErrNoUID) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return FormatAutocrypt(addr, key), nil
}

// FormatAutocrypt renders the header field (Autocrypt Level 1, 2.1): the
// base64 key data is folded into continuation lines of 76 characters, so
// every line stays below 78 characters (RFC 5322 2.1.1).
func FormatAutocrypt(addr string, key []byte) string {
	var b strings.Builder
	b.WriteString("Autocrypt: addr=" + addr + "; prefer-encrypt=mutual; keydata=\r\n")
	data := base64.StdEncoding.EncodeToString(key)
	for len(data) > 0 {
		n := min(len(data), 76)
		b.WriteString(" " + data[:n] + "\r\n")
		data = data[n:]
	}
	return b.String()
}
