// Package crypt holds the cryptography of zero-access storage (docs/E2EE.md):
// per-account OpenPGP keys, the account key (AK) that protects them, the slots
// that wrap the AK (password, app password, recovery key, web session), and
// sealing/opening of messages and their metadata.
//
// It knows nothing about the database: internal/store keeps the bytes this
// package produces. Everything here is deterministic given its inputs except
// key and nonce generation, which use crypto/rand.
package crypt

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"golang.org/x/crypto/argon2"
)

var (
	// ErrLocked: the message is sealed and the caller has no unlocked key
	// for its owner (no session unlock, or a key of another generation).
	ErrLocked = errors.New("crypt: mailbox is locked")
	// ErrWrongSecret: a slot did not open with the given secret.
	ErrWrongSecret = errors.New("crypt: wrong secret")
	// ErrCorrupt: ciphertext failed its integrity check.
	ErrCorrupt = errors.New("crypt: ciphertext is corrupt")
)

// AKSize is the length of an account key.
const AKSize = 32

// Slot kinds (key_slots.kind).
const (
	SlotPassword = "password"
	SlotApp      = "app"
	SlotRecovery = "recovery"
)

// ---------------------------------------------------------------- KDF

// KDF describes how a slot's key-encryption key is derived from its secret.
// Stored as JSON in key_slots.kdf so parameters can change over time; the
// browser (stage B) reads the same record.
type KDF struct {
	Alg       string `json:"alg"`         // "argon2id" or "hkdf"
	Time      uint32 `json:"t,omitempty"` // argon2id passes
	MemoryKiB uint32 `json:"m,omitempty"` // argon2id memory
	Threads   uint8  `json:"p,omitempty"` // argon2id lanes
}

// PasswordKDF is the derivation for account passwords. 64 MiB / 3 passes is
// also affordable in a phone browser (stage B derives it there).
var PasswordKDF = KDF{Alg: "argon2id", Time: 3, MemoryKiB: 64 * 1024, Threads: 1}

// SecretKDF is the derivation for high-entropy secrets (app passwords,
// recovery keys): they need no stretching.
var SecretKDF = KDF{Alg: "hkdf"}

func (k KDF) String() string { b, _ := json.Marshal(k); return string(b) }

// argonFloor is the weakest Argon2id derivation ParseKDF accepts. It is the
// browser's floor (web/src/crypto/kdf.ts KDF_FLOOR) and PasswordKDF, which no
// slot or account was ever made below: a record that a write to the
// database lowered is refused here as it is in the browser, so the server
// never derives a password's keys at a cost cheaper to guess.
var argonFloor = PasswordKDF

// SetArgonFloorForTests lowers the floor of ParseKDF so tests can use a
// cheap derivation. Only tests may call it, before they start.
func SetArgonFloorForTests(k KDF) { argonFloor = k }

// ParseKDF reads a stored KDF record.
func ParseKDF(s string) (KDF, error) {
	var k KDF
	if err := json.Unmarshal([]byte(s), &k); err != nil {
		return KDF{}, fmt.Errorf("crypt: kdf: %w", err)
	}
	switch k.Alg {
	case "argon2id":
		if k.Time < argonFloor.Time || k.MemoryKiB < argonFloor.MemoryKiB || k.Threads < argonFloor.Threads || k.Threads == 0 {
			return KDF{}, fmt.Errorf("crypt: kdf: weak argon2id parameters")
		}
	case "hkdf", "v2":
	default:
		return KDF{}, fmt.Errorf("crypt: kdf: unknown algorithm %q", k.Alg)
	}
	return k, nil
}

// SlotKDFv2 is the kdf record of a password slot of sign-in v2: its KEK is
// KEKv2 of the account's master key, and its salt is users.auth_salt.
var SlotKDFv2 = KDF{Alg: "v2"}

// ErrNeedsMaster: a v2 slot cannot be opened from the password alone here;
// its KEK comes from the account's master key (DeriveMaster).
var ErrNeedsMaster = errors.New("crypt: v2 slot needs the master key")

// DeriveKEK turns a slot secret into its key-encryption key.
func DeriveKEK(kind, secret string, salt []byte, k KDF) ([]byte, error) {
	if secret == "" {
		return nil, ErrWrongSecret
	}
	if k.Alg == "v2" {
		return nil, ErrNeedsMaster
	}
	ikm := []byte(secret)
	if k.Alg == "argon2id" {
		ikm = argon2.IDKey([]byte(secret), salt, k.Time, k.MemoryKiB, k.Threads, 32)
	} else if k.Alg != "hkdf" {
		return nil, fmt.Errorf("crypt: kdf: unknown algorithm %q", k.Alg)
	}
	return hkdf.Key(sha256.New, ikm, salt, "uplance/kek/"+kind+"/v1", 32)
}

// ---------------------------------------------------------------- sign-in v2

// Sign-in v2 (docs/E2EE.md, stage B): the browser derives one master key
// from the password and two keys from it, so the password itself never
// reaches the server. The server sees it only at the one-time switch from
// v1 and when someone else sets it (admin reset), and then derives the same.

// DeriveMaster is Argon2id(password, salt) with an argon2id KDF.
func DeriveMaster(password string, salt []byte, k KDF) ([]byte, error) {
	if password == "" {
		return nil, ErrWrongSecret
	}
	if k.Alg != "argon2id" || k.Time == 0 || k.MemoryKiB == 0 || k.Threads == 0 {
		return nil, fmt.Errorf("crypt: kdf: master key needs argon2id")
	}
	return argon2.IDKey([]byte(password), salt, k.Time, k.MemoryKiB, k.Threads, 32), nil
}

// AuthKey is what a v2 sign-in sends instead of the password.
func AuthKey(master, salt []byte) []byte { return hkdfKey(master, salt, "uplance/auth/v2") }

// KEKv2 wraps the password slots of a v2 account.
func KEKv2(master, salt []byte) []byte { return hkdfKey(master, salt, "uplance/kek/password/v2") }

// Verifier is what the server stores to check an auth key (users.auth_verifier).
func Verifier(authKey []byte) []byte {
	sum := sha256.Sum256(authKey)
	return sum[:]
}

func hkdfKey(ikm, salt []byte, info string) []byte {
	k, err := hkdf.Key(sha256.New, ikm, salt, info, 32)
	if err != nil {
		panic(err)
	}
	return k
}

// ClientBoxAAD binds a browser's reload box (sessions.client_box) to its
// user. The box is AES-GCM(K, JSON of []Unlocked) under a key K that only
// the tab holds; the server stores it but cannot open it.
func ClientBoxAAD(userID int64) string { return "uplance-client/v1|" + strconv.FormatInt(userID, 10) }

// SealClientBox is what the browser does (tests and test vectors only).
func SealClientBox(key []byte, userID int64, aks []Unlocked) ([]byte, error) {
	b, err := json.Marshal(aks)
	if err != nil {
		return nil, err
	}
	return seal(key, b, ClientBoxAAD(userID))
}

// OpenClientBox reverses SealClientBox (tests only).
func OpenClientBox(key []byte, userID int64, box []byte) ([]Unlocked, error) {
	b, err := open(key, box, ClientBoxAAD(userID))
	if err != nil {
		return nil, err
	}
	var aks []Unlocked
	if err := json.Unmarshal(b, &aks); err != nil {
		return nil, ErrCorrupt
	}
	return aks, nil
}

// SealPrivate seals a serialized secret key under an AK (keys made in the
// browser do the same; tests use it to build such uploads).
func SealPrivate(userID int64, generation int, fingerprint string, ak, secret []byte) ([]byte, error) {
	return seal(ak, secret, PrivateAAD(userID, generation, fingerprint))
}

// Limits of an account key from a browser (ValidateAccountKey). Keys only
// ever carry the sign-up address and its paired partner; 8 is the limit
// setup has always had, so no stored key exceeds it.
const (
	MaxAccountKeyBytes = 16 << 10
	MaxAccountKeyUIDs  = 8
)

// ValidateAccountKey checks a public key a browser made for an account
// (POST /api/keys/setup): at most MaxAccountKeyBytes serialized; every
// packet parses to its last byte, with no secret key material, user
// attribute, revocation or other packet (parseKeyParts, strict); it reads
// to its end as exactly one key whose primary key, subkeys and user IDs are
// those packets; its fingerprint is fingerprint; it is what
// web/src/crypto/setup.ts makes (an Ed25519 primary key whose subkeys are
// all Curve25519 ECDH); it has at most MaxAccountKeyUIDs user IDs, one of
// them email, and every user ID's address is email or one of also (the
// paired partner address); and it can encrypt.
func ValidateAccountKey(raw []byte, fingerprint, email string, also ...string) (*PublicKey, error) {
	if len(raw) > MaxAccountKeyBytes {
		return nil, fmt.Errorf("crypt: the key is larger than %d bytes", MaxAccountKeyBytes)
	}
	parts, err := parseKeyParts(raw, true)
	if err != nil {
		return nil, err
	}
	pk, err := ParsePublic(raw)
	if err != nil {
		return nil, err
	}
	if len(parts.uids) > MaxAccountKeyUIDs {
		return nil, fmt.Errorf("crypt: the key has more than %d user IDs", MaxAccountKeyUIDs)
	}
	whole, err := readEntityToEnd(raw)
	if err != nil {
		return nil, err
	}
	ids := map[string]bool{}
	for _, u := range parts.uids {
		ids[u.id] = true
	}
	if parts.nSubkeys != len(parts.subkeys) || len(ids) != len(parts.uids) {
		return nil, fmt.Errorf("crypt: the key has a subkey or a user ID twice")
	}
	if err := checkEntity(whole, parts.primary.Fingerprint, parts.subkeys, ids); err != nil {
		return nil, err
	}
	if !isCurve25519(pk.entity.PrimaryKey, packet.PubKeyAlgoEdDSA, packet.PubKeyAlgoEd25519) {
		return nil, fmt.Errorf("crypt: the primary key is not Ed25519")
	}
	for _, sk := range pk.entity.Subkeys {
		if !isCurve25519(sk.PublicKey, packet.PubKeyAlgoECDH, packet.PubKeyAlgoX25519) {
			return nil, fmt.Errorf("crypt: a subkey is not Curve25519 ECDH")
		}
	}
	if !strings.EqualFold(pk.Fingerprint, strings.TrimSpace(fingerprint)) {
		return nil, fmt.Errorf("crypt: fingerprint does not match the key")
	}
	if pk.entity.PrimaryKey.Version != 4 {
		return nil, fmt.Errorf("crypt: not a v4 key")
	}
	// Mail is sealed "now": a key from a browser whose clock runs ahead
	// would not take mail yet (the browser back-dates its keys a little).
	now := time.Now().Add(time.Minute)
	if pk.entity.PrimaryKey.CreationTime.After(now) {
		return nil, fmt.Errorf("crypt: the key was made in the future (check the device clock)")
	}
	if _, ok := pk.entity.EncryptionKey(now); !ok {
		return nil, fmt.Errorf("crypt: the key cannot encrypt")
	}
	email = strings.ToLower(strings.TrimSpace(email))
	ok := map[string]bool{email: true}
	for _, a := range also {
		if a = strings.ToLower(strings.TrimSpace(a)); a != "" {
			ok[a] = true
		}
	}
	found := false
	for _, u := range parts.uids {
		a := UIDEmail(u.id)
		if !ok[a] {
			return nil, fmt.Errorf("crypt: the user ID %q is not an address of this account", u.id)
		}
		found = found || a == email
	}
	if !found {
		return nil, fmt.Errorf("crypt: no user ID with the account's address")
	}
	return pk, nil
}

// isCurve25519 reports whether k uses one of the algorithms algos on
// Curve25519.
func isCurve25519(k *packet.PublicKey, algos ...packet.PublicKeyAlgorithm) bool {
	if k == nil {
		return false
	}
	for _, a := range algos {
		if k.PubKeyAlgo == a {
			c, err := k.Curve()
			return err == nil && c == packet.Curve25519
		}
	}
	return false
}

// NewSalt returns 16 random bytes.
func NewSalt() []byte { return randBytes(16) }

// NewAK returns a fresh account key.
func NewAK() []byte { return randBytes(AKSize) }

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypt: crypto/rand failed: " + err.Error())
	}
	return b
}

// ---------------------------------------------------------------- AES-GCM boxes

// Box format: 0x01 || 12-byte nonce || AES-256-GCM ciphertext+tag.
const boxVersion = 1

func seal(key, plain []byte, aad string) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("crypt: key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := randBytes(gcm.NonceSize())
	out := append([]byte{boxVersion}, nonce...)
	return gcm.Seal(out, nonce, plain, []byte(aad)), nil
}

func open(key, box []byte, aad string) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("crypt: key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(box) < 1+gcm.NonceSize()+gcm.Overhead() || box[0] != boxVersion {
		return nil, ErrCorrupt
	}
	nonce, ct := box[1:1+gcm.NonceSize()], box[1+gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, []byte(aad))
	if err != nil {
		return nil, ErrWrongSecret
	}
	return plain, nil
}

// SlotAAD binds a wrapped AK to its owner and place, so a slot row cannot be
// copied to another user or kind.
func SlotAAD(userID int64, generation int, kind, ref string) string {
	return "uplance-slot/v1|" + strconv.FormatInt(userID, 10) + "|" + strconv.Itoa(generation) + "|" + kind + "|" + ref
}

// WrapAK seals the AK under a KEK.
func WrapAK(kek, ak []byte, aad string) ([]byte, error) { return seal(kek, ak, aad) }

// UnwrapAK opens a wrapped AK; ErrWrongSecret if the KEK does not fit.
func UnwrapAK(kek, wrapped []byte, aad string) ([]byte, error) {
	ak, err := open(kek, wrapped, aad)
	if err != nil {
		return nil, err
	}
	if len(ak) != AKSize {
		return nil, ErrCorrupt
	}
	return ak, nil
}

// ---------------------------------------------------------------- recovery key

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewRecoveryKey returns 160 random bits as 32 base32 characters in groups
// of four: "ABCD-EFGH-…".
func NewRecoveryKey() string {
	s := b32.EncodeToString(randBytes(20))
	var b strings.Builder
	for i := 0; i < len(s); i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(s[i : i+4])
	}
	return b.String()
}

// NormalizeRecoveryKey accepts what a person types (case, spaces, dashes,
// 0/1/8 for O/I/B) and returns the canonical 32-character form.
func NormalizeRecoveryKey(s string) (string, error) {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		switch {
		case r >= 'A' && r <= 'Z', r >= '2' && r <= '7':
			b.WriteRune(r)
		case r == '0':
			b.WriteByte('O')
		case r == '1':
			b.WriteByte('I')
		case r == '8':
			b.WriteByte('B')
		case r == ' ' || r == '-' || r == '\t' || r == '\n' || r == '\r':
		default:
			return "", ErrWrongSecret
		}
	}
	if b.Len() != 32 {
		return "", ErrWrongSecret
	}
	if _, err := b32.DecodeString(b.String()); err != nil {
		return "", ErrWrongSecret
	}
	return b.String(), nil
}

// ---------------------------------------------------------------- session unlock

// SessionKey derives the key that wraps a web session's unlocked AKs from
// the session cookie token. The store keeps only sha256(token), so a
// database copy cannot compute it.
func SessionKey(cookieToken string) []byte {
	k, err := hkdf.Key(sha256.New, []byte(cookieToken), nil, "uplance/session-unlock/v1", 32)
	if err != nil {
		panic(err)
	}
	return k
}

// Unlocked is one generation's AK.
type Unlocked struct {
	Generation int    `json:"g"`
	AK         []byte `json:"k"`
}

// SealSession wraps the unlocked AKs for sessions.unlock.
func SealSession(key []byte, sessionID string, aks []Unlocked) ([]byte, error) {
	b, err := json.Marshal(aks)
	if err != nil {
		return nil, err
	}
	return seal(key, b, "uplance-session/v1|"+sessionID)
}

// OpenSession reverses SealSession.
func OpenSession(key []byte, sessionID string, box []byte) ([]Unlocked, error) {
	b, err := open(key, box, "uplance-session/v1|"+sessionID)
	if err != nil {
		return nil, err
	}
	var aks []Unlocked
	if err := json.Unmarshal(b, &aks); err != nil {
		return nil, ErrCorrupt
	}
	return aks, nil
}

// ---------------------------------------------------------------- OpenPGP keys

func pgpConfig(now time.Time) *packet.Config {
	return &packet.Config{
		Algorithm:              packet.PubKeyAlgoEdDSA,
		Curve:                  packet.Curve25519,
		DefaultHash:            0, // SHA-256
		DefaultCipher:          packet.CipherAES256,
		DefaultCompressionAlgo: packet.CompressionNone,
		Time:                   func() time.Time { return now },
	}
}

// NewKey is a freshly generated account key.
type NewKey struct {
	Fingerprint   string // uppercase hex
	Public        []byte // binary transferable public key
	SealedPrivate []byte // AES-GCM(AK, binary secret key)
}

// PrivateAAD binds a sealed private key to its user and generation.
func PrivateAAD(userID int64, generation int, fingerprint string) string {
	return "uplance-key/v1|" + strconv.FormatInt(userID, 10) + "|" + strconv.Itoa(generation) + "|" + fingerprint
}

// GenerateKey creates an Ed25519/Curve25519 OpenPGP key for email and seals
// its secret part under ak.
func GenerateKey(userID int64, generation int, name, email string, ak []byte, now time.Time) (*NewKey, error) {
	cfg := pgpConfig(now)
	e, err := openpgp.NewEntity(name, "", email, cfg)
	if err != nil {
		return nil, fmt.Errorf("crypt: generate key: %w", err)
	}
	var pub, sec bytes.Buffer
	if err := e.Serialize(&pub); err != nil {
		return nil, err
	}
	if err := e.SerializePrivateWithoutSigning(&sec, nil); err != nil {
		return nil, err
	}
	fpr := strings.ToUpper(hex.EncodeToString(e.PrimaryKey.Fingerprint))
	sealed, err := seal(ak, sec.Bytes(), PrivateAAD(userID, generation, fpr))
	if err != nil {
		return nil, err
	}
	return &NewKey{Fingerprint: fpr, Public: pub.Bytes(), SealedPrivate: sealed}, nil
}

// OpenPrivate unseals a stored private key with its generation's AK.
func OpenPrivate(userID int64, generation int, fingerprint string, ak, sealed []byte) (*openpgp.Entity, error) {
	sec, err := open(ak, sealed, PrivateAAD(userID, generation, fingerprint))
	if err != nil {
		return nil, err
	}
	e, err := openpgp.ReadEntity(packet.NewReader(bytes.NewReader(sec)))
	if err != nil {
		return nil, fmt.Errorf("crypt: read private key: %w", err)
	}
	return e, nil
}

// PublicKey is a parsed public key that messages can be sealed to.
type PublicKey struct {
	Fingerprint string
	entity      *openpgp.Entity
	raw         []byte
}

// ParsePublic reads a binary transferable public key.
func ParsePublic(raw []byte) (*PublicKey, error) {
	e, err := openpgp.ReadEntity(packet.NewReader(bytes.NewReader(raw)))
	if err != nil {
		return nil, fmt.Errorf("crypt: read public key: %w", err)
	}
	return &PublicKey{Fingerprint: strings.ToUpper(hex.EncodeToString(e.PrimaryKey.Fingerprint)), entity: e, raw: raw}, nil
}

// Binary returns the transferable public key as stored.
func (p *PublicKey) Binary() []byte { return p.raw }

// Armored returns the ASCII-armored public key (for download and WKD).
func (p *PublicKey) Armored() string {
	var b bytes.Buffer
	w, err := armor.Encode(&b, openpgp.PublicKeyType, nil)
	if err != nil {
		return ""
	}
	w.Write(p.raw)
	w.Close()
	return b.String()
}

// Seal returns a writer that encrypts everything written to it to the key
// and writes the OpenPGP message to dst. Close finishes the message.
func (p *PublicKey) Seal(dst io.Writer) (io.WriteCloser, error) {
	// The time must be "now or later" relative to the key's creation; a key
	// generated a moment ago on a machine whose clock moves is still valid.
	w, err := openpgp.Encrypt(dst, []*openpgp.Entity{p.entity}, nil, &openpgp.FileHints{IsBinary: true}, pgpConfig(time.Now()))
	if err != nil {
		return nil, fmt.Errorf("crypt: seal: %w", err)
	}
	return w, nil
}

// SealBytes encrypts b to the key.
func (p *PublicKey) SealBytes(b []byte) ([]byte, error) {
	var out bytes.Buffer
	w, err := p.Seal(&out)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(b); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Meta is the sealed part of a message's cached headers (messages.enc_meta).
type Meta struct {
	Subject string `json:"subject"`
	Preview string `json:"preview"`
}

// SealMeta encrypts the subject and preview to the key.
func (p *PublicKey) SealMeta(m Meta) ([]byte, error) {
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return p.SealBytes(b)
}

// ---------------------------------------------------------------- keyring

// Keyring is one user's unlocked private keys, held in RAM for a session.
type Keyring struct {
	UserID int64
	ents   openpgp.EntityList
}

// NewKeyring wraps unlocked keys.
func NewKeyring(userID int64, ents ...*openpgp.Entity) *Keyring {
	return &Keyring{UserID: userID, ents: append(openpgp.EntityList(nil), ents...)}
}

// Len is the number of unlocked keys.
func (k *Keyring) Len() int {
	if k == nil {
		return 0
	}
	return len(k.ents)
}

// Fingerprints lists the unlocked keys.
func (k *Keyring) Fingerprints() []string {
	var out []string
	for _, e := range k.ents {
		out = append(out, strings.ToUpper(hex.EncodeToString(e.PrimaryKey.Fingerprint)))
	}
	return out
}

// Open decrypts a whole sealed message into memory and verifies its
// integrity before returning any of it.
func (k *Keyring) Open(r io.Reader, maxSize int64) ([]byte, error) {
	if k.Len() == 0 {
		return nil, ErrLocked
	}
	md, err := openpgp.ReadMessage(r, k.ents, nil, pgpConfig(time.Now()))
	if err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, ErrCorrupt
		}
		// No private key matches any recipient of the message.
		if strings.Contains(err.Error(), "incorrect key") || strings.Contains(err.Error(), "key not found") {
			return nil, ErrLocked
		}
		return nil, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	if !md.IsEncrypted {
		// Literal data (or a signed message) parses too, but a sealed blob
		// is always encrypted: anything else was not written by us.
		return nil, fmt.Errorf("%w: not an encrypted message", ErrCorrupt)
	}
	src := md.UnverifiedBody
	if maxSize > 0 {
		src = io.LimitReader(src, maxSize+1)
	}
	b, err := io.ReadAll(src)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	if maxSize > 0 && int64(len(b)) > maxSize {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrCorrupt, maxSize)
	}
	return b, nil
}

// OpenMeta decrypts messages.enc_meta.
func (k *Keyring) OpenMeta(b []byte) (Meta, error) {
	var m Meta
	plain, err := k.Open(bytes.NewReader(b), 1<<20)
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(plain, &m); err != nil {
		return m, ErrCorrupt
	}
	return m, nil
}

// CanOpen reports whether the OpenPGP message that begins with head has its
// session key encrypted to one of the keyring's keys, without decrypting
// anything: listings use it to leave out what the session cannot open (a
// key generation it has not unlocked). head needs only the message's first
// packets, a few hundred bytes per recipient.
func (k *Keyring) CanOpen(head []byte) bool {
	if k.Len() == 0 {
		return false
	}
	ids := map[uint64]bool{}
	for _, e := range k.ents {
		ids[e.PrimaryKey.KeyId] = true
		for _, sk := range e.Subkeys {
			ids[sk.PublicKey.KeyId] = true
		}
	}
	r := bytes.NewReader(head)
	for {
		p, err := packet.Read(r)
		if err != nil {
			return false
		}
		ek, ok := p.(*packet.EncryptedKey)
		if !ok {
			return false // the session keys come first; the data follows
		}
		if ids[ek.KeyId] {
			return true
		}
	}
}

type ctxKey struct{}

// WithKeyring attaches an unlocked keyring to a request or session context.
func WithKeyring(ctx context.Context, k *Keyring) context.Context {
	if k == nil {
		return ctx
	}
	return context.WithValue(ctx, ctxKey{}, k)
}

// KeyringFrom returns the context's keyring if it belongs to userID.
func KeyringFrom(ctx context.Context, userID int64) (*Keyring, bool) {
	k, ok := ctx.Value(ctxKey{}).(*Keyring)
	if !ok || k == nil || k.UserID != userID || k.Len() == 0 {
		return nil, false
	}
	return k, true
}
