// Package auth implements credentials: password hashing/verification (with
// transparent upgrade of imported hashes), app passwords, web sessions and
// brute-force rate limiting.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/GehirnInc/crypt/sha512_crypt"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/text/unicode/norm"

	"uplancemail/internal/store"
)

// argon2id parameters for new hashes. They match the password KEK of
// zero-access storage (crypt.PasswordKDF, docs/E2EE.md): a cheaper hash would
// be the easier target for someone with a copy of the database. Verification
// reads the parameters from the stored hash, so these can be raised later;
// weaker stored hashes are then upgraded on the next login.
const (
	argonMemoryKiB = 64 * 1024
	argonTime      = 3
	argonThreads   = 1
	argonSaltLen   = 16
	argonKeyLen    = 32
)

// HashCost is the argon2id cost of new hashes.
type HashCost struct {
	MemoryKiB uint32
	Time      uint32
}

// DefaultHashCost is the production cost.
var DefaultHashCost = HashCost{MemoryKiB: argonMemoryKiB, Time: argonTime}

var hashCost atomic.Pointer[HashCost]

// SetHashCost changes the cost of new hashes and the threshold below which a
// stored hash is rehashed. Tests use a cheap one (internal/apptest);
// production never calls it.
func SetHashCost(c HashCost) { hashCost.Store(&c) }

func currentHashCost() HashCost {
	if c := hashCost.Load(); c != nil {
		return *c
	}
	return DefaultHashCost
}

// MaxPasswordBytes bounds the work an unauthenticated client can cause.
const MaxPasswordBytes = 1024

// MinPasswordLength is enforced when a password is set, not when verifying
// (passwordpolicy.go; web/src/lib/passwordPolicy.ts reads it from the sign-up
// config).
const MinPasswordLength = 10

// ErrWeakPassword: a new password the policy refuses. The errors returned
// are *WeakPasswordError (errors.Is holds), which say why.
var ErrWeakPassword = fmt.Errorf("password must be %d to %d characters and not common", MinPasswordLength, MaxPasswordBytes)

// NormalizePassword is the form of a password that is hashed and stretched:
// Unicode NFC, so the same password typed on systems that compose
// characters differently (NFC "é", NFD "é") is the same secret.
// The browser derives its keys from the same form (web/src/crypto/kdf.ts).
func NormalizePassword(pw string) string { return norm.NFC.String(pw) }

// PasswordForms is what a password check tries: the NFC form, then, when
// it differs, the password as typed, for secrets set before passwords were
// normalised. Every check of the same input costs the same.
func PasswordForms(pw string) []string {
	if n := NormalizePassword(pw); n != pw {
		return []string{n, pw}
	}
	return []string{pw}
}

// ValidatePassword checks a new password against the policy
// (passwordpolicy.go); avoid are the account's own words (address, account
// number, name).
func ValidatePassword(pw string, avoid ...string) error {
	return CheckPassword(pw, avoid...)
}

// ---------------------------------------------------------------- hashing concurrency

// Every password hash or verification costs 64 MiB (argonMemoryKiB) and tens
// of ms of CPU; with the default 2 × NumCPU slots a 2-vCPU host holds at most
// 4 × 64 MiB for it.
// A process-wide limiter bounds how many run at once so that a flood of
// unauthenticated logins cannot exhaust memory; callers beyond the wait
// queue fail fast with ErrBusy instead of piling up.

// ErrBusy is returned when too many password checks are already running or
// waiting. It is a *RateLimitedError, so every caller that maps rate limits to
// "try again later" (HTTP 429, IMAP NO [UNAVAILABLE], SMTP 454) handles it.
var ErrBusy = &RateLimitedError{RetryAfter: 5 * time.Second}

type hashLimiter struct {
	slots   chan struct{}
	maxWait int64
	waiting atomic.Int64
}

var hashLimit atomic.Pointer[hashLimiter]

func currentHashLimiter() *hashLimiter {
	if hl := hashLimit.Load(); hl != nil {
		return hl
	}
	hashLimit.CompareAndSwap(nil, newHashLimiter(0))
	return hashLimit.Load()
}

// hashWaitTimeout bounds how long a check waits for a free slot.
const hashWaitTimeout = 5 * time.Second

// SetHashConcurrency sets how many password hashes may be computed at once
// (n <= 0: 2 × NumCPU). At most 8 × n further callers wait for a slot.
func SetHashConcurrency(n int) { hashLimit.Store(newHashLimiter(n)) }

func newHashLimiter(n int) *hashLimiter {
	if n <= 0 {
		n = 2 * runtime.NumCPU()
	}
	return &hashLimiter{slots: make(chan struct{}, n), maxWait: int64(8 * n)}
}

// acquireHash takes a slot. failFast refuses (ErrBusy) when the wait queue is
// full; otherwise the caller waits until ctx ends.
func acquireHash(ctx context.Context, failFast bool) (release func(), err error) {
	hl := currentHashLimiter()
	select {
	case hl.slots <- struct{}{}:
		return func() { <-hl.slots }, nil
	default:
	}
	parent := ctx
	if failFast {
		if hl.waiting.Add(1) > hl.maxWait {
			hl.waiting.Add(-1)
			return nil, ErrBusy
		}
		defer hl.waiting.Add(-1)
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, hashWaitTimeout)
		defer cancel()
	}
	select {
	case hl.slots <- struct{}{}:
		return func() { <-hl.slots }, nil
	case <-ctx.Done():
		if err := parent.Err(); err != nil {
			return nil, err
		}
		return nil, ErrBusy // our own wait timeout
	}
}

// AcquireHashSlot takes a slot of the password-hash limiter for other work
// of the same cost (the Argon2id key derivation of zero-access storage,
// internal/keyring). It waits until a slot is free or ctx ends; call release
// when done.
func AcquireHashSlot(ctx context.Context) (release func(), err error) {
	return acquireHash(ctx, false)
}

// HashPassword returns an argon2id hash in PHC string format. It waits for a
// hashing slot without a deadline; request handlers use HashPasswordContext.
func HashPassword(password string) (string, error) {
	return hashPassword(context.Background(), password, false)
}

// HashPasswordContext is HashPassword for request paths: it gives up with
// ErrBusy when the server is saturated or with ctx's error.
func HashPasswordContext(ctx context.Context, password string) (string, error) {
	return hashPassword(ctx, password, true)
}

func hashPassword(ctx context.Context, password string, failFast bool) (string, error) {
	if len(password) > MaxPasswordBytes {
		return "", ErrWeakPassword
	}
	release, err := acquireHash(ctx, failFast)
	if err != nil {
		return "", err
	}
	defer release()
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	c := currentHashCost()
	key := argon2.IDKey([]byte(NormalizePassword(password)), salt, c.Time, c.MemoryKiB, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, c.MemoryKiB, c.Time, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// VerifyPassword checks a password against a stored hash. Supported formats:
//
//	$argon2id$...          native
//	$6$...                 SHA512-crypt (Poste.io / Dovecot SHA512-CRYPT)
//	$2a$ / $2b$ / $2y$     bcrypt (Dovecot BLF-CRYPT)
//
// each optionally prefixed with a Dovecot "{SCHEME}" tag. needsRehash is true
// when the password is correct but the hash should be replaced by a fresh
// HashPassword result (legacy scheme or outdated parameters).
func VerifyPassword(stored, password string) (ok, needsRehash bool) {
	ok, needsRehash, _ = verifyPassword(context.Background(), stored, password, false)
	return ok, needsRehash
}

// VerifyPasswordContext is VerifyPassword for request paths: err is ErrBusy
// when the server is saturated, or ctx's error.
func VerifyPasswordContext(ctx context.Context, stored, password string) (ok, needsRehash bool, err error) {
	return verifyPassword(ctx, stored, password, true)
}

func verifyPassword(ctx context.Context, stored, password string, failFast bool) (ok, needsRehash bool, err error) {
	if len(password) > MaxPasswordBytes || stored == "" {
		return false, false, nil
	}
	release, err := acquireHash(ctx, failFast)
	if err != nil {
		return false, false, err
	}
	defer release()
	full := fullCostHash(stored)
	for i, form := range PasswordForms(password) {
		if full {
			fullCostRuns.Add(1)
		}
		if ok, needsRehash = verifyHash(stored, form); ok {
			// A hash of the form as typed (set before normalisation) is
			// replaced by one of the NFC form.
			return true, needsRehash || i > 0, nil
		}
	}
	return false, false, nil
}

// fullCostRuns counts password checks against a hash at the current cost,
// the dummy one included (tests: a sign-in must cost the same whether the
// account exists or not, and whatever its hash).
var fullCostRuns atomic.Int64

// fullCostHash reports whether checking a password against stored costs at
// least what the dummy check of an unknown login costs: Argon2id with the
// current memory and time, and no more threads (which would run in
// parallel and finish sooner). Imported schemes ($6$, bcrypt) and older,
// cheaper Argon2id profiles answer much faster; authenticate adds the
// dummy check for them, so response time does not tell that such an
// account exists.
func fullCostHash(stored string) bool {
	if strings.HasPrefix(stored, "{") {
		if end := strings.IndexByte(stored, '}'); end > 0 {
			stored = stored[end+1:]
		}
	}
	parts := strings.Split(stored, "$") // "", "argon2id", "v=19", "m=..,t=..,p=..", salt, hash
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	mem, t, threads, ok := argonParams(parts[3])
	c := currentHashCost()
	return ok && mem >= c.MemoryKiB && t >= c.Time && threads <= argonThreads
}

func verifyHash(stored, password string) (ok, needsRehash bool) {
	if strings.HasPrefix(stored, "{") {
		if end := strings.IndexByte(stored, '}'); end > 0 {
			stored = stored[end+1:]
		}
	}
	if !costOK(stored) {
		return false, false
	}
	switch {
	case strings.HasPrefix(stored, "$argon2id$"):
		ok, weak := verifyArgon2id(stored, password)
		return ok, ok && weak
	case strings.HasPrefix(stored, "$6$"):
		ok := sha512_crypt.New().Verify(stored, []byte(password)) == nil
		return ok, ok
	case strings.HasPrefix(stored, "$2a$"), strings.HasPrefix(stored, "$2b$"), strings.HasPrefix(stored, "$2y$"):
		ok := bcrypt.CompareHashAndPassword([]byte(stored), []byte(password)) == nil
		return ok, ok
	}
	return false, false
}

// KnownHashFormat reports whether stored is in a format VerifyPassword
// understands (used when importing accounts with their existing hashes).
func KnownHashFormat(stored string) bool {
	if strings.HasPrefix(stored, "{") {
		if end := strings.IndexByte(stored, '}'); end > 0 {
			stored = stored[end+1:]
		}
	}
	for _, p := range []string{"$argon2id$", "$6$", "$2a$", "$2b$", "$2y$"} {
		if strings.HasPrefix(stored, p) && len(stored) > len(p)+20 {
			return costOK(stored)
		}
	}
	return false
}

// Bounds on the work factor of a stored hash. Imported hashes carry their
// own cost; one with huge rounds or memory would make every login attempt
// against that account burn seconds of CPU or GiBs of RAM. Hashes beyond
// them are refused at import and never match at login.
const (
	maxSHA512Rounds = 100_000 // Dovecot / Poste.io SHA512-CRYPT use the default 5000
	maxBcryptCost   = 14      // Dovecot BLF-CRYPT defaults to 5..10
	maxArgonMemKiB  = 256 * 1024
	maxArgonTime    = 16
	maxArgonThreads = 16
)

// costOK reports whether the cost parameters of stored (no "{SCHEME}"
// prefix) are within the bounds above. Unknown formats are not its concern.
func costOK(stored string) bool {
	switch {
	case strings.HasPrefix(stored, "$argon2id$"):
		parts := strings.Split(stored, "$")
		if len(parts) != 6 {
			return false
		}
		_, _, _, ok := argonParams(parts[3])
		return ok
	case strings.HasPrefix(stored, "$6$rounds="):
		v, _, _ := strings.Cut(strings.TrimPrefix(stored, "$6$rounds="), "$")
		n, err := strconv.Atoi(v)
		return err == nil && n <= maxSHA512Rounds
	case strings.HasPrefix(stored, "$2a$"), strings.HasPrefix(stored, "$2b$"), strings.HasPrefix(stored, "$2y$"):
		c, err := bcrypt.Cost([]byte(stored))
		return err == nil && c <= maxBcryptCost
	}
	return true
}

// argonParams parses "m=..,t=..,p=.." within the bounds above.
func argonParams(s string) (mem, time uint32, threads uint8, ok bool) {
	if _, err := fmt.Sscanf(s, "m=%d,t=%d,p=%d", &mem, &time, &threads); err != nil {
		return 0, 0, 0, false
	}
	ok = mem > 0 && mem <= maxArgonMemKiB && time > 0 && time <= maxArgonTime && threads > 0 && threads <= maxArgonThreads
	return mem, time, threads, ok
}

func verifyArgon2id(stored, password string) (ok, weak bool) {
	parts := strings.Split(stored, "$") // "", "argon2id", "v=19", "m=..,t=..,p=..", salt, hash
	if len(parts) != 6 {
		return false, false
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, false
	}
	// Hashes may be imported: stay defensive about cost (costOK).
	mem, time, threads, ok := argonParams(parts[3])
	if !ok {
		return false, false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(want) < 16 || len(want) > 128 {
		return false, false
	}
	got := argon2.IDKey([]byte(password), salt, time, mem, threads, uint32(len(want)))
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return false, false
	}
	c := currentHashCost()
	return true, mem < c.MemoryKiB || time < c.Time || len(want) < argonKeyLen
}

type dummyEntry struct {
	cost HashCost
	hash string
}

var dummy atomic.Pointer[dummyEntry]

// dummyHash is verified against when the account does not exist, so that
// response time does not reveal which logins are valid. It is made on first
// use with the current cost (not at start-up: 64 MiB per process).
func dummyHash() string {
	c := currentHashCost()
	if d := dummy.Load(); d != nil && d.cost == c {
		return d.hash
	}
	h, err := HashPassword("uplancemail-dummy-password")
	if err != nil {
		panic(err)
	}
	dummy.Store(&dummyEntry{cost: c, hash: h})
	return h
}

// ---------------------------------------------------------------- app passwords

var appPwEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// GenerateAppPassword returns a new random secret (120 bits) formatted for
// humans, e.g. "abcd-efgh-ijkl-mnop-qrst-uvwx", and the hash to store.
func GenerateAppPassword() (plain, hash string, err error) {
	raw := make([]byte, 15)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	s := appPwEncoding.EncodeToString(raw) // 24 chars
	var groups []string
	for i := 0; i < len(s); i += 4 {
		groups = append(groups, s[i:i+4])
	}
	plain = strings.Join(groups, "-")
	return plain, HashAppPassword(plain), nil
}

// HashAppPassword normalizes a secret as typed by the user (case, spaces and
// dashes are ignored) and returns hex(sha256). A fast hash is sufficient
// because the secret is random, not chosen by a human.
func HashAppPassword(plain string) string {
	sum := sha256.Sum256([]byte("uplancemail-app-password:" + NormalizeAppPassword(plain)))
	return hex.EncodeToString(sum[:])
}

// NormalizeAppPassword is the canonical form of an app password: case,
// spaces and dashes do not matter (the hash and the key slot use this).
func NormalizeAppPassword(plain string) string {
	return strings.ToLower(strings.NewReplacer(" ", "", "-", "").Replace(plain))
}

// looksLikeAppPassword avoids a pointless database lookup for ordinary
// passwords.
func looksLikeAppPassword(s string) bool {
	norm := strings.ToLower(strings.NewReplacer(" ", "", "-", "").Replace(s))
	if len(norm) != 24 {
		return false
	}
	_, err := appPwEncoding.DecodeString(norm)
	return err == nil
}

// randomToken returns n random bytes, base64url encoded.
func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// SessionID is the id of the web session a cookie token belongs to.
func SessionID(token string) string { return tokenID(token) }

func tokenID(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

var errNoToken = errors.New("auth: empty token")

// ---------------------------------------------------------------- sign-in v2

// dummyVerifier is compared against when a v2 sign-in names no account.
var dummyVerifier = sha256.Sum256([]byte("uplancemail-dummy-auth-key"))

// checkVerifier reports whether sha256(authKey) is verifier, in constant
// time. An auth key is always 32 bytes. An account without a verifier (one
// waiting for its setup link, store.User.SetupPending) is compared against
// the dummy and fails at the cost of a wrong key.
func checkVerifier(authKey, verifier []byte) bool {
	pending := len(verifier) != sha256.Size
	if pending {
		verifier = dummyVerifier[:]
	}
	if len(authKey) != 32 {
		return false
	}
	sum := sha256.Sum256(authKey)
	return subtle.ConstantTimeCompare(sum[:], verifier) == 1 && !pending
}

// VerifyCredential checks the account's own credential for a sensitive
// action (re-authentication): the auth key of a v2 account, the password of
// a v1 account. ok is false for anything else.
func VerifyCredential(ctx context.Context, u *store.User, password string, authKey []byte) (ok bool, err error) {
	if u.AuthVersion >= 2 {
		return checkVerifier(authKey, u.AuthVerifier), nil
	}
	if password == "" {
		return false, nil
	}
	ok, _, err = VerifyPasswordContext(ctx, u.PasswordHash, password)
	return ok, err
}
