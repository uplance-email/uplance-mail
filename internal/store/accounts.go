package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"

	"uplancemail/internal/accountnum"
	"uplancemail/internal/crypt"
)

// ---------------------------------------------------------------- addresses (syntax)

// SubaddressSeparator separates a local part from its "+tag" (BaseLocalPart).
const SubaddressSeparator = "+"

// localPartRe is the syntax of a new local part; it has no
// SubaddressSeparator (ValidNewLocalPart).
var localPartRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9_-])?$`)
var domainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$`)

// SplitAddress lowercases an address and splits it into local part and
// (punycode) domain. It accepts anything shaped like local@domain; use
// ValidNewLocalPart for addresses we create ourselves.
func SplitAddress(addr string) (local, domain string, err error) {
	addr = strings.TrimSpace(addr)
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || at == len(addr)-1 {
		return "", "", fmt.Errorf("%w: malformed address %q", ErrInvalid, addr)
	}
	domain, err = NormalizeDomain(addr[at+1:])
	if err != nil {
		return "", "", err
	}
	return strings.ToLower(addr[:at]), domain, nil
}

// MaskRecipient shows a recipient by its domain only ("…@domain"), the
// traffic data moderators may see of held mail (docs/TEAM.md).
func MaskRecipient(addr string) string {
	return "…@" + strings.ToLower(strings.TrimSpace(addr[strings.LastIndexByte(addr, '@')+1:]))
}

// UTF8LocalPart reports whether the local part of addr has non-ASCII
// characters: an internationalized address (RFC 6531). Mail from and to
// such an address travels only with SMTPUTF8 (a U-label domain alone is
// fine everywhere: it has an A-label form), and no address on this server
// has one.
func UTF8LocalPart(addr string) bool {
	at := strings.LastIndexByte(addr, '@')
	if at < 0 {
		at = len(addr)
	}
	for i := 0; i < at; i++ {
		if addr[i] >= 0x80 {
			return true
		}
	}
	return false
}

// SendableLocalPart reports whether local is a local part mail can be sent
// to: at most 64 octets (RFC 5321 4.5.3.1.1), printable ASCII without the
// characters that would need a quoted string, or, for an internationalized
// address (RFC 6531), valid UTF-8 without control, space or invisible
// formatting characters. The last keep a name from looking like another
// one (a right-to-left override, say); the zero-width (non-)joiners that
// some scripts need are allowed. Quoted local parts are never sent to.
func SendableLocalPart(local string) bool {
	if local == "" || len(local) > 64 || !utf8.ValidString(local) {
		return false
	}
	for _, r := range local {
		switch {
		case r <= ' ' || r == 0x7f || strings.ContainsRune("<>()[],;:\\\"@", r):
			return false
		case r < 0x80:
		case r == 0x200c || r == 0x200d: // ZWNJ, ZWJ
		case unicode.IsControl(r) || unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError:
			return false
		}
	}
	return true
}

// ASCIIDomainAddress returns addr with its domain as lower-case A-label
// (punycode) and the local part as given (its case may matter to the
// remote system): the form DNS-based checks need for a sender at an IDN
// domain (RFC 8616), and the one to compare stored envelope senders by.
func ASCIIDomainAddress(addr string) (string, error) {
	addr = strings.TrimSpace(addr)
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || at == len(addr)-1 {
		return "", fmt.Errorf("%w: malformed address %q", ErrInvalid, addr)
	}
	domain, err := NormalizeDomain(addr[at+1:])
	if err != nil {
		return "", err
	}
	return addr[:at] + "@" + domain, nil
}

// BaseLocalPart strips a "+tag" subaddress from a (lower-case) local part:
// "anna+shop" is "anna". A leading '+' is part of the name. This is the one
// rule for subaddresses: delivery (LookupAddress), send-as (CanSendAs) and
// every check that must recognise an address (e.g. a hide-my-email alias)
// under its tagged forms use it.
func BaseLocalPart(local string) string {
	if i := strings.Index(local, SubaddressSeparator); i > 0 {
		return local[:i]
	}
	return local
}

// BaseAddress lowercases addr and strips its "+tag" (BaseLocalPart):
// "Anna+Shop@Example.TEST" is "anna@example.test", the address mail to addr
// is delivered to.
func BaseAddress(addr string) (string, error) {
	local, domain, err := SplitAddress(addr)
	if err != nil {
		return "", err
	}
	return BaseLocalPart(local) + "@" + domain, nil
}

// NormalizeDomain lowercases a domain name and converts IDNs to punycode.
func NormalizeDomain(name string) (string, error) {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	ascii, err := idna.Lookup.ToASCII(name)
	if err != nil || !domainRe.MatchString(ascii) || len(ascii) > 253 {
		return "", fmt.Errorf("%w: malformed domain %q", ErrInvalid, name)
	}
	return ascii, nil
}

// ValidNewLocalPart reports whether s is acceptable as the local part of an
// address created on this server (stricter than RFC 5321 on purpose). It
// never contains SubaddressSeparator: delivery (LookupAddress) matches the
// exact address before it strips a tag, so a new "anna+x" would catch the
// mail meant for anna's tagged address. Only for creating addresses: mail
// to existing ones, tagged or not, goes through BaseAddress/LookupAddress,
// and an address that already has a "+" keeps working.
func ValidNewLocalPart(s string) bool { return NewLocalPartError(s) == nil }

// NewLocalPartError explains why s cannot be the local part of a new address
// (nil = it can); the error wraps ErrInvalid.
func NewLocalPartError(s string) error {
	switch {
	case strings.Contains(s, SubaddressSeparator):
		return fmt.Errorf("%w: local part %q: %q is reserved for subaddressing (name+tag@) and cannot be part of a new address",
			ErrInvalid, s, SubaddressSeparator)
	case !localPartRe.MatchString(s):
		return fmt.Errorf("%w: local part %q not allowed", ErrInvalid, s)
	}
	return nil
}

// ---------------------------------------------------------------- users

// User statuses.
const (
	UserActive    = "active"
	UserSuspended = "suspended"
)

type User struct {
	ID           int64
	Email        string
	DisplayName  string
	PasswordHash string
	IsAdmin      bool
	Status       string
	QuotaBytes   int64 // 0 = unlimited; effective: the base quota + QuotaBonusBytes
	// QuotaBonusBytes is the bonus storage inside QuotaBytes (quotabonus.go).
	QuotaBonusBytes int64
	// QuotaGrantBytes is the storage a plan grant adds inside QuotaBytes
	// (grants.go); the base quota is QuotaBytes - QuotaBonusBytes - QuotaGrantBytes.
	QuotaGrantBytes int64
	UsedBytes       int64
	RecoveryEmail   string
	TierID          int64
	SendPerHour     *int64 // override of the tier's limit; nil = use the tier's (see Store.SendLimits)
	SendPerDay      *int64
	CreatedAt       time.Time
	UpdatedAt       time.Time
	LastLoginAt     time.Time
	// AuthEpoch changes whenever existing credentials or sessions must stop
	// working (see Store.AuthState). Long-lived protocol sessions remember it
	// at login and end when it moves.
	AuthEpoch int64
	// AccountNumber is what the user signs in to the web app with
	// (internal/accountnum, canonical form). Every user has one.
	AccountNumber string
	// AccountNumberConfirmedAt is when the user said they saved the number
	// (zero = not yet: the web app keeps reminding them).
	AccountNumberConfirmedAt time.Time
	// Sign-in v2 (docs/E2EE.md): AuthVersion 1 checks PasswordHash, 2 checks
	// AuthVerifier = sha256(auth key) and PasswordHash is "". AuthSalt and
	// AuthKDF are what the browser derives the auth key with ("" = default).
	AuthVersion  int
	AuthSalt     []byte
	AuthKDF      string
	AuthVerifier []byte
	// PasswordChangeRequiredAt is set by a reset by someone else (zero = not
	// required): until the user sets their own password, a web session may
	// only change it, and protocol logins are refused (docs/E2EE.md, "Reset
	// by someone else"; httpapi enforces it for every route).
	PasswordChangeRequiredAt time.Time
	// StaffRole is the team role (staff.go): "" for customers. IsAdmin is
	// true exactly for admin and owner.
	StaffRole string
}

// PasswordChangeRequired reports whether the account is in the restricted
// state after a reset by someone else.
func (u *User) PasswordChangeRequired() bool { return !u.PasswordChangeRequiredAt.IsZero() }

// SetupPending reports whether the account was made without a credential
// (CreateUserParams.PendingSetup) and has none yet: on sign-in v2 without a
// verifier and without a password hash. Nobody signs in to it.
func (u *User) SetupPending() bool {
	return u.AuthVersion >= 2 && len(u.AuthVerifier) == 0 && u.PasswordHash == ""
}

const userCols = `id, email, display_name, password_hash, is_admin, status, quota_bytes, used_bytes,
	recovery_email, tier_id, send_per_hour, send_per_day, created_at, updated_at, last_login_at, auth_epoch,
	account_number, account_number_confirmed_at, auth_version, auth_salt, auth_kdf, auth_verifier, password_change_required_at, staff_role, quota_bonus_bytes, quota_grant_bytes`

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	var u User
	var created, updated, login, confirmed, required int64
	var perHour, perDay sql.NullInt64
	err := row.Scan(&u.ID, &u.Email, &u.DisplayName, &u.PasswordHash, &u.IsAdmin, &u.Status, &u.QuotaBytes,
		&u.UsedBytes, &u.RecoveryEmail, &u.TierID, &perHour, &perDay, &created, &updated, &login, &u.AuthEpoch,
		&u.AccountNumber, &confirmed, &u.AuthVersion, &u.AuthSalt, &u.AuthKDF, &u.AuthVerifier, &required, &u.StaffRole, &u.QuotaBonusBytes, &u.QuotaGrantBytes)
	if err != nil {
		return nil, notFound(err)
	}
	if perHour.Valid {
		u.SendPerHour = &perHour.Int64
	}
	if perDay.Valid {
		u.SendPerDay = &perDay.Int64
	}
	u.CreatedAt, u.UpdatedAt, u.LastLoginAt = msTime(created), msTime(updated), msTime(login)
	u.AccountNumberConfirmedAt = msTime(confirmed)
	u.PasswordChangeRequiredAt = msTime(required)
	return &u, nil
}

type CreateUserParams struct {
	Email       string // must be on an existing local domain
	DisplayName string
	// PasswordHash makes a sign-in v1 account (already hashed, see
	// internal/auth; imported $6$/bcrypt hashes are fine). New accounts are
	// on v2 (docs/E2EE.md): a v1 one needs AllowV1, which only the Poste.io
	// hash import and tests set (store_guard_test.go lists the callers).
	PasswordHash string
	AllowV1      bool
	// Sign-in v2 instead of PasswordHash (sign-up v2): the browser's salt,
	// KDF and sha256(auth key).
	AuthSalt     []byte
	AuthKDF      string
	AuthVerifier []byte
	// PendingSetup makes a v2 account without a credential yet: a salt and
	// the KDF (AuthKDF, the keyring's), no verifier, no password hash. It
	// cannot sign in (User.SetupPending) until the setup link
	// (NewSetupToken) or a password someone else sets
	// (keyring.Service.SetInitialByOther) gives it one.
	PendingSetup bool
	IsAdmin      bool   // shorthand for StaffRole admin (when StaffRole is "")
	StaffRole    string // staff.go; never owner here (SetStaffRole hands it over)
	TierID       int64  // 0 = the default tier
	QuotaBytes   int64  // 0 = the tier's default quota; QuotaUnlimited = no limit
}

// QuotaUnlimited as CreateUserParams.QuotaBytes creates a user without a
// quota regardless of the tier (stored as quota_bytes = 0).
const QuotaUnlimited = -1

// CreateUser creates the user, its primary mailbox address, the default
// identity and the default special-use mailboxes in one transaction.
func (s *Store) CreateUser(ctx context.Context, p CreateUserParams) (*User, error) {
	var u *User
	err := s.Write(ctx, func(tx *Tx) error {
		var err error
		u, err = tx.CreateUser(ctx, p)
		return err
	})
	return u, err
}

func (tx *Tx) CreateUser(ctx context.Context, p CreateUserParams) (*User, error) {
	local, domain, err := SplitAddress(p.Email)
	if err != nil {
		return nil, err
	}
	if err := NewLocalPartError(local); err != nil {
		return nil, err
	}
	version := 1
	switch {
	case len(p.AuthVerifier) > 0:
		if p.PasswordHash != "" || p.PendingSetup || len(p.AuthSalt) < 16 {
			return nil, fmt.Errorf("%w: v2 account needs a salt and no password hash", ErrInvalid)
		}
		version = 2
	case p.PendingSetup:
		if p.PasswordHash != "" {
			return nil, fmt.Errorf("%w: an account waiting for its setup has no password hash", ErrInvalid)
		}
		version = 2
	case p.PasswordHash == "":
		return nil, fmt.Errorf("%w: empty password hash", ErrInvalid)
	case !p.AllowV1:
		return nil, fmt.Errorf("%w: new accounts are on sign-in v2 (a password hash needs AllowV1)", ErrInvalid)
	}
	salt := p.AuthSalt
	if len(salt) == 0 {
		salt = crypt.NewSalt()
	}
	var domainID int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM domains WHERE name = ?`, domain).Scan(&domainID); err != nil {
		if notFound(err) == ErrNotFound {
			return nil, fmt.Errorf("%w: domain %s", ErrNotFound, domain)
		}
		return nil, err
	}
	email := local + "@" + domain
	now := tx.Now()
	var taken int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM addresses WHERE domain_id = ? AND local_part = ?`, domainID, local).Scan(&taken)
	if err == nil {
		return nil, fmt.Errorf("%w: address %s", ErrExists, email)
	} else if err != sql.ErrNoRows {
		return nil, err
	}
	if err := checkPartner(ctx, tx, local, domain, 0); err != nil {
		return nil, err
	}
	var tier *Tier
	if p.TierID == 0 {
		tier, err = defaultTier(ctx, tx)
	} else {
		tier, err = tierByID(ctx, tx, p.TierID)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: tier", err)
	}
	role := p.StaffRole
	if role == RoleNone && p.IsAdmin {
		role = RoleAdmin
	}
	if !ValidStaffRole(role) || role == RoleOwner {
		return nil, fmt.Errorf("%w: role %q", ErrInvalid, role)
	}
	quota := p.QuotaBytes
	switch {
	case quota == 0:
		quota = tier.QuotaBytes
	case quota < 0:
		quota = 0
	}
	var res sql.Result
	for try := 0; ; try++ {
		res, err = tx.ExecContext(ctx, `INSERT INTO users (email, display_name, password_hash, is_admin, quota_bytes, tier_id,
			created_at, updated_at, account_number, auth_version, auth_salt, auth_kdf, auth_verifier, staff_role)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			email, p.DisplayName, p.PasswordHash, b2i(role == RoleAdmin), quota, tier.ID, now, now, accountnum.New(),
			version, salt, p.AuthKDF, p.AuthVerifier, role)
		if err == nil {
			break
		}
		if !isUniqueViolation(err) {
			return nil, err
		}
		if !strings.Contains(err.Error(), "account_number") || try >= 3 { // 170 random bits: a repeat is all but impossible
			return nil, fmt.Errorf("%w: user %s", ErrExists, email)
		}
	}
	id, _ := res.LastInsertId()
	if _, err := tx.ExecContext(ctx, `INSERT INTO addresses (domain_id, local_part, kind, user_id, created_at)
		VALUES (?, ?, 'mailbox', ?, ?)`, domainID, local, id, now); err != nil {
		if isUniqueViolation(err) { // e.g. a deleted hide-my-email alias (internal/aliases)
			return nil, fmt.Errorf("%w: address %s", ErrExists, email)
		}
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO identities (user_id, email, display_name, is_default, created_at, updated_at)
		VALUES (?, ?, ?, 1, ?, ?)`, id, email, p.DisplayName, now, now); err != nil {
		return nil, err
	}
	// A paired platform domain (paired.go): the partner address too.
	if _, err := addPartnerMailbox(ctx, tx, id, local, domain, p.DisplayName); err != nil {
		return nil, err
	}
	for _, mb := range DefaultMailboxes {
		if _, err := tx.CreateMailbox(ctx, id, mb.Name, mb.SpecialUse); err != nil {
			return nil, err
		}
	}
	return scanUser(tx.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = ?`, id))
}

func (s *Store) UserByID(ctx context.Context, id int64) (*User, error) {
	return scanUser(s.r.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = ?`, id))
}

// UserByID reads a user inside a transaction (what it is about to change).
func (tx *Tx) UserByID(ctx context.Context, id int64) (*User, error) {
	return scanUser(tx.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = ?`, id))
}

// UserByEmail finds a user by login: the primary email or any of the user's
// own 'mailbox' addresses.
func (s *Store) UserByEmail(ctx context.Context, email string) (*User, error) {
	local, domain, err := SplitAddress(email)
	if err != nil {
		return nil, ErrNotFound
	}
	u, err := scanUser(s.r.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE email = ?`, local+"@"+domain))
	if err != ErrNotFound {
		return u, err
	}
	return scanUser(s.r.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id = (
		SELECT a.user_id FROM addresses a JOIN domains d ON d.id = a.domain_id
		 WHERE d.name = ? AND a.local_part = ? AND a.kind = 'mailbox' AND a.enabled = 1)`, domain, local))
}

// UserByAccountNumber finds a user by account number, typed in any of the
// forms accountnum.Normalize accepts.
func (s *Store) UserByAccountNumber(ctx context.Context, number string) (*User, error) {
	n, ok := accountnum.Normalize(number)
	if !ok {
		return nil, ErrNotFound
	}
	return scanUser(s.r.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE account_number = ?`, n))
}

// UsersByRecoveryEmail lists the users (at most limit) whose confirmed
// recovery address is addr (lowercase).
func (s *Store) UsersByRecoveryEmail(ctx context.Context, addr string, limit int) ([]*User, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+userCols+` FROM users WHERE recovery_email = ? AND recovery_email <> ''
		ORDER BY id LIMIT ?`, strings.ToLower(strings.TrimSpace(addr)), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// ConfirmAccountNumber records that the user saved their account number.
// The first confirmation counts; later calls change nothing.
func (s *Store) ConfirmAccountNumber(ctx context.Context, userID int64) error {
	return s.Write(ctx, func(tx *Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE users SET account_number_confirmed_at = ? WHERE id = ? AND account_number_confirmed_at = 0`,
			tx.Now(), userID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			var one int
			return notFound(tx.QueryRowContext(ctx, `SELECT 1 FROM users WHERE id = ?`, userID).Scan(&one))
		}
		return nil
	})
}

func (s *Store) ListUsers(ctx context.Context) ([]*User, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY email`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) execOne(ctx context.Context, query string, args ...any) error {
	return s.Write(ctx, func(tx *Tx) error {
		res, err := tx.ExecContext(ctx, query, args...)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// SetUserPassword stores a new password hash, bumps the user's auth epoch
// (open IMAP sessions end) and deletes all web sessions.
func (s *Store) SetUserPassword(ctx context.Context, userID int64, hash string) error {
	return s.ChangeUserPassword(ctx, userID, hash, "")
}

// ChangeUserPassword is SetUserPassword that keeps one web session (the one
// the change was made from; "" keeps none). It leaves app passwords alone:
// the user's own change revokes them through also (auth.Service.SetPassword),
// an import of a hash (internal/importer) does not. A password hash is a v1
// credential, so it is only stored for an account still on v1: an account
// on sign-in v2 gets ErrAuthV2 and keeps its credential (no downgrade,
// docs/E2EE.md). SetExemptPassword is the one exception.
// The also functions run in the same transaction.
func (s *Store) ChangeUserPassword(ctx context.Context, userID int64, hash, keepSessionID string, also ...func(tx *Tx) error) error {
	return s.changeUserPassword(ctx, userID, hash, keepSessionID, false, nil, also)
}

// SetExemptPassword is ChangeUserPassword for an account that is never keyed
// (dmarcreports.mailboxes, keyring.Service.ResetByOther): it stays on v1 by
// design, so a v2 credential it may have is replaced by the hash.
func (s *Store) SetExemptPassword(ctx context.Context, userID int64, hash, keepSessionID string, also ...func(tx *Tx) error) error {
	return s.changeUserPassword(ctx, userID, hash, keepSessionID, true, nil, also)
}

// SetExemptInitialPassword is SetExemptPassword for the first password of
// an exempt account waiting for its setup: ErrSetupDone (nothing written)
// once it has one, and its setup links go (Tx.TakeSetup), in the same
// transaction.
func (s *Store) SetExemptInitialPassword(ctx context.Context, userID int64, hash string, also ...func(tx *Tx) error) error {
	return s.changeUserPassword(ctx, userID, hash, "", true, func(tx *Tx) error { return tx.TakeSetup(ctx, userID) }, also)
}

func (s *Store) changeUserPassword(ctx context.Context, userID int64, hash, keepSessionID string, downgrade bool,
	before func(tx *Tx) error, also []func(tx *Tx) error) error {
	return s.Write(ctx, func(tx *Tx) error {
		if before != nil {
			if err := before(tx); err != nil {
				return err
			}
		}
		q := `UPDATE users SET password_hash = ?, auth_version = 1, auth_verifier = NULL,
			auth_epoch = auth_epoch + 1, updated_at = ? WHERE id = ?`
		if !downgrade {
			q += ` AND auth_version < 2`
		}
		res, err := tx.ExecContext(ctx, q, hash, tx.Now(), userID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			var v int
			if err := tx.QueryRowContext(ctx, `SELECT auth_version FROM users WHERE id = ?`, userID).Scan(&v); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return ErrNotFound
				}
				return err
			}
			return ErrAuthV2
		}
		if _, err = tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND id <> ?`, userID, keepSessionID); err != nil {
			return err
		}
		for _, f := range also {
			if err := f(tx); err != nil {
				return err
			}
		}
		return nil
	})
}

// UpgradeUserPasswordHash replaces a hash by an equivalent one (same
// password, stronger scheme) without ending any session. It does nothing if
// the stored hash is no longer oldHash.
func (s *Store) UpgradeUserPasswordHash(ctx context.Context, userID int64, oldHash, newHash string) error {
	return s.Write(ctx, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ? AND password_hash = ?`,
			newHash, tx.Now(), userID, oldHash)
		return err
	})
}

// SwitchAuthV2 moves a v1 account to sign-in v2 (docs/E2EE.md): it stores
// the verifier and KDF and clears the password hash, if the hash is still
// oldHash. No session ends: the password is the same. Reports whether it
// switched.
func (tx *Tx) SwitchAuthV2(ctx context.Context, userID int64, oldHash, kdf string, verifier []byte) (bool, error) {
	if oldHash == "" || len(verifier) != 32 {
		return false, fmt.Errorf("%w: auth switch", ErrInvalid)
	}
	res, err := tx.ExecContext(ctx, `UPDATE users SET auth_version = 2, auth_verifier = ?, auth_kdf = ?, password_hash = '', updated_at = ?
		WHERE id = ? AND auth_version = 1 AND password_hash = ?`, verifier, kdf, tx.Now(), userID, oldHash)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// SetAuthV2 sets a new v2 credential (a password change, a reset, a password
// someone else set): salt, KDF and verifier, no password hash. Like
// ChangeUserPassword it bumps the auth epoch and ends the user's web sessions
// except keepSessionID ("" ends all); app passwords are the caller's
// (auth.Service.SetAuthV2, keyring.Service.ResetByOther delete them).
func (tx *Tx) SetAuthV2(ctx context.Context, userID int64, salt []byte, kdf string, verifier []byte, keepSessionID string) error {
	if len(salt) < 16 || len(verifier) != 32 {
		return fmt.Errorf("%w: auth credential", ErrInvalid)
	}
	res, err := tx.ExecContext(ctx, `UPDATE users SET auth_version = 2, auth_salt = ?, auth_kdf = ?, auth_verifier = ?, password_hash = '',
		auth_epoch = auth_epoch + 1, updated_at = ? WHERE id = ?`, salt, kdf, verifier, tx.Now(), userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND id <> ?`, userID, keepSessionID)
	return err
}

// BumpAuthEpoch ends the user's long-lived protocol sessions (IMAP) without
// changing any credential.
func (s *Store) BumpAuthEpoch(ctx context.Context, userID int64) error {
	return s.execOne(ctx, `UPDATE users SET auth_epoch = auth_epoch + 1 WHERE id = ?`, userID)
}

// AuthState is the cheap check a long-lived protocol session runs on every
// command: the current auth epoch and whether the account may still log in.
// An account whose password must be changed (a reset by someone else) may
// not: active is false until the user set their own. A deleted user yields
// ErrNotFound.
func (s *Store) AuthState(ctx context.Context, userID int64) (epoch int64, active bool, err error) {
	var status string
	var required int64
	err = s.r.QueryRowContext(ctx, `SELECT auth_epoch, status, password_change_required_at FROM users WHERE id = ?`, userID).
		Scan(&epoch, &status, &required)
	if err != nil {
		return 0, false, notFound(err)
	}
	return epoch, status == UserActive && required == 0, nil
}

// RequirePasswordChange puts the account into "password change required"
// (a reset by someone else, docs/E2EE.md): from now on until
// ClearPasswordChangeRequired.
func (tx *Tx) RequirePasswordChange(ctx context.Context, userID int64) error {
	return tx.execOne(ctx, `UPDATE users SET password_change_required_at = ? WHERE id = ?`, tx.Now(), userID)
}

// ClearPasswordChangeRequired ends that state (the user's own password
// change). It reports whether the account was in it.
func (tx *Tx) ClearPasswordChangeRequired(ctx context.Context, userID int64) (bool, error) {
	res, err := tx.ExecContext(ctx, `UPDATE users SET password_change_required_at = 0 WHERE id = ? AND password_change_required_at <> 0`, userID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// UserUpdate holds the mutable profile/admin fields; nil = leave unchanged.
// IsAdmin is the old switch: true makes a non-admin an admin, false takes
// the admin role away (to none); the owner is refused (staff.go
// SetStaffRole is the way for roles).
type UserUpdate struct {
	DisplayName *string
	IsAdmin     *bool
	Status      *string
	// QuotaBytes sets the effective quota as it is (the domain pool moves
	// storage this way); QuotaBaseBytes sets the base, and the account's bonus
	// storage comes on top (an administrator's typed quota; 0 = unlimited).
	QuotaBytes     *int64
	QuotaBaseBytes *int64
	RecoveryEmail  *string
}

func (s *Store) UpdateUser(ctx context.Context, userID int64, up UserUpdate) error {
	set := []string{"updated_at = ?"}
	args := []any{s.now().UnixMilli()}
	if up.DisplayName != nil {
		set, args = append(set, "display_name = ?"), append(args, *up.DisplayName)
	}
	if up.IsAdmin != nil {
		if *up.IsAdmin {
			set = append(set, "is_admin = 1", "staff_role = CASE WHEN staff_role IN ('admin', 'owner') THEN staff_role ELSE 'admin' END")
		} else {
			var role string
			if err := s.r.QueryRowContext(ctx, `SELECT staff_role FROM users WHERE id = ?`, userID).Scan(&role); err != nil {
				return notFound(err)
			}
			if role == RoleOwner {
				return fmt.Errorf("%w: hand ownership over first", ErrInvalid)
			}
			set = append(set, "is_admin = 0", "staff_role = CASE WHEN staff_role = 'admin' THEN '' ELSE staff_role END")
		}
	}
	if up.Status != nil {
		if *up.Status != UserActive && *up.Status != UserSuspended {
			return fmt.Errorf("%w: status %q", ErrInvalid, *up.Status)
		}
		set, args = append(set, "status = ?"), append(args, *up.Status)
		if *up.Status == UserSuspended {
			set = append(set, "auth_epoch = auth_epoch + 1")
		}
	}
	if up.QuotaBytes != nil {
		set, args = append(set, "quota_bytes = ?"), append(args, *up.QuotaBytes)
	}
	if up.QuotaBaseBytes != nil {
		// The bonus and a plan grant's storage (grants.go) stay on top of the
		// typed base; unlimited needs neither.
		set = append(set, "quota_bytes = CASE WHEN ? > 0 THEN ? + quota_bonus_bytes + quota_grant_bytes ELSE 0 END",
			"quota_grant_bytes = CASE WHEN ? > 0 THEN quota_grant_bytes ELSE 0 END")
		args = append(args, *up.QuotaBaseBytes, *up.QuotaBaseBytes, *up.QuotaBaseBytes)
	}
	if up.RecoveryEmail != nil {
		set, args = append(set, "recovery_email = ?", "recovery_email_at = ?"), append(args, *up.RecoveryEmail, s.now().UnixMilli())
	}
	args = append(args, userID)
	return s.Write(ctx, func(tx *Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE users SET `+strings.Join(set, ", ")+` WHERE id = ?`, args...)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		if up.Status != nil && *up.Status == UserSuspended {
			// Suspension ends every login for good: reactivation must not
			// bring old web sessions back.
			_, err = tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID)
		}
		return err
	})
}

// TouchUserLogin records a successful login. Only web sign-ins open a
// session (auth.Service.openSession), so LastLoginAt is the last web sign-in.
func (s *Store) TouchUserLogin(ctx context.Context, userID int64) error {
	return s.execOne(ctx, `UPDATE users SET last_login_at = ? WHERE id = ?`, s.now().UnixMilli(), userID)
}

// SignInV1Where is the SQL condition (columns prefixed with prefix, e.g.
// "u.") of an account still on sign-in v1 that switches to v2 at its next
// web sign-in (docs/E2EE.md, "Retiring v1"): auth_version < 2 with a password
// hash. Accounts waiting for their setup are on v2 without a credential and
// never match; exclude are the accounts that stay on v1 by design (the
// exempt ones, keyring.ExemptUserIDs), whatever their state.
func SignInV1Where(prefix string, exclude []int64) (string, []any) {
	cond := prefix + `auth_version < 2 AND ` + prefix + `password_hash <> ''`
	if len(exclude) == 0 {
		return cond, nil
	}
	args := make([]any, len(exclude))
	for i, id := range exclude {
		args[i] = id
	}
	return cond + ` AND ` + prefix + `id NOT IN (?` + strings.Repeat(", ?", len(exclude)-1) + `)`, args
}

// CountSignInV1Users counts the accounts of SignInV1Where.
func (s *Store) CountSignInV1Users(ctx context.Context, exclude []int64) (int64, error) {
	cond, args := SignInV1Where("", exclude)
	var n int64
	err := s.r.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE `+cond, args...).Scan(&n)
	return n, err
}

// SignInV1Users lists the accounts of SignInV1Where, oldest first.
func (s *Store) SignInV1Users(ctx context.Context, exclude []int64) ([]*User, error) {
	cond, args := SignInV1Where("", exclude)
	rows, err := s.r.QueryContext(ctx, `SELECT `+userCols+` FROM users WHERE `+cond+` ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// DeleteUser removes the user and everything that belongs to it (mailboxes,
// messages, addresses, owned domains, sessions, settings). Blobs no longer
// referenced are deleted from disk.
//
// It refuses (ErrInvalid) while a domain owned by the user still hosts other
// users' mailboxes: those accounts would be left without an address. Delete
// or move them first.
func (s *Store) DeleteUser(ctx context.Context, userID int64) error {
	return s.Write(ctx, func(tx *Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM addresses a JOIN domains d ON d.id = a.domain_id
			WHERE d.owner_user_id = ? AND a.kind = 'mailbox' AND a.user_id <> ?`, userID, userID).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("%w: user owns domains with %d other mailbox(es)", ErrInvalid, n)
		}
		tx.sweep = true
		// Requests to sign that were never signed (pending or withdrawn) go
		// with the account; signatures stay (store/esign.go).
		if _, err := tx.ExecContext(ctx, `DELETE FROM esign_requests WHERE user_id = ? AND signed_at = 0`, userID); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, userID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// ---------------------------------------------------------------- domains

const (
	DomainPlatform = "platform" // operated by the instance; anyone may sign up if SignupOpen
	DomainUser     = "user"     // brought by a user, who manages its addresses
)

// VerifyTokenPrefix starts every Domain.VerifyToken. The domains feature
// proves ownership by finding the token in a TXT record of the domain.
const VerifyTokenPrefix = "uplancemail-verify="

type Domain struct {
	ID             int64
	Name           string
	Kind           string
	OwnerUserID    int64 // 0 for platform domains
	SignupOpen     bool
	VerifyToken    string
	VerifiedAt     time.Time // zero = unverified (mail for it is not accepted)
	DKIMSelector   string
	DKIMPrivateKey string // PEM; "" = not signing
	CreatedAt      time.Time
}

func (d *Domain) Verified() bool { return !d.VerifiedAt.IsZero() }

const domainCols = `id, name, kind, COALESCE(owner_user_id, 0), signup_open, verify_token, verified_at,
	dkim_selector, dkim_private_key, created_at`

func scanDomain(row interface{ Scan(...any) error }) (*Domain, error) {
	var d Domain
	var verified, created int64
	err := row.Scan(&d.ID, &d.Name, &d.Kind, &d.OwnerUserID, &d.SignupOpen, &d.VerifyToken, &verified,
		&d.DKIMSelector, &d.DKIMPrivateKey, &created)
	if err != nil {
		return nil, notFound(err)
	}
	d.VerifiedAt, d.CreatedAt = msTime(verified), msTime(created)
	return &d, nil
}

type CreateDomainParams struct {
	Name           string
	Kind           string // DomainPlatform or DomainUser
	OwnerUserID    int64  // required for DomainUser
	SignupOpen     bool
	Verified       bool   // platform domains are normally created verified
	DKIMSelector   string // optional; set later with SetDomainDKIM
	DKIMPrivateKey string
}

func (s *Store) CreateDomain(ctx context.Context, p CreateDomainParams) (*Domain, error) {
	name, err := NormalizeDomain(p.Name)
	if err != nil {
		return nil, err
	}
	var owner any
	switch p.Kind {
	case DomainPlatform:
	case DomainUser:
		if p.OwnerUserID == 0 {
			return nil, fmt.Errorf("%w: user domain needs an owner", ErrInvalid)
		}
		owner = p.OwnerUserID
	default:
		return nil, fmt.Errorf("%w: domain kind %q", ErrInvalid, p.Kind)
	}
	var tok [16]byte
	if _, err := rand.Read(tok[:]); err != nil {
		return nil, err
	}
	var d *Domain
	err = s.Write(ctx, func(tx *Tx) error {
		now := tx.Now()
		var verified int64
		if p.Verified {
			verified = now
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO domains (name, kind, owner_user_id, signup_open, verify_token,
			verified_at, dkim_selector, dkim_private_key, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			name, p.Kind, owner, b2i(p.SignupOpen), VerifyTokenPrefix+hex.EncodeToString(tok[:]), verified,
			p.DKIMSelector, p.DKIMPrivateKey, now)
		if err != nil {
			if isUniqueViolation(err) {
				return fmt.Errorf("%w: domain %s", ErrExists, name)
			}
			return err
		}
		id, _ := res.LastInsertId()
		d, err = scanDomain(tx.QueryRowContext(ctx, `SELECT `+domainCols+` FROM domains WHERE id = ?`, id))
		return err
	})
	return d, err
}

func (s *Store) DomainByName(ctx context.Context, name string) (*Domain, error) {
	n, err := NormalizeDomain(name)
	if err != nil {
		return nil, ErrNotFound
	}
	return scanDomain(s.r.QueryRowContext(ctx, `SELECT `+domainCols+` FROM domains WHERE name = ?`, n))
}

func (s *Store) DomainByID(ctx context.Context, id int64) (*Domain, error) {
	return scanDomain(s.r.QueryRowContext(ctx, `SELECT `+domainCols+` FROM domains WHERE id = ?`, id))
}

// ListDomains returns all domains, or only those owned by ownerUserID if > 0.
func (s *Store) ListDomains(ctx context.Context, ownerUserID int64) ([]*Domain, error) {
	q := `SELECT ` + domainCols + ` FROM domains`
	var args []any
	if ownerUserID > 0 {
		q += ` WHERE owner_user_id = ?`
		args = append(args, ownerUserID)
	}
	rows, err := s.r.QueryContext(ctx, q+` ORDER BY name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Domain
	for rows.Next() {
		d, err := scanDomain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// SystemSenderDomain picks the verified platform domain system mail is sent
// from (noreply@, the push subject). Preferred is the one named like
// publicHost (the web app's host, e.g. uplance.email) or one of its parent
// domains, but only once it is ready to send: it has a DKIM key and its
// last DNS check (domains module, domains_checks) passed. Otherwise the
// first verified platform domain by id, as before. "" if there is none.
// The domain's own DKIM key signs that mail (outbound signingDomains).
func (s *Store) SystemSenderDomain(ctx context.Context, publicHost string) string {
	type cand struct {
		name  string
		ready bool
	}
	var list []cand
	scan := func(q string, withReady bool) error {
		list = list[:0]
		rows, err := s.r.QueryContext(ctx, q)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c cand
			if withReady {
				err = rows.Scan(&c.name, &c.ready)
			} else {
				err = rows.Scan(&c.name)
			}
			if err != nil {
				return err
			}
			if c.name != "" {
				list = append(list, c)
			}
		}
		return rows.Err()
	}
	const base = ` FROM domains d WHERE d.kind = 'platform' AND d.verified_at > 0 ORDER BY d.id`
	if scan(`SELECT d.name, d.dkim_private_key != '' AND d.dkim_selector != '' AND
		COALESCE((SELECT c.status FROM domains_checks c WHERE c.domain_id = d.id), '') = 'ok'`+base, true) != nil {
		// No domains module (its table is missing): nothing counts as ready.
		if scan(`SELECT d.name`+base, false) != nil {
			return ""
		}
	}
	if len(list) == 0 {
		return ""
	}
	for h := strings.ToLower(strings.TrimSuffix(publicHost, ".")); strings.Contains(h, "."); h = h[strings.IndexByte(h, '.')+1:] {
		for _, c := range list {
			if c.name == h && c.ready {
				return c.name
			}
		}
	}
	return list[0].name
}

func (s *Store) SetDomainVerified(ctx context.Context, id int64, verified bool) error {
	var at int64
	if verified {
		at = s.now().UnixMilli()
	}
	return s.execOne(ctx, `UPDATE domains SET verified_at = ? WHERE id = ?`, at, id)
}

func (s *Store) SetDomainDKIM(ctx context.Context, id int64, selector, privateKeyPEM string) error {
	return s.execOne(ctx, `UPDATE domains SET dkim_selector = ?, dkim_private_key = ? WHERE id = ?`, selector, privateKeyPEM, id)
}

func (s *Store) SetDomainSignupOpen(ctx context.Context, id int64, open bool) error {
	return s.execOne(ctx, `UPDATE domains SET signup_open = ? WHERE id = ?`, b2i(open), id)
}

// DeleteDomain removes a domain and its addresses. It refuses while users
// still have their primary address on it.
func (s *Store) DeleteDomain(ctx context.Context, id int64) error {
	return s.Write(ctx, func(tx *Tx) error {
		var name string
		if err := tx.QueryRowContext(ctx, `SELECT name FROM domains WHERE id = ?`, id).Scan(&name); err != nil {
			return notFound(err)
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM addresses WHERE domain_id = ? AND kind = 'mailbox'`, id).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("%w: domain %s still has %d mailbox(es)", ErrInvalid, name, n)
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM domains WHERE id = ?`, id)
		return err
	})
}

// ---------------------------------------------------------------- addresses

const (
	AddressMailbox  = "mailbox"
	AddressAlias    = "alias"
	AddressCatchAll = "catchall"

	CatchAllLocalPart = "*"
)

type Address struct {
	ID        int64
	DomainID  int64
	Domain    string
	LocalPart string
	Kind      string
	UserID    int64    // local delivery target; 0 = forward-only
	Forwards  []string // additional targets (local or external addresses)
	Enabled   bool
	CreatedAt time.Time
}

// Email returns local@domain ("*@domain" for a catch-all).
func (a *Address) Email() string { return a.LocalPart + "@" + a.Domain }

const addressCols = `a.id, a.domain_id, d.name, a.local_part, a.kind, COALESCE(a.user_id, 0), a.enabled, a.created_at`

func scanAddress(ctx context.Context, q queryer, row interface{ Scan(...any) error }) (*Address, error) {
	var a Address
	var created int64
	if err := row.Scan(&a.ID, &a.DomainID, &a.Domain, &a.LocalPart, &a.Kind, &a.UserID, &a.Enabled, &created); err != nil {
		return nil, notFound(err)
	}
	a.CreatedAt = msTime(created)
	if q != nil {
		var err error
		if a.Forwards, err = loadForwards(ctx, q, a.ID); err != nil {
			return nil, err
		}
	}
	return &a, nil
}

func loadForwards(ctx context.Context, q queryer, addressID int64) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT target FROM address_forwards WHERE address_id = ? ORDER BY target`, addressID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

type CreateAddressParams struct {
	DomainID  int64
	LocalPart string // "*" with Kind AddressCatchAll
	Kind      string // AddressAlias or AddressCatchAll (mailbox addresses come from CreateUser)
	UserID    int64  // 0 = forward-only
	Forwards  []string
}

// CreateAddress adds an alias or catch-all. It must deliver somewhere: to a
// local user, to forwards, or both.
func (s *Store) CreateAddress(ctx context.Context, p CreateAddressParams) (*Address, error) {
	var a *Address
	err := s.Write(ctx, func(tx *Tx) error {
		var err error
		a, err = tx.CreateAddress(ctx, p)
		return err
	})
	return a, err
}

// CreateAddress is Store.CreateAddress inside a transaction, so a feature can
// add an address together with rows of its own tables (internal/aliases).
func (tx *Tx) CreateAddress(ctx context.Context, p CreateAddressParams) (*Address, error) {
	local := strings.ToLower(strings.TrimSpace(p.LocalPart))
	switch p.Kind {
	case AddressAlias:
		if err := NewLocalPartError(local); err != nil {
			return nil, err
		}
	case AddressCatchAll:
		local = CatchAllLocalPart
	default:
		return nil, fmt.Errorf("%w: address kind %q", ErrInvalid, p.Kind)
	}
	fwd, err := normalizeForwards(p.Forwards)
	if err != nil {
		return nil, err
	}
	if p.UserID == 0 && len(fwd) == 0 {
		return nil, fmt.Errorf("%w: address has no destination", ErrInvalid)
	}
	var domainName string
	if err := tx.QueryRowContext(ctx, `SELECT name FROM domains WHERE id = ?`, p.DomainID).Scan(&domainName); err != nil {
		return nil, fmt.Errorf("%w: domain", notFound(err))
	}
	if _, _, _, paired, err := partnerOf(ctx, tx, domainName); err != nil {
		return nil, err
	} else if paired && p.Kind == AddressCatchAll {
		// A catch-all would answer for every partner name (paired.go).
		return nil, fmt.Errorf("%w: no catch-all on a paired domain", ErrInvalid)
	}
	if p.Kind == AddressAlias {
		if err := checkPartner(ctx, tx, local, domainName, p.UserID); err != nil {
			return nil, err
		}
	}
	var user any
	if p.UserID != 0 {
		user = p.UserID
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO addresses (domain_id, local_part, kind, user_id, created_at)
		VALUES (?, ?, ?, ?, ?)`, p.DomainID, local, p.Kind, user, tx.Now())
	if err != nil {
		if isUniqueViolation(err) {
			return nil, fmt.Errorf("%w: address %s", ErrExists, local)
		}
		if strings.Contains(err.Error(), "FOREIGN KEY") {
			return nil, fmt.Errorf("%w: domain or user", ErrNotFound)
		}
		return nil, err
	}
	id, _ := res.LastInsertId()
	for _, t := range fwd {
		if _, err := tx.ExecContext(ctx, `INSERT INTO address_forwards (address_id, target) VALUES (?, ?)`, id, t); err != nil {
			return nil, err
		}
	}
	return scanAddress(ctx, tx, tx.QueryRowContext(ctx, `SELECT `+addressCols+`
		FROM addresses a JOIN domains d ON d.id = a.domain_id WHERE a.id = ?`, id))
}

func normalizeForwards(in []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, t := range in {
		l, d, err := SplitAddress(t)
		if err != nil {
			return nil, err
		}
		if e := l + "@" + d; !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	return out, nil
}

// SetAddressForwards replaces the forward targets of an address.
func (s *Store) SetAddressForwards(ctx context.Context, addressID int64, forwards []string) error {
	fwd, err := normalizeForwards(forwards)
	if err != nil {
		return err
	}
	return s.Write(ctx, func(tx *Tx) error {
		var user int64
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(user_id, 0) FROM addresses WHERE id = ?`, addressID).Scan(&user); err != nil {
			return notFound(err)
		}
		if user == 0 && len(fwd) == 0 {
			return fmt.Errorf("%w: address would have no destination", ErrInvalid)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM address_forwards WHERE address_id = ?`, addressID); err != nil {
			return err
		}
		for _, t := range fwd {
			if _, err := tx.ExecContext(ctx, `INSERT INTO address_forwards (address_id, target) VALUES (?, ?)`, addressID, t); err != nil {
				return err
			}
		}
		return nil
	})
}

// SetAddressDestination changes, in place, the local user (0 = none) and the
// forward targets of an alias or catch-all. The row keeps its id, local
// part and state, so nothing that refers to it (and no check for new local
// parts) is involved.
func (tx *Tx) SetAddressDestination(ctx context.Context, addressID, userID int64, forwards []string) error {
	fwd, err := normalizeForwards(forwards)
	if err != nil {
		return err
	}
	if userID == 0 && len(fwd) == 0 {
		return fmt.Errorf("%w: address would have no destination", ErrInvalid)
	}
	var local, domainName, kind string
	if err := tx.QueryRowContext(ctx, `SELECT a.local_part, d.name, a.kind FROM addresses a JOIN domains d ON d.id = a.domain_id
		WHERE a.id = ?`, addressID).Scan(&local, &domainName, &kind); err != nil {
		return notFound(err)
	}
	if kind == AddressAlias {
		if err := checkPartner(ctx, tx, local, domainName, userID); err != nil {
			return err
		}
	}
	var user any
	if userID != 0 {
		user = userID
	}

	res, err := tx.ExecContext(ctx, `UPDATE addresses SET user_id = ? WHERE id = ? AND kind <> 'mailbox'`, user, addressID)
	if err != nil {
		if strings.Contains(err.Error(), "FOREIGN KEY") {
			return fmt.Errorf("%w: user", ErrNotFound)
		}
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM address_forwards WHERE address_id = ?`, addressID); err != nil {
		return err
	}
	for _, t := range fwd {
		if _, err := tx.ExecContext(ctx, `INSERT INTO address_forwards (address_id, target) VALUES (?, ?)`, addressID, t); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) SetAddressEnabled(ctx context.Context, addressID int64, enabled bool) error {
	return s.Write(ctx, func(tx *Tx) error { return tx.SetAddressEnabled(ctx, addressID, enabled) })
}

// SetAddressEnabled is Store.SetAddressEnabled inside a transaction.
func (tx *Tx) SetAddressEnabled(ctx context.Context, addressID int64, enabled bool) error {
	return tx.execOne(ctx, `UPDATE addresses SET enabled = ? WHERE id = ?`, b2i(enabled), addressID)
}

// DeleteAddress removes an alias or catch-all (never a user's mailbox address).
func (s *Store) DeleteAddress(ctx context.Context, addressID int64) error {
	return s.Write(ctx, func(tx *Tx) error { return tx.DeleteAddress(ctx, addressID) })
}

// DeleteAddress is Store.DeleteAddress inside a transaction.
func (tx *Tx) DeleteAddress(ctx context.Context, addressID int64) error {
	return tx.execOne(ctx, `DELETE FROM addresses WHERE id = ? AND kind <> 'mailbox'`, addressID)
}

// execOne runs a statement that must affect a row (ErrNotFound otherwise).
func (tx *Tx) execOne(ctx context.Context, query string, args ...any) error {
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) AddressByID(ctx context.Context, id int64) (*Address, error) {
	return scanAddress(ctx, s.r, s.r.QueryRowContext(ctx, `SELECT `+addressCols+`
		FROM addresses a JOIN domains d ON d.id = a.domain_id WHERE a.id = ?`, id))
}

// AddressFilter selects addresses; zero fields are ignored.
type AddressFilter struct {
	DomainID int64
	UserID   int64
}

func (s *Store) ListAddresses(ctx context.Context, f AddressFilter) ([]*Address, error) {
	q := `SELECT ` + addressCols + ` FROM addresses a JOIN domains d ON d.id = a.domain_id WHERE 1 = 1`
	var args []any
	if f.DomainID != 0 {
		q += ` AND a.domain_id = ?`
		args = append(args, f.DomainID)
	}
	if f.UserID != 0 {
		q += ` AND a.user_id = ?`
		args = append(args, f.UserID)
	}
	rows, err := s.r.QueryContext(ctx, q+` ORDER BY d.name, a.local_part`, args...)
	if err != nil {
		return nil, err
	}
	var out []*Address
	for rows.Next() {
		a, err := scanAddress(ctx, nil, rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, a)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for _, a := range out {
		if a.Forwards, err = loadForwards(ctx, s.r, a.ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// LookupAddress finds the enabled address row responsible for an email on a
// verified local domain: exact match, then the base of a "+tag" subaddress,
// then the domain's catch-all.
//
// Errors: ErrNotFound if the domain is not local/verified or nothing matches.
// The second result reports whether the domain itself is local, so SMTP can
// tell "relay denied" from "no such user".
func (s *Store) LookupAddress(ctx context.Context, email string) (addr *Address, localDomain bool, err error) {
	local, domain, err := SplitAddress(email)
	if err != nil {
		return nil, false, ErrNotFound
	}
	var domainID int64
	err = s.r.QueryRowContext(ctx, `SELECT id FROM domains WHERE name = ? AND verified_at > 0`, domain).Scan(&domainID)
	if err != nil {
		return nil, false, notFound(err)
	}
	candidates := []string{local}
	if base := BaseLocalPart(local); base != local {
		candidates = append(candidates, base)
	}
	candidates = append(candidates, CatchAllLocalPart)
	for _, lp := range candidates {
		a, err := scanAddress(ctx, s.r, s.r.QueryRowContext(ctx, `SELECT `+addressCols+`
			FROM addresses a JOIN domains d ON d.id = a.domain_id
			WHERE a.domain_id = ? AND a.local_part = ? AND a.enabled = 1`, domainID, lp))
		if err == nil {
			return a, true, nil
		}
		if err != ErrNotFound {
			return nil, true, err
		}
	}
	return nil, true, ErrNotFound
}
