package auth

// Two-factor authentication (2FA).
//
// Model. 2FA is ON for a user when they have a confirmed authenticator app
// (TOTP) or at least one passkey; recovery codes exist only while it is on.
// With 2FA on:
//
//   - Web sign-in is two steps. Login verifies the password and then returns
//     *MFARequiredError instead of a session. Its token ("mfa pending") is not
//     a session: it lives 5 minutes, is bound to the user's auth epoch, dies
//     after 5 wrong second factors and is deleted when it is used. The second
//     step is CompleteMFA (authenticator or recovery code) or
//     BeginMFAPasskey + CompleteMFAPasskey.
//   - A passkey with user verification may sign in on its own
//     (BeginPasskeyLogin + CompletePasskeyLogin): possession plus PIN/biometry.
//   - Mail clients (IMAP, SMTP, DAV: AuthenticateProtocol) must use an app
//     password; the account password is refused with ErrAppPasswordRequired.
//   - Resetting the password (recovery mail, administrator) leaves 2FA as it
//     is: the new password still needs the second factor. Losing every factor
//     is what recovery codes are for; after that only an administrator can
//     help (AdminResetMFA).
//
// Changing 2FA. Every change needs a reauth token (Reauthenticate): the
// account password and, while 2FA is on, a valid second factor. The token is
// bound to the web session and the auth epoch, lives 5 minutes and pays for
// exactly one change. Turning 2FA on or off and removing a method bump the
// auth epoch (open IMAP sessions end; clients with an app password simply
// reconnect) and end every other web session. Each change is audited and
// published as EventMFAChanged to the user.
//
// Limits. Wrong codes are counted per account (Options.MFAPerAccount,
// MFAPerAccountDay) and per client address (Options.MFAPerClient), in memory
// only (limits.go): nothing here stores an IP address.
//
// Passkeys and hosts: see passkey.go.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"time"

	"uplancemail/internal/events"
	"uplancemail/internal/store"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

func init() {
	sub, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		panic(err)
	}
	store.RegisterMigrations("auth", sub)
}

// Second-factor methods as named in the API.
const (
	MethodTOTP     = "totp"
	MethodPasskey  = "passkey"
	MethodRecovery = "recovery"
)

// RecoveryCodeCount is how many recovery codes a set has.
const RecoveryCodeCount = 10

// SettingRequireAdminMFA is the instance setting that keeps staff without
// 2FA out of the staff routes (AdminAccess). On unless set to "0" (default
// on since the pre-audit, L4; migrations/0002 makes it explicit for
// existing installs).
const SettingRequireAdminMFA = "auth.require_2fa_admins"

// AppPasswordRequiredMessage is what a mail client is told when it presents
// the correct account password of an account with 2FA.
const AppPasswordRequiredMessage = "Mail apps sign in with an app password: use an app password from Settings, not the account password"

// InvalidCredentialsMessage is what a mail client is told for every other
// failed login: unknown account, wrong password, or anything but an app
// password for an account on sign-in v2 (docs/E2EE.md). It is the same for
// all of them, so it reveals nothing about the account.
const InvalidCredentialsMessage = "Invalid credentials: mail apps may need an app password from Settings"

// EventMFAChanged is published to a user whenever their two-factor setup
// changes (and when a recovery code is used). Data is an MFAChange.
const EventMFAChanged events.Type = "auth.2fa_changed"

// MFAChange is the payload of EventMFAChanged.
type MFAChange struct {
	// Change is one of "totp_enabled", "totp_removed", "passkey_added",
	// "passkey_removed", "disabled", "recovery_codes_regenerated",
	// "recovery_code_used", "admin_reset".
	Change  string `json:"change"`
	Enabled bool   `json:"enabled"` // whether 2FA is on after the change
}

var (
	// ErrMailAppsOff: a protocol login with the right credentials, but the
	// account turned mail apps off (docs/E2EE.md). It wraps
	// ErrInvalidCredentials like ErrAppPasswordRequired.
	ErrMailAppsOff = fmt.Errorf("%w: mail apps are turned off for this account", ErrInvalidCredentials)
	// ErrAppPasswordRequired: a protocol login used the right account password,
	// but the account has 2FA. It wraps ErrInvalidCredentials, so servers that
	// do not know it still refuse the login.
	ErrAppPasswordRequired = fmt.Errorf("%w: %s", ErrInvalidCredentials, strings.ToLower(AppPasswordRequiredMessage[:1])+AppPasswordRequiredMessage[1:])

	// ErrMFATokenInvalid: the pending-login or ceremony token is unknown,
	// expired, already used, or the account changed since it was issued.
	ErrMFATokenInvalid = errors.New("auth: confirmation expired")
	// ErrMFAFailed: wrong, expired or replayed code, or a passkey that did not verify.
	ErrMFAFailed = errors.New("auth: second factor not accepted")
	// ErrWrongPassword: Reauthenticate got a wrong account password.
	ErrWrongPassword = errors.New("auth: wrong password")
	// ErrSecondFactorRequired: Reauthenticate needs a second factor because 2FA is on.
	ErrSecondFactorRequired = errors.New("auth: second factor required")
	// ErrReauthRequired: a 2FA change was attempted without a valid reauth token.
	ErrReauthRequired = errors.New("auth: confirm your password first")
	// ErrMFANotEnabled / ErrTOTPExists / ErrNoPendingTOTP describe the state a change found.
	ErrMFANotEnabled = errors.New("auth: two-factor authentication is not on")
	ErrTOTPExists    = errors.New("auth: an authenticator app is already set up")
	ErrNoPendingTOTP = errors.New("auth: no authenticator setup in progress")
	// ErrAdminMFARequired: SettingRequireAdminMFA is on and this administrator has no 2FA.
	ErrAdminMFARequired = errors.New("auth: staff must turn on two-factor authentication")
	// ErrOwnMFAReset: an administrator tried to reset their own 2FA through the admin path.
	ErrOwnMFAReset = errors.New("auth: administrators turn off their own two-factor authentication in settings")
)

// MFAChallenge is the answer to a correct password when 2FA is on (JSON body
// of POST /api/auth/login in that case).
type MFAChallenge struct {
	MFARequired bool   `json:"mfaRequired"` // always true
	Token       string `json:"mfaToken"`
	// Methods the user can use here, preferred first: "passkey" (only if one
	// is registered for this host), "totp", "recovery".
	Methods []string `json:"methods"`
	// PasskeyHosts lists the other hosts the user has passkeys for when none
	// works on this one.
	PasskeyHosts []string `json:"passkeyHosts"`
	// LegacyPasskeyHosts lists the former web hosts (WebAuthnConfig.Related)
	// whose passkeys of this user work here, for the way back to their
	// sign-in (?legacy=1) in a browser that cannot use them here.
	LegacyPasskeyHosts []string `json:"legacyPasskeyHosts"`
	ExpiresIn          int      `json:"expiresIn"` // seconds
}

// MFARequiredError is returned by Login when the password was right and the
// account has 2FA. No session exists yet. User is the account whose password
// was right (for the caller's own bookkeeping, never sent to the client).
type MFARequiredError struct {
	Challenge MFAChallenge
	User      *store.User
}

func (e *MFARequiredError) Error() string { return "auth: second factor required to sign in" }

// MFAPendingTTL is how long the second step of a sign-in may take.
const MFAPendingTTL = mfaPendingTTL

const (
	mfaPendingTTL    = 5 * time.Minute
	ceremonyTTL      = 5 * time.Minute
	reauthTTL        = 5 * time.Minute
	totpPendingTTL   = 15 * time.Minute
	maxTokenFailures = 5
	maxPasskeys      = 20
)

// ---------------------------------------------------------------- limits

// clientAttempt reserves one second-factor attempt for the client address.
func (s *Service) clientAttempt(what, ip string) (undo func(), err error) {
	undo, ok := s.mem.take(what+":"+ClientKey(ip), s.opts.MFAPerClient, s.now())
	if !ok {
		return nil, &RateLimitedError{RetryAfter: s.opts.MFAPerClient.Window}
	}
	return undo, nil
}

// accountChecks are the per-account limits on wrong codes (in memory).
func (s *Service) accountChecks(userID int64) []check {
	id := fmt.Sprint(userID)
	return []check{{"auth:mfa:user:" + id, s.opts.MFAPerAccount, false}, {"auth:mfa:userday:" + id, s.opts.MFAPerAccountDay, false}}
}

// ---------------------------------------------------------------- state

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func mfaEnabled(ctx context.Context, q querier, userID int64) (bool, error) {
	var on bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM auth_totp WHERE user_id = ?1 AND confirmed_at > 0)
		OR EXISTS (SELECT 1 FROM auth_passkeys WHERE user_id = ?1)`, userID).Scan(&on)
	return on, err
}

// MFAEnabled reports whether the user has two-factor authentication on.
func (s *Service) MFAEnabled(ctx context.Context, userID int64) (bool, error) {
	return mfaEnabled(ctx, s.st.Reader(), userID)
}

// MFAStatus describes a user's two-factor setup.
type MFAStatus struct {
	Enabled           bool
	TOTP              bool
	TOTPSince         time.Time
	Passkeys          []*Passkey // on every host
	RecoveryCodesLeft int
}

// MFAStatus returns the user's two-factor setup.
func (s *Service) MFAStatus(ctx context.Context, userID int64) (*MFAStatus, error) {
	q := s.st.Reader()
	st := &MFAStatus{}
	var confirmed int64
	err := q.QueryRowContext(ctx, `SELECT confirmed_at FROM auth_totp WHERE user_id = ? AND confirmed_at > 0`, userID).Scan(&confirmed)
	switch {
	case err == nil:
		st.TOTP, st.TOTPSince = true, time.UnixMilli(confirmed)
	case !errors.Is(err, sql.ErrNoRows):
		return nil, err
	}
	if st.Passkeys, err = listPasskeys(ctx, q, userID, ""); err != nil {
		return nil, err
	}
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM auth_recovery_codes WHERE user_id = ? AND used_at = 0`, userID).
		Scan(&st.RecoveryCodesLeft); err != nil {
		return nil, err
	}
	st.Enabled = st.TOTP || len(st.Passkeys) > 0
	return st, nil
}

// ---------------------------------------------------------------- challenges

type challengeRow struct {
	id        string // sha256 of the token
	kind      string
	userID    int64 // 0 = none (usernameless passkey sign-in)
	epoch     int64
	sessionID string
	rpID      string
	data      string
	failures  int
}

const (
	kindMFA             = "mfa"
	kindPasskeyLogin    = "passkey_login"
	kindPasskeyRegister = "passkey_register"
	kindReauthPasskey   = "reauth_passkey"
	kindReauth          = "reauth"
)

// newChallengeTx stores a row and returns its token. It also removes expired
// rows and keeps at most ten rows of one kind per user.
func (s *Service) newChallengeTx(ctx context.Context, tx *store.Tx, c challengeRow, ttl time.Duration) (string, error) {
	token, err := randomToken(32)
	if err != nil {
		return "", err
	}
	now := s.now()
	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_challenges WHERE expires_at <= ?`, now.UnixMilli()); err != nil {
		return "", err
	}
	var user any
	if c.userID != 0 {
		user = c.userID
		if _, err := tx.ExecContext(ctx, `DELETE FROM auth_challenges WHERE user_id = ?1 AND kind = ?2 AND id NOT IN
			(SELECT id FROM auth_challenges WHERE user_id = ?1 AND kind = ?2 ORDER BY created_at DESC LIMIT 9)`, c.userID, c.kind); err != nil {
			return "", err
		}
	} else {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM auth_challenges WHERE kind = ?`, c.kind).Scan(&n); err != nil {
			return "", err
		}
		if n >= 20000 {
			return "", ErrBusy
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO auth_challenges (id, kind, user_id, auth_epoch, session_id, rp_id, data, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, tokenID(token), c.kind, user, c.epoch, c.sessionID, c.rpID, c.data,
		now.UnixMilli(), now.Add(ttl).UnixMilli())
	return token, err
}

func (s *Service) newChallenge(ctx context.Context, c challengeRow, ttl time.Duration) (token string, err error) {
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		token, err = s.newChallengeTx(ctx, tx, c, ttl)
		return err
	})
	return token, err
}

func validToken(token string) bool { return token != "" && len(token) <= 128 }

const challengeCols = `id, kind, COALESCE(user_id, 0), auth_epoch, session_id, rp_id, data, failures`

func scanChallenge(row *sql.Row) (*challengeRow, error) {
	var c challengeRow
	err := row.Scan(&c.id, &c.kind, &c.userID, &c.epoch, &c.sessionID, &c.rpID, &c.data, &c.failures)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrMFATokenInvalid
	}
	return &c, err
}

// loadChallenge reads an unexpired row without using it.
func (s *Service) loadChallenge(ctx context.Context, kind, token string) (*challengeRow, error) {
	if !validToken(token) {
		return nil, ErrMFATokenInvalid
	}
	return scanChallenge(s.st.Reader().QueryRowContext(ctx, `SELECT `+challengeCols+` FROM auth_challenges
		WHERE id = ? AND kind = ? AND expires_at > ?`, tokenID(token), kind, s.now().UnixMilli()))
}

// takeChallenge reads an unexpired row and, atomically, uses it up: the row
// is deleted, or with keepRow only its WebAuthn ceremony (data) is cleared.
// Either way a ceremony can be answered once.
func (s *Service) takeChallenge(ctx context.Context, kind, token string, keepRow bool) (*challengeRow, error) {
	if !validToken(token) {
		return nil, ErrMFATokenInvalid
	}
	var c *challengeRow
	err := s.st.Write(ctx, func(tx *store.Tx) (err error) {
		c, err = scanChallenge(tx.QueryRowContext(ctx, `SELECT `+challengeCols+` FROM auth_challenges
			WHERE id = ? AND kind = ? AND expires_at > ?`, tokenID(token), kind, s.now().UnixMilli()))
		if err != nil {
			return err
		}
		if keepRow {
			_, err = tx.ExecContext(ctx, `UPDATE auth_challenges SET data = '' WHERE id = ?`, c.id)
		} else {
			_, err = tx.ExecContext(ctx, `DELETE FROM auth_challenges WHERE id = ?`, c.id)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

// deleteChallengeTx uses a row up inside a transaction; it fails with
// ErrMFATokenInvalid if another request already did.
func deleteChallengeTx(ctx context.Context, tx *store.Tx, id string) error {
	res, err := tx.ExecContext(ctx, `DELETE FROM auth_challenges WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrMFATokenInvalid
	}
	return nil
}

// challengeUser returns the user a row was issued for, provided the account
// is still active and its credentials did not change in between.
func (s *Service) challengeUser(ctx context.Context, c *challengeRow) (*store.User, error) {
	u, err := s.st.UserByID(ctx, c.userID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrMFATokenInvalid
	} else if err != nil {
		return nil, err
	}
	if u.Status != store.UserActive || u.AuthEpoch != c.epoch {
		return nil, ErrMFATokenInvalid
	}
	return u, nil
}

// ---------------------------------------------------------------- codes

// normalizeCode strips the spaces and dashes people type and lowercases.
func normalizeCode(s string) string {
	return strings.ToLower(strings.NewReplacer(" ", "", "-", "", "\t", "").Replace(strings.TrimSpace(s)))
}

func isTOTPCode(norm string) bool {
	if len(norm) != totpDigits {
		return false
	}
	for i := 0; i < len(norm); i++ {
		if norm[i] < '0' || norm[i] > '9' {
			return false
		}
	}
	return true
}

// newRecoveryCode returns a random code (80 bits) formatted for humans,
// "abcd-efgh-ijkl-mnop", and the hash to store.
func newRecoveryCode() (plain, hash string, err error) {
	raw := make([]byte, 10)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	s := appPwEncoding.EncodeToString(raw) // 16 chars
	plain = s[0:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:16]
	return plain, hashRecoveryCode(s), nil
}

func hashRecoveryCode(norm string) string {
	sum := sha256.Sum256([]byte("uplancemail-recovery-code:" + norm))
	return hex.EncodeToString(sum[:])
}

// replaceRecoveryCodes deletes the user's codes and creates a fresh set.
func replaceRecoveryCodes(ctx context.Context, tx *store.Tx, userID int64) ([]string, error) {
	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_recovery_codes WHERE user_id = ?`, userID); err != nil {
		return nil, err
	}
	codes := make([]string, 0, RecoveryCodeCount)
	for len(codes) < RecoveryCodeCount {
		plain, hash, err := newRecoveryCode()
		if err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO auth_recovery_codes (user_id, code_hash, created_at) VALUES (?, ?, ?)`,
			userID, hash, tx.Now()); err != nil {
			return nil, err
		}
		codes = append(codes, plain)
	}
	return codes, nil
}

// factorUse is a second factor that verified but is not yet marked as used.
// apply does that inside the transaction that acts on it and fails with
// errFactorUsed when another request was faster (replay).
type factorUse struct {
	method string
	apply  func(ctx context.Context, tx *store.Tx) error
}

var errFactorUsed = errors.New("auth: second factor already used")

// checkCode verifies an authenticator or recovery code. nil, nil means wrong.
func (s *Service) checkCode(ctx context.Context, userID int64, code string) (*factorUse, error) {
	norm := normalizeCode(code)
	q := s.st.Reader()
	if isTOTPCode(norm) {
		var secret string
		var last int64
		err := q.QueryRowContext(ctx, `SELECT secret, last_step FROM auth_totp WHERE user_id = ? AND confirmed_at > 0`, userID).Scan(&secret, &last)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		} else if err != nil {
			return nil, err
		}
		step, ok := totpStep(secret, norm, s.now())
		if !ok || step <= last { // wrong, or a code that was accepted before
			return nil, nil
		}
		return &factorUse{method: MethodTOTP, apply: func(ctx context.Context, tx *store.Tx) error {
			res, err := tx.ExecContext(ctx, `UPDATE auth_totp SET last_step = ? WHERE user_id = ? AND confirmed_at > 0 AND secret = ? AND last_step < ?`,
				step, userID, secret, step)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return errFactorUsed
			}
			return nil
		}}, nil
	}
	if len(norm) != 16 {
		return nil, nil
	}
	want := []byte(hashRecoveryCode(norm))
	rows, err := q.QueryContext(ctx, `SELECT id, code_hash FROM auth_recovery_codes WHERE user_id = ? AND used_at = 0`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var match int64
	for rows.Next() { // compare against every code: no early exit
		var id int64
		var hash string
		if err := rows.Scan(&id, &hash); err != nil {
			return nil, err
		}
		if subtle.ConstantTimeCompare([]byte(hash), want) == 1 {
			match = id
		}
	}
	if err := rows.Err(); err != nil || match == 0 {
		return nil, err
	}
	return &factorUse{method: MethodRecovery, apply: func(ctx context.Context, tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE auth_recovery_codes SET used_at = ? WHERE id = ? AND user_id = ? AND used_at = 0`,
			tx.Now(), match, userID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return errFactorUsed
		}
		var left int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM auth_recovery_codes WHERE user_id = ? AND used_at = 0`, userID).Scan(&left); err != nil {
			return err
		}
		if err := tx.Audit(ctx, store.AuditEntry{UserID: userID, Actor: "web", Action: "auth.2fa.recovery_code_used",
			Detail: map[string]any{"left": left}}); err != nil {
			return err
		}
		tx.Emit(events.Event{Type: EventMFAChanged, UserID: userID, Data: MFAChange{Change: "recovery_code_used", Enabled: true}})
		return nil
	}}, nil
}

// ---------------------------------------------------------------- sign-in, second step

// startMFA issues the pending-login token after a correct password.
func (s *Service) startMFA(ctx context.Context, u *store.User, c Client) (*MFAChallenge, error) {
	st, err := s.MFAStatus(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	ch := &MFAChallenge{MFARequired: true, Methods: []string{}, PasskeyHosts: []string{}, LegacyPasskeyHosts: []string{},
		ExpiresIn: int(mfaPendingTTL.Seconds())}
	here := false
	own := s.rpIDFor(c.Host)
	for _, pk := range st.Passkeys {
		if s.PasskeyUsableOn(c.Host, pk.RPID) { // this host's own, or a related one (passkey.go)
			here = true
			if pk.RPID != own && !slices.Contains(ch.LegacyPasskeyHosts, pk.RPID) {
				ch.LegacyPasskeyHosts = append(ch.LegacyPasskeyHosts, pk.RPID)
			}
		}
	}

	if here {
		ch.Methods = append(ch.Methods, MethodPasskey)
	} else {
		seen := map[string]bool{}
		for _, pk := range st.Passkeys {
			if !seen[pk.RPID] {
				seen[pk.RPID] = true
				ch.PasskeyHosts = append(ch.PasskeyHosts, pk.RPID)
			}
		}
	}
	if st.TOTP {
		ch.Methods = append(ch.Methods, MethodTOTP)
	}
	if st.RecoveryCodesLeft > 0 {
		ch.Methods = append(ch.Methods, MethodRecovery)
	}
	if ch.Token, err = s.newChallenge(ctx, challengeRow{kind: kindMFA, userID: u.ID, epoch: u.AuthEpoch}, mfaPendingTTL); err != nil {
		return nil, err
	}
	return ch, nil
}

// pendingMFA resolves a pending-login token to its row and user.
func (s *Service) pendingMFA(ctx context.Context, token string) (*challengeRow, *store.User, error) {
	ch, err := s.loadChallenge(ctx, kindMFA, token)
	if err != nil {
		return nil, nil, err
	}
	u, err := s.challengeUser(ctx, ch)
	if err != nil {
		return nil, nil, err
	}
	return ch, u, nil
}

// mfaFailed records a wrong second factor against the pending-login token
// (which dies after maxTokenFailures) and in the audit log.
func (s *Service) mfaFailed(ctx context.Context, ch *challengeRow, u *store.User, c Client, method string) error {
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE auth_challenges SET failures = failures + 1 WHERE id = ?`, ch.id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM auth_challenges WHERE id = ? AND failures >= ?`, ch.id, maxTokenFailures)
		return err
	})
	if err != nil {
		s.log.Warn("2fa bookkeeping failed", "err", err)
	}
	s.audit(ctx, store.AuditEntry{UserID: u.ID, Actor: "web", Action: "auth.2fa.failed", Detail: map[string]any{"method": method}})
	s.emitLogin(LoginEvent{UserID: u.ID, Login: u.Email, Protocol: "web", UserAgent: c.UserAgent, Reason: "second_factor_failed"})
	return ErrMFAFailed
}

// finishWebLogin opens the session after the last factor was accepted.
func (s *Service) finishWebLogin(ctx context.Context, u *store.User, c Client, method string) (string, *store.Session, *store.User, error) {
	token, sess, err := s.openSession(ctx, u, c)
	if err != nil {
		return "", nil, nil, err
	}
	s.audit(ctx, store.AuditEntry{UserID: u.ID, Actor: "web", Action: "auth.login", Detail: map[string]any{"method": method}})
	s.emitLogin(LoginEvent{UserID: u.ID, Login: u.Email, Protocol: "web", UserAgent: c.UserAgent, Success: true, Method: method})
	return token, sess, u, nil
}

// CompleteMFA is the second step of a web sign-in with a code from the
// authenticator app or a recovery code. On success the pending-login token
// is used up and a session is opened (token is the cookie value, as in
// Login). Errors: ErrMFATokenInvalid, ErrMFAFailed, *RateLimitedError.
func (s *Service) CompleteMFA(ctx context.Context, mfaToken, code string, c Client) (token string, sess *store.Session, u *store.User, err error) {
	undo, err := s.clientAttempt("mfa", c.IP)
	if err != nil {
		return "", nil, nil, err
	}
	ch, u, err := s.pendingMFA(ctx, mfaToken)
	if err != nil {
		return "", nil, nil, err
	}
	ids, err := s.reserve(ctx, s.accountChecks(u.ID)...)
	if err != nil {
		var rl *RateLimitedError
		if errors.As(err, &rl) {
			s.emitLogin(LoginEvent{UserID: u.ID, Login: u.Email, Protocol: "web", UserAgent: c.UserAgent, Reason: "rate_limited"})
		} else {
			undo()
		}
		return "", nil, nil, err
	}
	use, err := s.checkCode(ctx, u.ID, code)
	if err != nil {
		undo()
		s.release(ids)
		return "", nil, nil, err
	}
	if use == nil {
		return "", nil, nil, s.mfaFailed(ctx, ch, u, c, "code")
	}
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		if err := deleteChallengeTx(ctx, tx, ch.id); err != nil {
			return err
		}
		return use.apply(ctx, tx)
	})
	switch {
	case errors.Is(err, errFactorUsed):
		return "", nil, nil, s.mfaFailed(ctx, ch, u, c, "code")
	case err != nil:
		undo()
		s.release(ids)
		return "", nil, nil, err
	}
	undo()
	s.release(ids)
	method := "password+totp"
	if use.method == MethodRecovery {
		method = "password+recovery_code"
	}
	return s.finishWebLogin(ctx, u, c, method)
}

// ---------------------------------------------------------------- confirming changes

// Reauth is what the user presents to confirm a change to their 2FA setup.
type Reauth struct {
	Password string
	AuthKey  []byte // instead of Password on a v2 account
	// While 2FA is on, one of: a code from the authenticator app or a recovery
	// code, or a passkey assertion for a BeginReauthPasskey ceremony.
	Code         string
	PasskeyToken string
	Credential   []byte
}

// Reauthenticate verifies the account password and, while 2FA is on, a second
// factor, and returns a reauth token that authorizes one change to the 2FA
// setup from this web session within the next 5 minutes. Errors:
// ErrWrongPassword, ErrSecondFactorRequired, ErrMFAFailed, *RateLimitedError.
func (s *Service) Reauthenticate(ctx context.Context, u *store.User, sess *store.Session, in Reauth, c Client) (token string, err error) {
	ids, err := s.reserve(ctx, check{"auth:reauth:" + fmt.Sprint(u.ID), s.opts.Reauth, false})
	if err != nil {
		return "", err
	}
	ok, err := VerifyCredential(ctx, u, in.Password, in.AuthKey)
	if err != nil {
		s.release(ids)
		return "", err
	}
	if !ok {
		s.audit(ctx, store.AuditEntry{UserID: u.ID, Actor: "web", Action: "auth.2fa.reauth_failed", Detail: map[string]any{"factor": "password"}})
		return "", ErrWrongPassword
	}
	on, err := s.MFAEnabled(ctx, u.ID)
	if err != nil {
		s.release(ids)
		return "", err
	}
	var use *factorUse
	if on {
		switch {
		case strings.TrimSpace(in.Code) != "":
			more, err := s.reserve(ctx, s.accountChecks(u.ID)...)
			if err != nil {
				s.release(ids)
				return "", err
			}
			if use, err = s.checkCode(ctx, u.ID, in.Code); err != nil {
				s.release(append(ids, more...))
				return "", err
			}
			if use != nil {
				ids = append(ids, more...) // released with the rest on success
			} else {
				s.release(ids) // the password was right; the code failure stays counted
			}
		case in.PasskeyToken != "":
			if use, err = s.reauthPasskey(ctx, u, sess, in, c); err != nil {
				s.release(ids)
				return "", err
			}
			if use == nil {
				s.release(ids)
			}
		default:
			s.release(ids)
			return "", ErrSecondFactorRequired
		}
		if use == nil {
			s.audit(ctx, store.AuditEntry{UserID: u.ID, Actor: "web", Action: "auth.2fa.reauth_failed", Detail: map[string]any{"factor": "second"}})
			return "", ErrMFAFailed
		}
	}
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		if use != nil {
			if err := use.apply(ctx, tx); err != nil {
				return err
			}
		}
		var epoch int64
		if err := tx.QueryRowContext(ctx, `SELECT auth_epoch FROM users WHERE id = ?`, u.ID).Scan(&epoch); err != nil {
			return err
		}
		token, err = s.newChallengeTx(ctx, tx, challengeRow{kind: kindReauth, userID: u.ID, epoch: epoch, sessionID: sess.ID}, reauthTTL)
		return err
	})
	if errors.Is(err, errFactorUsed) {
		return "", ErrMFAFailed
	}
	s.release(ids)
	return token, err
}

// Confirm verifies the password and, while 2FA is on, a second factor, like
// Reauthenticate, for one change outside the 2FA setup that a stolen session
// alone must not be able to make (adding a forwarding target). Nothing is
// left behind to spend later. Errors as Reauthenticate.
func (s *Service) Confirm(ctx context.Context, u *store.User, sess *store.Session, in Reauth, c Client) error {
	token, err := s.Reauthenticate(ctx, u, sess, in, c)
	if err != nil {
		return err
	}
	return s.st.Write(ctx, func(tx *store.Tx) error { return s.useReauth(ctx, tx, u, sess, token) })
}

// useReauth spends a reauth token inside the transaction of the change it
// pays for: it must belong to this user and web session, be unexpired and
// predate no credential change.
func (s *Service) useReauth(ctx context.Context, tx *store.Tx, u *store.User, sess *store.Session, token string) error {
	if !validToken(token) || sess == nil {
		return ErrReauthRequired
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM auth_challenges WHERE id = ? AND kind = ? AND user_id = ? AND session_id = ?
		AND expires_at > ? AND auth_epoch = (SELECT auth_epoch FROM users WHERE id = ?)`,
		tokenID(token), kindReauth, u.ID, sess.ID, s.now().UnixMilli(), u.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrReauthRequired
	}
	return nil
}

// ---------------------------------------------------------------- changes

// mfaChange describes one change for recordChange.
type mfaChange struct {
	userID      int64  // whose setup changed
	actorID     int64  // who did it (the user, or an administrator)
	action      string // audit action
	change      string // MFAChange.Change
	target      string
	revoke      bool   // bump the auth epoch and end web sessions
	keepSession string // ... except this one
	detail      map[string]any
}

// recordChange finishes a change inside its transaction: recovery codes go
// when 2FA is off, sessions end where asked, and the change is audited and
// announced to the user.
func (s *Service) recordChange(ctx context.Context, tx *store.Tx, c mfaChange) error {
	on, err := mfaEnabled(ctx, tx, c.userID)
	if err != nil {
		return err
	}
	if !on {
		if _, err := tx.ExecContext(ctx, `DELETE FROM auth_recovery_codes WHERE user_id = ?`, c.userID); err != nil {
			return err
		}
		// An unconfirmed authenticator setup must not survive turning 2FA off.
		if _, err := tx.ExecContext(ctx, `DELETE FROM auth_totp WHERE user_id = ?`, c.userID); err != nil {
			return err
		}
	}
	if c.revoke {
		if err := tx.BumpAuthEpoch(ctx, c.userID); err != nil {
			return err
		}
		if err := tx.DeleteUserSessions(ctx, c.userID, c.keepSession); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM auth_challenges WHERE user_id = ?`, c.userID); err != nil {
			return err
		}
	}
	detail := map[string]any{"enabled": on}
	for k, v := range c.detail {
		detail[k] = v
	}
	actor := "web"
	if c.actorID == 0 {
		actor = "cli" // AdminResetMFA from "uplancemail user 2fa-reset": no signed-in actor
	}
	if err := tx.Audit(ctx, store.AuditEntry{UserID: c.actorID, Actor: actor, Action: c.action, Target: c.target, Detail: detail}); err != nil {
		return err
	}
	tx.Emit(events.Event{Type: EventMFAChanged, UserID: c.userID, Data: MFAChange{Change: c.change, Enabled: on}})
	return nil
}

// DisableMFA turns two-factor authentication off: the authenticator app,
// every passkey and the recovery codes are removed. The reauth token must
// have been issued with a second factor, which Reauthenticate guarantees
// while 2FA is on (turning it on voids older tokens).
func (s *Service) DisableMFA(ctx context.Context, u *store.User, sess *store.Session, reauth string) error {
	return s.st.Write(ctx, func(tx *store.Tx) error {
		if err := s.useReauth(ctx, tx, u, sess, reauth); err != nil {
			return err
		}
		on, err := mfaEnabled(ctx, tx, u.ID)
		if err != nil {
			return err
		}
		if !on {
			return ErrMFANotEnabled
		}
		for _, q := range []string{`DELETE FROM auth_totp WHERE user_id = ?`, `DELETE FROM auth_passkeys WHERE user_id = ?`} {
			if _, err := tx.ExecContext(ctx, q, u.ID); err != nil {
				return err
			}
		}
		return s.recordChange(ctx, tx, mfaChange{userID: u.ID, actorID: u.ID, action: "auth.2fa.disabled", change: "disabled",
			revoke: true, keepSession: sess.ID})
	})
}

// RegenerateRecoveryCodes replaces the user's recovery codes; the old ones
// stop working. The plain codes are returned once and never again.
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, u *store.User, sess *store.Session, reauth string) (codes []string, err error) {
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		if err := s.useReauth(ctx, tx, u, sess, reauth); err != nil {
			return err
		}
		on, err := mfaEnabled(ctx, tx, u.ID)
		if err != nil {
			return err
		}
		if !on {
			return ErrMFANotEnabled
		}
		if codes, err = replaceRecoveryCodes(ctx, tx, u.ID); err != nil {
			return err
		}
		return s.recordChange(ctx, tx, mfaChange{userID: u.ID, actorID: u.ID, action: "auth.2fa.recovery_codes_regenerated",
			change: "recovery_codes_regenerated"})
	})
	return codes, err
}

// ---------------------------------------------------------------- administrators

// AdminResetMFA removes a user's whole two-factor setup (lost phone and no
// recovery codes), ends all their sessions and bumps their auth epoch. The
// password is untouched. changed is false when there was nothing to remove.
func (s *Service) AdminResetMFA(ctx context.Context, admin *store.User, userID int64) (changed bool, err error) {
	if admin.ID == userID {
		return false, ErrOwnMFAReset
	}
	target, err := s.st.UserByID(ctx, userID)
	if err != nil {
		return false, err
	}
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		if changed, err = mfaEnabled(ctx, tx, userID); err != nil {
			return err
		}
		for _, q := range []string{`DELETE FROM auth_totp WHERE user_id = ?`, `DELETE FROM auth_passkeys WHERE user_id = ?`} {
			if _, err := tx.ExecContext(ctx, q, userID); err != nil {
				return err
			}
		}
		return s.recordChange(ctx, tx, mfaChange{userID: userID, actorID: admin.ID, action: "admin.user.2fa_reset", change: "admin_reset",
			target: target.Email, revoke: true, detail: map[string]any{"userId": userID, "had2fa": changed}})
	})
	return changed, err
}

// RequireAdminMFA reports whether SettingRequireAdminMFA is on.
func (s *Service) RequireAdminMFA(ctx context.Context) (bool, error) {
	v, ok, err := s.st.GetSetting(ctx, SettingRequireAdminMFA)
	if err != nil {
		return false, err
	}
	// Only an explicit "0" turns it off (StaffAccessSQL says the same).
	return !ok || strings.TrimSpace(v) != "0", nil
}

// SetRequireAdminMFA switches SettingRequireAdminMFA. Turning it on needs an
// administrator who has 2FA, so the switch cannot lock out its own user.
func (s *Service) SetRequireAdminMFA(ctx context.Context, admin *store.User, on bool) error {
	v := "0"
	if on {
		ok, err := s.MFAEnabled(ctx, admin.ID)
		if err != nil {
			return err
		}
		if !ok {
			return ErrAdminMFARequired
		}
		v = "1"
	}
	if err := s.st.SetSetting(ctx, SettingRequireAdminMFA, v); err != nil {
		return err
	}
	s.audit(ctx, store.AuditEntry{UserID: admin.ID, Actor: "web", Action: "admin.settings.require_2fa_admins", Detail: map[string]any{"enabled": on}})
	return nil
}

// AdminAccess is checked by the HTTP layer before every admin route: with
// SettingRequireAdminMFA on, an administrator without 2FA gets
// ErrAdminMFARequired until they enroll (the enrollment routes are ordinary
// user routes and stay reachable).
func (s *Service) AdminAccess(ctx context.Context, u *store.User) error {
	on, err := s.RequireAdminMFA(ctx)
	if err != nil || !on {
		return err
	}
	ok, err := s.MFAEnabled(ctx, u.ID)
	if err != nil {
		return err
	}
	if !ok {
		return ErrAdminMFARequired
	}
	return nil
}
