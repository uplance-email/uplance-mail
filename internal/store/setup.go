package store

// The setup link of an account made by someone else (docs/E2EE.md, "Account
// creation"): an administrator, a domain owner or the CLI makes the account
// without a credential (CreateUserParams.PendingSetup) and hands the link to
// the person it is for, who chooses the password in the browser. The server
// never sees it: the browser derives the v2 credential as at sign-up.
//
// The token is a single-use row of internal/accounts' accounts_tokens (kind
// SetupTokenKind, data = the issuer's user id, 0 for the CLI), stored as
// sha256 like that module's other links; this
// file makes it, because the admin panel, the domain owner's page and the
// CLI all do, and the accounts module (POST /api/auth/setup) uses it.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"
)

const (
	// SetupTokenKind is the accounts_tokens kind of a setup link.
	SetupTokenKind = "setup"
	// SetupTokenTTL is how long a setup link works.
	SetupTokenTTL = 7 * 24 * time.Hour
)

// ErrSetupDone: the account already has a credential (its own password, one
// someone else set, or a v1 password hash), so a setup link is refused.
var ErrSetupDone = errors.New("store: account already has a password")

// pendingSetup is the SQL condition of User.SetupPending.
const pendingSetup = `auth_version >= 2 AND (auth_verifier IS NULL OR length(auth_verifier) = 0) AND password_hash = ''`

// SetupPath is the web app's path of a setup link. The token is the URL
// fragment: browsers never send it, so it reaches no server, proxy or log;
// the page reads it and takes it out of the address bar.
func SetupPath(token string) string { return "/setup#" + token }

// SetupLink is a new setup link: the token (shown once), and whether it
// replaced an unused one and who had issued that (its user id, 0 for the
// CLI), for the audit log.
type SetupLink struct {
	Token          string
	Replaced       bool
	PreviousIssuer int64
}

// SetupTokenHash is how a setup token is stored (internal/accounts stores
// every link token this way).
func SetupTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// NewSetupToken makes a setup link token for an account waiting for its
// setup; issuerID is who asks for it (a user id, 0 for the CLI), kept with
// the token. The plain value is returned once, never stored. Earlier unused
// setup tokens of the account stop working (Replaced, PreviousIssuer).
// ErrSetupDone when the account already has a credential, ErrNotFound when
// there is none.
func (s *Store) NewSetupToken(ctx context.Context, userID, issuerID int64) (*SetupLink, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	link := &SetupLink{Token: base64.RawURLEncoding.EncodeToString(b[:])}
	err := s.Write(ctx, func(tx *Tx) error {
		if ok, err := hasTable(ctx, tx, "accounts_tokens"); err != nil {
			return err
		} else if !ok {
			return errors.New("store: setup links need the accounts module")
		}
		if err := tx.checkSetupPending(ctx, userID); err != nil {
			return err
		}
		now := tx.Now()
		var prev string
		err := tx.QueryRowContext(ctx, `SELECT data FROM accounts_tokens WHERE user_id = ? AND kind = ? AND used_at = 0 AND expires_at > ?
			ORDER BY created_at DESC LIMIT 1`, userID, SetupTokenKind, now).Scan(&prev)
		switch {
		case err == nil:
			link.Replaced = true
			link.PreviousIssuer, _ = strconv.ParseInt(prev, 10, 64)
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM accounts_tokens WHERE user_id = ? AND kind = ? AND used_at = 0`,
			userID, SetupTokenKind); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO accounts_tokens (id, kind, user_id, data, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)`,
			SetupTokenHash(link.Token), SetupTokenKind, userID, strconv.FormatInt(issuerID, 10), now, now+SetupTokenTTL.Milliseconds())
		return err
	})
	if err != nil {
		return nil, err
	}
	return link, nil
}

// checkSetupPending answers nil for an account waiting for its setup,
// ErrSetupDone for one with a credential, ErrNotFound for none.
func (tx *Tx) checkSetupPending(ctx context.Context, userID int64) error {
	var pending bool
	err := tx.QueryRowContext(ctx, `SELECT `+pendingSetup+` FROM users WHERE id = ?`, userID).Scan(&pending)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	if !pending {
		return ErrSetupDone
	}
	return nil
}

// TakeSetup is the check of a first password someone else sets
// (keyring.Service.SetInitialByOther), in the transaction that writes it:
// ErrSetupDone unless the account still waits for its setup, and its setup
// links stop working. SQLite runs one write transaction at a time, so a
// CompleteSetup either came first (ErrSetupDone here) or finds the account
// set up (ErrSetupDone there).
func (tx *Tx) TakeSetup(ctx context.Context, userID int64) error {
	if err := tx.checkSetupPending(ctx, userID); err != nil {
		return err
	}
	if ok, err := hasTable(ctx, tx, "accounts_tokens"); err != nil || !ok {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM accounts_tokens WHERE user_id = ? AND kind = ? AND used_at = 0`, userID, SetupTokenKind)
	return err
}

// CompleteSetup gives an account waiting for its setup the browser's v2
// credential (salt, KDF, sha256(auth key)), only while it still has none:
// ErrSetupDone otherwise (a password someone else set meanwhile is never
// overwritten by an older link). Its other setup links go.
func (tx *Tx) CompleteSetup(ctx context.Context, userID int64, salt []byte, kdf string, verifier []byte) error {
	if len(salt) < 16 || len(verifier) != 32 {
		return fmt.Errorf("%w: auth credential", ErrInvalid)
	}
	res, err := tx.ExecContext(ctx, `UPDATE users SET auth_version = 2, auth_salt = ?, auth_kdf = ?, auth_verifier = ?,
		auth_epoch = auth_epoch + 1, updated_at = ? WHERE id = ? AND `+pendingSetup, salt, kdf, verifier, tx.Now(), userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if err := tx.checkSetupPending(ctx, userID); err != nil {
			return err
		}
		return ErrSetupDone
	}
	if ok, err := hasTable(ctx, tx, "accounts_tokens"); err != nil || !ok {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM accounts_tokens WHERE user_id = ? AND kind = ? AND used_at = 0`, userID, SetupTokenKind)
	return err
}
