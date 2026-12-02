package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// ---------------------------------------------------------------- sessions

// Session is a web login. ID is the SHA-256 (hex) of the cookie token; the
// token itself only ever exists in the user's cookie jar. The client's IP
// address is deliberately not part of it: no IP address is ever stored.
type Session struct {
	ID         string
	UserID     int64
	CSRFToken  string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastSeenAt time.Time
	UserAgent  string
}

func (s *Store) CreateSession(ctx context.Context, sess *Session) error {
	return s.Write(ctx, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO sessions (id, user_id, csrf_token, created_at, expires_at, last_seen_at, user_agent)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, sess.ID, sess.UserID, sess.CSRFToken, timeMS(sess.CreatedAt),
			timeMS(sess.ExpiresAt), timeMS(sess.LastSeenAt), sess.UserAgent)
		return err
	})
}

// SessionByID returns an unexpired session.
func (s *Store) SessionByID(ctx context.Context, id string) (*Session, error) {
	var x Session
	var created, expires, seen int64
	err := s.r.QueryRowContext(ctx, `SELECT id, user_id, csrf_token, created_at, expires_at, last_seen_at, user_agent
		FROM sessions WHERE id = ? AND expires_at > ?`, id, s.now().UnixMilli()).
		Scan(&x.ID, &x.UserID, &x.CSRFToken, &created, &expires, &seen, &x.UserAgent)
	if err != nil {
		return nil, notFound(err)
	}
	x.CreatedAt, x.ExpiresAt, x.LastSeenAt = msTime(created), msTime(expires), msTime(seen)
	return &x, nil
}

// TouchSession slides the expiry forward.
func (s *Store) TouchSession(ctx context.Context, id string, expiresAt time.Time) error {
	return s.execOne(ctx, `UPDATE sessions SET last_seen_at = ?, expires_at = ? WHERE id = ?`,
		s.now().UnixMilli(), timeMS(expiresAt), id)
}

func (s *Store) DeleteSession(ctx context.Context, id string) error {
	return s.Write(ctx, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, id)
		return err
	})
}

// DeleteUserSessions logs a user out everywhere (e.g. after a password
// change), optionally keeping one session.
func (s *Store) DeleteUserSessions(ctx context.Context, userID int64, exceptID string) error {
	return s.Write(ctx, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND id <> ?`, userID, exceptID)
		return err
	})
}

// ---------------------------------------------------------------- app passwords

// App password scopes: the protocols an app password signs in to. The names
// are the protocol names auth.Service.AuthenticateProtocol takes.
const (
	ScopeIMAP = "imap" // read mail
	ScopeSMTP = "smtp" // send mail
	ScopeDAV  = "dav"  // calendars and contacts (CalDAV, CardDAV)
)

// AppScopes lists every scope, in the order they are stored and shown.
var AppScopes = []string{ScopeIMAP, ScopeSMTP, ScopeDAV}

// NormalizeAppScopes checks a set of scopes and returns it in AppScopes
// order without repeats. An empty set or an unknown name is ErrInvalid.
func NormalizeAppScopes(in []string) ([]string, error) {
	want := make(map[string]bool, len(in))
	for _, sc := range in {
		if !slices.Contains(AppScopes, sc) {
			return nil, fmt.Errorf("%w: app password scope %q", ErrInvalid, sc)
		}
		want[sc] = true
	}
	var out []string
	for _, sc := range AppScopes {
		if want[sc] {
			out = append(out, sc)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: app password needs a scope", ErrInvalid)
	}
	return out, nil
}

// AppPassword is a per-client credential for IMAP, SMTP and DAV.
type AppPassword struct {
	ID         int64
	UserID     int64
	Name       string
	SecretHash string   // hex(sha256(secret))
	Scopes     []string // AppScopes order; what it signs in to
	CreatedAt  time.Time
	LastUsedAt time.Time // when, never where from
}

// Allows reports whether the app password signs in to protocol proto
// ("imap", "smtp", "dav").
func (ap *AppPassword) Allows(proto string) bool { return slices.Contains(ap.Scopes, proto) }

// parseScopes reads the stored form. Anything unknown is dropped, so a
// damaged row grants less, never more.
func parseScopes(s string) []string {
	var out []string
	for _, sc := range AppScopes {
		if slices.Contains(strings.Fields(s), sc) {
			out = append(out, sc)
		}
	}
	return out
}

// CreateAppPassword stores a new app password with the given scopes
// (NormalizeAppScopes); none given means all of them.
func (s *Store) CreateAppPassword(ctx context.Context, userID int64, name, secretHash string, scopes ...string) (*AppPassword, error) {
	if len(scopes) == 0 {
		scopes = AppScopes
	}
	scopes, err := NormalizeAppScopes(scopes)
	if err != nil {
		return nil, err
	}
	ap := &AppPassword{UserID: userID, Name: name, SecretHash: secretHash, Scopes: scopes}
	err = s.Write(ctx, func(tx *Tx) error {
		now := tx.Now()
		res, err := tx.ExecContext(ctx, `INSERT INTO app_passwords (user_id, name, secret_hash, scopes, created_at) VALUES (?, ?, ?, ?, ?)`,
			userID, name, secretHash, strings.Join(scopes, " "), now)
		if err != nil {
			return err
		}
		ap.ID, _ = res.LastInsertId()
		ap.CreatedAt = msTime(now)
		return nil
	})
	return ap, err
}

func (s *Store) ListAppPasswords(ctx context.Context, userID int64) ([]*AppPassword, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT id, user_id, name, secret_hash, scopes, created_at, last_used_at
		FROM app_passwords WHERE user_id = ? ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AppPassword
	for rows.Next() {
		var ap AppPassword
		var created, used int64
		var scopes string
		if err := rows.Scan(&ap.ID, &ap.UserID, &ap.Name, &ap.SecretHash, &scopes, &created, &used); err != nil {
			return nil, err
		}
		ap.Scopes = parseScopes(scopes)
		ap.CreatedAt, ap.LastUsedAt = msTime(created), msTime(used)
		out = append(out, &ap)
	}
	return out, rows.Err()
}

// AppPasswordByHash looks a credential up by its secret hash for one user.
func (s *Store) AppPasswordByHash(ctx context.Context, userID int64, secretHash string) (*AppPassword, error) {
	var ap AppPassword
	var created, used int64
	var scopes string
	err := s.r.QueryRowContext(ctx, `SELECT id, user_id, name, secret_hash, scopes, created_at, last_used_at
		FROM app_passwords WHERE user_id = ? AND secret_hash = ?`, userID, secretHash).
		Scan(&ap.ID, &ap.UserID, &ap.Name, &ap.SecretHash, &scopes, &created, &used)
	if err != nil {
		return nil, notFound(err)
	}
	ap.Scopes = parseScopes(scopes)
	ap.CreatedAt, ap.LastUsedAt = msTime(created), msTime(used)
	return &ap, nil
}

// TouchAppPassword records when an app password was last used.
func (s *Store) TouchAppPassword(ctx context.Context, id int64) error {
	return s.execOne(ctx, `UPDATE app_passwords SET last_used_at = ? WHERE id = ?`, s.now().UnixMilli(), id)
}

// DeleteAppPassword revokes one app password and bumps the user's auth epoch,
// so IMAP sessions opened with it (or any other credential) end.
func (s *Store) DeleteAppPassword(ctx context.Context, userID, id int64) error {
	return s.Write(ctx, func(tx *Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM app_passwords WHERE id = ? AND user_id = ?`, id, userID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		_, err = tx.ExecContext(ctx, `UPDATE users SET auth_epoch = auth_epoch + 1 WHERE id = ?`, userID)
		return err
	})
}

// DeleteAppPasswords deletes every app password of the user; their key
// slots go with them (trigger app_passwords_ad_slot). It does not bump the
// auth epoch: the caller does, in the same transaction, so that mail apps
// signed in with one end too (a password change bumps it anyway).
func (tx *Tx) DeleteAppPasswords(ctx context.Context, userID int64) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM app_passwords WHERE user_id = ?`, userID)
	return err
}

// RevokeAllCredentials is the account-recovery reset: it deletes every app
// password and web session of the user and bumps the auth epoch. The
// password itself is set separately (auth also forgets the remembered login
// clients, which it keeps in memory); Tx.RevokeAllCredentials does it in the
// transaction that sets it.
func (s *Store) RevokeAllCredentials(ctx context.Context, userID int64) error {
	return s.Write(ctx, func(tx *Tx) error { return tx.RevokeAllCredentials(ctx, userID) })
}

// RevokeAllCredentials is Store.RevokeAllCredentials inside tx.
func (tx *Tx) RevokeAllCredentials(ctx context.Context, userID int64) error {
	if err := tx.DeleteAppPasswords(ctx, userID); err != nil {
		return err
	}
	for _, q := range []string{
		`DELETE FROM sessions WHERE user_id = ?`,
		`UPDATE users SET auth_epoch = auth_epoch + 1 WHERE id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, q, userID); err != nil {
			return err
		}
	}
	return nil
}

// ---------------------------------------------------------------- rate-limit events

// Rate-limit buckets are named "<owner>:<what>:<who>", e.g. "outbound:user:17".
// Events older than 48 hours are pruned, so windows can be at most that long.
// These buckets are persistent: never name one after an IP address or after
// anything a client typed (login names, account numbers). Limits per client
// and on login attempts live in memory (auth.Service.Allow/Hit).

// RecordRateEvent appends one event to a bucket.
func (s *Store) RecordRateEvent(ctx context.Context, bucket string) error {
	return s.Write(ctx, func(tx *Tx) error { return tx.RecordRateEvents(ctx, bucket, 1) })
}

// RecordRateEvents appends n events to a bucket inside a transaction (e.g.
// one per recipient of a message that is being queued).
func (tx *Tx) RecordRateEvents(ctx context.Context, bucket string, n int) error {
	now := tx.Now()
	for i := 0; i < n; i++ {
		if _, err := tx.ExecContext(ctx, `INSERT INTO rate_limit_events (bucket, at) VALUES (?, ?)`, bucket, now); err != nil {
			return err
		}
	}
	return nil
}

// AddRateEvent appends one event and returns its id, so that it can be taken
// back with DeleteRateEvents (e.g. a login attempt that turned out valid).
func (tx *Tx) AddRateEvent(ctx context.Context, bucket string) (int64, error) {
	res, err := tx.ExecContext(ctx, `INSERT INTO rate_limit_events (bucket, at) VALUES (?, ?)`, bucket, tx.Now())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// LastRateEvent returns the time of a bucket's newest event (zero if empty).
func (tx *Tx) LastRateEvent(ctx context.Context, bucket string) (time.Time, error) {
	var at sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT max(at) FROM rate_limit_events WHERE bucket = ?`, bucket).Scan(&at)
	if err != nil || !at.Valid {
		return time.Time{}, err
	}
	return msTime(at.Int64), nil
}

// DeleteRateEvents removes events by the ids AddRateEvent returned.
func (s *Store) DeleteRateEvents(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	return s.Write(ctx, func(tx *Tx) error {
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, `DELETE FROM rate_limit_events WHERE rowid = ?`, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// CountRateEvents is Store.CountRateEvents inside a transaction, for
// check-then-record sequences that must be atomic.
func (tx *Tx) CountRateEvents(ctx context.Context, bucket string, since time.Time) (int, error) {
	var n int
	err := tx.QueryRowContext(ctx, `SELECT count(*) FROM rate_limit_events WHERE bucket = ? AND at > ?`,
		bucket, since.UnixMilli()).Scan(&n)
	return n, err
}

// CountRateEvents counts a bucket's events newer than since.
func (s *Store) CountRateEvents(ctx context.Context, bucket string, since time.Time) (int, error) {
	var n int
	err := s.r.QueryRowContext(ctx, `SELECT count(*) FROM rate_limit_events WHERE bucket = ? AND at > ?`,
		bucket, since.UnixMilli()).Scan(&n)
	return n, err
}

// ClearRateEvents empties a bucket (e.g. after a successful login).
func (s *Store) ClearRateEvents(ctx context.Context, bucket string) error {
	return s.Write(ctx, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM rate_limit_events WHERE bucket = ?`, bucket)
		return err
	})
}

// AuditRetention is how long audit_log entries are kept (the privacy policy
// in web/src/features/legal states it).
const AuditRetention = 365 * 24 * time.Hour

// Prune deletes expired sessions, old rate-limit events / tombstones and
// audit entries older than AuditRetention. Called periodically by the app.
func (s *Store) Prune(ctx context.Context) error {
	return s.Write(ctx, func(tx *Tx) error {
		now := s.now()
		if _, err := tx.ExecContext(ctx, `DELETE FROM audit_log WHERE at < ?`, now.Add(-AuditRetention).UnixMilli()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, now.UnixMilli()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM rate_limit_events WHERE at < ?`, now.Add(-48*time.Hour).UnixMilli()); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM expunged WHERE expunged_at < ?`, now.Add(-30*24*time.Hour).UnixMilli())
		return err
	})
}

// ---------------------------------------------------------------- audit log

// AuditEntry is one security-relevant action.
type AuditEntry struct {
	ID     int64
	At     time.Time
	UserID int64  // acting user; 0 = none
	Actor  string // "web", "cli", "imap", "smtp", "system"
	Action string // dotted verb, e.g. "auth.login", "user.create"
	Target string
	Detail map[string]any
}

// Audit appends to the audit log. Failures are returned but callers usually
// just log them: auditing must not break the action itself.
func (s *Store) Audit(ctx context.Context, e AuditEntry) error {
	return s.Write(ctx, func(tx *Tx) error { return tx.Audit(ctx, e) })
}

func (tx *Tx) Audit(ctx context.Context, e AuditEntry) error {
	detail := "{}"
	if len(e.Detail) > 0 {
		b, err := json.Marshal(e.Detail)
		if err != nil {
			return err
		}
		detail = string(b)
	}
	var user any
	if e.UserID != 0 {
		user = e.UserID
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO audit_log (at, user_id, actor, action, target, detail) VALUES (?, ?, ?, ?, ?, ?)`,
		tx.Now(), user, e.Actor, e.Action, e.Target, detail)
	return err
}

// ListAudit returns the newest entries first; beforeID 0 starts at the top.
func (s *Store) ListAudit(ctx context.Context, beforeID int64, limit int) ([]*AuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT id, at, COALESCE(user_id, 0), actor, action, target, detail FROM audit_log`
	var args []any
	if beforeID > 0 {
		q += ` WHERE id < ?`
		args = append(args, beforeID)
	}
	rows, err := s.r.QueryContext(ctx, q+` ORDER BY id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AuditEntry
	for rows.Next() {
		var e AuditEntry
		var at int64
		var detail string
		if err := rows.Scan(&e.ID, &at, &e.UserID, &e.Actor, &e.Action, &e.Target, &detail); err != nil {
			return nil, err
		}
		e.At = msTime(at)
		_ = json.Unmarshal([]byte(detail), &e.Detail)
		out = append(out, &e)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- settings

// GetSetting returns a value from the k/v settings table; ok is false if the
// key is unset. Keys are dotted and prefixed by their owner ("core.", "queue.").
func (s *Store) GetSetting(ctx context.Context, key string) (value string, ok bool, err error) {
	err = s.r.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&value)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	return value, err == nil, err
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	if key == "" {
		return fmt.Errorf("%w: empty settings key", ErrInvalid)
	}
	return s.Write(ctx, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
			ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, key, value, tx.Now())
		return err
	})
}

func (s *Store) DeleteSetting(ctx context.Context, key string) error {
	return s.Write(ctx, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, key)
		return err
	})
}
