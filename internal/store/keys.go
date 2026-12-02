package store

// Account keys and key slots (docs/E2EE.md). The cryptography is in
// internal/crypt; the key lifecycle (create, unlock, change password,
// recovery) is in internal/keyring. This file only stores the bytes.

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"uplancemail/internal/crypt"
)

// UserKey is one generation's OpenPGP key.
type UserKey struct {
	ID            int64
	UserID        int64
	Generation    int
	Fingerprint   string
	Public        []byte
	SealedPrivate []byte
	Active        bool
	ByOther       bool // made when someone else set the password (keyring.ResetByOther)
	CreatedAt     time.Time
}

// KeySlot is one wrapped copy of a generation's account key.
type KeySlot struct {
	ID         int64
	UserID     int64
	Generation int
	Kind       string // crypt.SlotPassword / SlotApp / SlotRecovery
	Ref        string // app password id for SlotApp
	Salt       []byte
	KDF        string
	Wrapped    []byte
	CreatedAt  time.Time
}

// AppSlotRef is the key_slots.ref of an app password's slot.
func AppSlotRef(appPasswordID int64) string { return strconv.FormatInt(appPasswordID, 10) }

// pubCache caches parsed active public keys. Another process (the
// "uplancemail user passwd" CLI) may change user_keys behind this one's back,
// so an entry is only reused while it still names the active row: every
// read asks the database for the active key's id and fingerprint, and only
// the parsing is saved.
var pubCache sync.Map // map[*Store]*sync.Map[int64]pubEntry

type pubEntry struct {
	id          int64
	fingerprint string
	pk          *crypt.PublicKey
}

func (s *Store) pubKeys() *sync.Map {
	m, _ := pubCache.LoadOrStore(s, &sync.Map{})
	return m.(*sync.Map)
}

// ActivePublicKey returns the key new mail for userID is sealed to, or
// ErrNotFound if the user has no key (their mail stays plaintext).
func (s *Store) ActivePublicKey(ctx context.Context, userID int64) (*crypt.PublicKey, error) {
	var id int64
	var fp string
	err := s.r.QueryRowContext(ctx, `SELECT id, fingerprint FROM user_keys WHERE user_id = ? AND active = 1`, userID).Scan(&id, &fp)
	if err != nil {
		s.pubKeys().Delete(userID)
		return nil, notFound(err)
	}
	if v, ok := s.pubKeys().Load(userID); ok {
		if e := v.(pubEntry); e.id == id && e.fingerprint == fp {
			return e.pk, nil
		}
	}
	var raw []byte
	err = s.r.QueryRowContext(ctx, `SELECT public_key FROM user_keys WHERE id = ? AND user_id = ? AND active = 1`, id, userID).Scan(&raw)
	if err != nil {
		return nil, notFound(err)
	}
	pk, err := crypt.ParsePublic(raw)
	if err != nil {
		return nil, err
	}
	s.pubKeys().Store(userID, pubEntry{id: id, fingerprint: fp, pk: pk})
	return pk, nil
}

// HasKey reports whether the user's mail is sealed.
func (s *Store) HasKey(ctx context.Context, userID int64) (bool, error) {
	_, err := s.ActivePublicKey(ctx, userID)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

const userKeyCols = `id, user_id, generation, fingerprint, public_key, sealed_private, active, by_other, created_at`

func scanUserKey(row interface{ Scan(...any) error }) (*UserKey, error) {
	var k UserKey
	var created int64
	if err := row.Scan(&k.ID, &k.UserID, &k.Generation, &k.Fingerprint, &k.Public, &k.SealedPrivate, &k.Active, &k.ByOther, &created); err != nil {
		return nil, err
	}
	k.CreatedAt = msTime(created)
	return &k, nil
}

// UserKeys lists every key of the user, newest generation first.
func (s *Store) UserKeys(ctx context.Context, userID int64) ([]*UserKey, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+userKeyCols+` FROM user_keys WHERE user_id = ? ORDER BY generation DESC, id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*UserKey
	for rows.Next() {
		k, err := scanUserKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// MaxKeyGeneration is the newest generation (0 = no keys yet).
func (tx *Tx) MaxKeyGeneration(ctx context.Context, userID int64) (int, error) {
	var g sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT MAX(generation) FROM user_keys WHERE user_id = ?`, userID).Scan(&g); err != nil {
		return 0, err
	}
	return int(g.Int64), nil
}

// InsertUserKey stores a new key and makes it the active one.
func (tx *Tx) InsertUserKey(ctx context.Context, k *UserKey) error {
	if _, err := tx.ExecContext(ctx, `UPDATE user_keys SET active = 0 WHERE user_id = ? AND active = 1`, k.UserID); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO user_keys (user_id, generation, fingerprint, public_key, sealed_private, active, by_other, created_at)
		VALUES (?, ?, ?, ?, ?, 1, ?, ?)`, k.UserID, k.Generation, k.Fingerprint, k.Public, k.SealedPrivate, b2i(k.ByOther), tx.Now())
	if err != nil {
		return err
	}
	k.ID, _ = res.LastInsertId()
	k.Active = true
	tx.s.pubKeys().Delete(k.UserID)
	tx.after(func() { tx.s.pubKeys().Delete(k.UserID) })
	return nil
}

// ErrKeyChanged: the active key is not the one the caller expected (a new
// generation was made meanwhile).
var ErrKeyChanged = errors.New("store: the active key changed")

// UpdateActivePublicKey replaces the stored public key of the user's active
// key in place: same row, same generation, same fingerprint. Only user IDs
// may change (crypt.MergeUserIDs checks that). update gets the stored bytes
// inside the write transaction and returns the new ones, or nil to leave
// the key as it is; so concurrent updates each see the other's result.
// ErrNotFound without an active key, ErrKeyChanged when its fingerprint is
// not fingerprint. The cached parsed key is dropped.
func (s *Store) UpdateActivePublicKey(ctx context.Context, userID int64, fingerprint string, update func(stored []byte) ([]byte, error)) (changed bool, err error) {
	err = s.Write(ctx, func(tx *Tx) error {
		var id int64
		var fp string
		var raw []byte
		err := tx.QueryRowContext(ctx, `SELECT id, fingerprint, public_key FROM user_keys WHERE user_id = ? AND active = 1`, userID).Scan(&id, &fp, &raw)
		if err != nil {
			return notFound(err)
		}
		if !strings.EqualFold(fp, fingerprint) {
			return ErrKeyChanged
		}
		next, err := update(raw)
		if err != nil || next == nil || bytes.Equal(next, raw) {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE user_keys SET public_key = ? WHERE id = ? AND active = 1`, next, id); err != nil {
			return err
		}
		changed = true
		tx.s.pubKeys().Delete(userID)
		tx.after(func() { tx.s.pubKeys().Delete(userID) })
		return nil
	})
	return changed, err
}

// ActiveKeyGeneration is the generation new mail is sealed to (0 = none).
func (s *Store) ActiveKeyGeneration(ctx context.Context, userID int64) (int, error) {
	var g int
	err := s.r.QueryRowContext(ctx, `SELECT generation FROM user_keys WHERE user_id = ? AND active = 1`, userID).Scan(&g)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return g, err
}

// ActiveKeyGeneration inside a write transaction.
func (tx *Tx) ActiveKeyGeneration(ctx context.Context, userID int64) (int, error) {
	var g int
	err := tx.QueryRowContext(ctx, `SELECT generation FROM user_keys WHERE user_id = ? AND active = 1`, userID).Scan(&g)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return g, err
}

// DropByOther runs when the user's own new password is wrapped around a
// generation that was made when someone else set the password
// (user_keys.by_other). What that person could have added with it goes,
// counted from the generation's creation or from resetAt (the time of the
// reset, ms; 0 = unknown), whichever is earlier: every recovery slot of the
// generation and everything DropSinceReset drops. by_other is cleared. ok
// reports whether the generation had the flag. Other web sessions end with
// the password change itself (SetAuthV2).
func (tx *Tx) DropByOther(ctx context.Context, userID int64, generation int, resetAt int64) (ok, totpRemoved bool, err error) {
	var since int64
	err = tx.QueryRowContext(ctx, `SELECT MIN(created_at) FROM user_keys WHERE user_id = ? AND generation = ? AND by_other = 1
		HAVING COUNT(*) > 0`, userID, generation).Scan(&since)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	if resetAt > 0 && resetAt < since {
		since = resetAt
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM key_slots WHERE user_id = ? AND kind = 'recovery' AND generation = ?`, userID, generation); err != nil {
		return false, false, err
	}
	if totpRemoved, err = tx.DropSinceReset(ctx, userID, since); err != nil {
		return false, false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE user_keys SET by_other = 0 WHERE user_id = ? AND generation = ?`, userID, generation); err != nil {
		return false, false, err
	}
	return true, totpRemoved, nil
}

// DropSinceReset deletes what someone who knew a password set by someone
// else could have added, counted from since (ms): every recovery slot, app
// password (their slots go with them, by trigger) and passkey made since,
// and the account changes of DropChangesSince (recovery email, forwarding,
// filters that forward, authenticator app, pending emailed links).
// recovery_confirmed_at is cleared, so the user is asked for a new recovery
// key, and the auth epoch moves on.
func (tx *Tx) DropSinceReset(ctx context.Context, userID, since int64) (totpRemoved bool, err error) {
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM key_slots WHERE user_id = ? AND kind = 'recovery' AND created_at >= ?`, []any{userID, since}},
		{`DELETE FROM app_passwords WHERE user_id = ? AND created_at >= ?`, []any{userID, since}},
		{`UPDATE users SET recovery_confirmed_at = 0, auth_epoch = auth_epoch + 1 WHERE id = ?`, []any{userID}},
	} {
		if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
			return false, err
		}
	}
	if err := tx.deletePasskeysSince(ctx, userID, since); err != nil {
		return false, err
	}
	return tx.DropChangesSince(ctx, userID, since)
}

// ByOtherSince returns the creation (ms) of the oldest generation of the
// user still marked by_other; ok is false when there is none.
func (tx *Tx) ByOtherSince(ctx context.Context, userID int64) (since int64, ok bool, err error) {
	err = tx.QueryRowContext(ctx, `SELECT MIN(created_at) FROM user_keys WHERE user_id = ? AND by_other = 1 HAVING COUNT(*) > 0`, userID).Scan(&since)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return since, err == nil, err
}

// deletePasskeysSince deletes the passkeys made at or after since (ms). The
// table belongs to internal/auth; without that module there is none.
func (tx *Tx) deletePasskeysSince(ctx context.Context, userID, since int64) error {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'auth_passkeys'`).Scan(&n); err != nil || n == 0 {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM auth_passkeys WHERE user_id = ? AND created_at >= ?`, userID, since)
	return err
}

// AddedItem is something that can sign in or open the account, made after a
// password reset by someone else (AddedSince).
type AddedItem struct {
	ID        string
	Name      string // app password, passkey or filter name, the browser of a session, an address
	CreatedAt time.Time
	Pending   bool // an address not confirmed yet
}

// Added lists what was made or changed since a reset by someone else.
type Added struct {
	AppPasswords []AddedItem
	RecoveryKeys []AddedItem // ID: the key generation
	Sessions     []AddedItem // ID: the session id
	Passkeys     []AddedItem
	// Account changes (resetdrop.go): the recovery email (Name: the
	// address; Pending: waiting for its confirmation link), forwarding
	// targets (Pending: not confirmed), filters that forward (ID: the
	// filter), the authenticator app.
	RecoveryEmail []AddedItem
	Forwarding    []AddedItem
	Filters       []AddedItem
	TwoFactor     []AddedItem
}

// AddedSince lists the app passwords, recovery slots (strictly after),
// web sessions and passkeys of the user made at or after since (ms), and
// the account changes made since (changesSince).
func (s *Store) AddedSince(ctx context.Context, userID, since int64) (*Added, error) {
	out := &Added{AppPasswords: []AddedItem{}, RecoveryKeys: []AddedItem{}, Sessions: []AddedItem{}, Passkeys: []AddedItem{}}
	if err := changesSince(ctx, s.r, userID, since, s.now(), out); err != nil {
		return nil, err
	}
	var hasPasskeys int
	if err := s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'auth_passkeys'`).Scan(&hasPasskeys); err != nil {
		return nil, err
	}
	qs := []struct {
		sql string
		to  *[]AddedItem
	}{
		{`SELECT CAST(id AS TEXT), name, created_at FROM app_passwords WHERE user_id = ? AND created_at >= ? ORDER BY created_at`, &out.AppPasswords},
		// Strictly after: the recovery slot the reset itself made (nobody
		// ever saw its key) is not something made since.
		{`SELECT CAST(generation AS TEXT), '', created_at FROM key_slots WHERE user_id = ? AND kind = 'recovery' AND created_at > ? ORDER BY created_at`, &out.RecoveryKeys},
		{`SELECT id, user_agent, created_at FROM sessions WHERE user_id = ? AND created_at >= ? ORDER BY created_at`, &out.Sessions},
	}
	if hasPasskeys > 0 {
		qs = append(qs, struct {
			sql string
			to  *[]AddedItem
		}{`SELECT CAST(id AS TEXT), name, created_at FROM auth_passkeys WHERE user_id = ? AND created_at >= ? ORDER BY created_at`, &out.Passkeys})
	}
	for _, q := range qs {
		rows, err := s.r.QueryContext(ctx, q.sql, userID, since)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var it AddedItem
			var at int64
			if err := rows.Scan(&it.ID, &it.Name, &at); err != nil {
				rows.Close()
				return nil, err
			}
			it.CreatedAt = time.UnixMilli(at)
			*q.to = append(*q.to, it)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// RevokeAddedSince deletes what AddedSince lists (the session keepSessionID
// excepted; the account changes are undone as DropChangesSince does, and
// every pending emailed link goes) and marks every key generation made since
// as by_other: whoever set the password could have made it, so the user's
// next password change replaces it (keyring.Service.PasswordSlots).
func (tx *Tx) RevokeAddedSince(ctx context.Context, userID, since int64, keepSessionID string) (totpRemoved bool, err error) {
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM app_passwords WHERE user_id = ? AND created_at >= ?`, []any{userID, since}},
		{`DELETE FROM key_slots WHERE user_id = ? AND kind = 'recovery' AND created_at >= ?`, []any{userID, since}},
		{`DELETE FROM sessions WHERE user_id = ? AND created_at >= ? AND id <> ?`, []any{userID, since, keepSessionID}},
		{`UPDATE user_keys SET by_other = 1 WHERE user_id = ? AND created_at >= ?`, []any{userID, since}},
		{`UPDATE users SET recovery_confirmed_at = 0, auth_epoch = auth_epoch + 1 WHERE id = ?`, []any{userID}},
	} {
		if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
			return false, err
		}
	}
	tx.s.pubKeys().Delete(userID)
	if err := tx.deletePasskeysSince(ctx, userID, since); err != nil {
		return false, err
	}
	return tx.DropChangesSince(ctx, userID, since)
}

// ActiveKeyByOther reports the active generation (0 = none) and whether it
// was made when someone else set the password.
func (tx *Tx) ActiveKeyByOther(ctx context.Context, userID int64) (int, bool, error) {
	var g, b int
	err := tx.QueryRowContext(ctx, `SELECT generation, by_other FROM user_keys WHERE user_id = ? AND active = 1`, userID).Scan(&g, &b)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return g, b == 1, err
}

// RetireUserKey makes the user's active key inactive without a successor
// (an admin password reset; see keyring.Service.Retire). Its slots stay, so
// the old password or the recovery key can still open the mail sealed to it.
func (tx *Tx) RetireUserKey(ctx context.Context, userID int64) error {
	if _, err := tx.ExecContext(ctx, `UPDATE user_keys SET active = 0 WHERE user_id = ? AND active = 1`, userID); err != nil {
		return err
	}
	tx.s.pubKeys().Delete(userID)
	tx.after(func() { tx.s.pubKeys().Delete(userID) })
	return nil
}

// ReplaceSealedPrivate re-seals a key (e.g. an old generation reactivated
// under the current AK).
func (tx *Tx) ReplaceSealedPrivate(ctx context.Context, keyID int64, generation int, sealed []byte) error {
	_, err := tx.ExecContext(ctx, `UPDATE user_keys SET sealed_private = ?, generation = ? WHERE id = ?`, sealed, generation, keyID)
	return err
}

const keySlotCols = `id, user_id, generation, kind, ref, salt, kdf, wrapped, created_at`

func scanKeySlot(row interface{ Scan(...any) error }) (*KeySlot, error) {
	var k KeySlot
	var created int64
	if err := row.Scan(&k.ID, &k.UserID, &k.Generation, &k.Kind, &k.Ref, &k.Salt, &k.KDF, &k.Wrapped, &created); err != nil {
		return nil, err
	}
	k.CreatedAt = msTime(created)
	return &k, nil
}

// KeySlots lists the user's slots of one kind (and ref, for app slots;
// ref "" with kind "app" lists all app slots), newest generation first.
func (s *Store) KeySlots(ctx context.Context, userID int64, kind, ref string) ([]*KeySlot, error) {
	q := `SELECT ` + keySlotCols + ` FROM key_slots WHERE user_id = ? AND kind = ?`
	args := []any{userID, kind}
	if ref != "" || kind != crypt.SlotApp {
		q += ` AND ref = ?`
		args = append(args, ref)
	}
	rows, err := s.r.QueryContext(ctx, q+` ORDER BY generation DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*KeySlot
	for rows.Next() {
		k, err := scanKeySlot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// PutKeySlot inserts or replaces the slot (user, generation, kind, ref).
func (tx *Tx) PutKeySlot(ctx context.Context, k *KeySlot) error {
	if k.Kind != crypt.SlotPassword && k.Kind != crypt.SlotApp && k.Kind != crypt.SlotRecovery {
		return fmt.Errorf("%w: slot kind %q", ErrInvalid, k.Kind)
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO key_slots (user_id, generation, kind, ref, salt, kdf, wrapped, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (user_id, generation, kind, ref) DO UPDATE SET salt = excluded.salt, kdf = excluded.kdf,
			wrapped = excluded.wrapped, created_at = excluded.created_at`,
		k.UserID, k.Generation, k.Kind, k.Ref, k.Salt, k.KDF, k.Wrapped, tx.Now())
	return err
}

// DeleteKeySlots removes slots of a kind (and ref; "" = every ref) across
// all generations.
func (tx *Tx) DeleteKeySlots(ctx context.Context, userID int64, kind, ref string) error {
	q := `DELETE FROM key_slots WHERE user_id = ? AND kind = ?`
	args := []any{userID, kind}
	if ref != "" {
		q += ` AND ref = ?`
		args = append(args, ref)
	}
	_, err := tx.ExecContext(ctx, q, args...)
	return err
}

// SetSessionUnlock stores (or with nil clears) a web session's sealed AKs.
func (s *Store) SetSessionUnlock(ctx context.Context, sessionID string, box []byte) error {
	return s.execOne(ctx, `UPDATE sessions SET unlock = ? WHERE id = ?`, box, sessionID)
}

// SessionUnlock returns a session's sealed AKs (nil if it was never unlocked).
func (s *Store) SessionUnlock(ctx context.Context, sessionID string) ([]byte, error) {
	var b []byte
	err := s.r.QueryRowContext(ctx, `SELECT unlock FROM sessions WHERE id = ? AND expires_at > ?`, sessionID, s.now().UnixMilli()).Scan(&b)
	return b, notFound(err)
}

// ClearUserSessionUnlocks drops the unlock (and the browser's reload box)
// of every session of the user except keep (after a password reset made the
// old AKs useless).
func (tx *Tx) ClearUserSessionUnlocks(ctx context.Context, userID int64, keep string) error {
	_, err := tx.ExecContext(ctx, `UPDATE sessions SET unlock = NULL, client_box = NULL WHERE user_id = ? AND id <> ?`, userID, keep)
	return err
}

// MaxClientBox bounds sessions.client_box.
const MaxClientBox = 64 << 10

// SetSessionClientBox stores (or with nil clears) the reload box of a v2
// web session (docs/E2EE.md): the tab's AKs under a key only the tab holds.
// It goes with the session row (sign-out, expiry).
func (s *Store) SetSessionClientBox(ctx context.Context, sessionID string, box []byte) error {
	if len(box) > MaxClientBox {
		return fmt.Errorf("%w: client box too large", ErrInvalid)
	}
	return s.execOne(ctx, `UPDATE sessions SET client_box = ? WHERE id = ?`, box, sessionID)
}

// SessionClientBox returns a session's reload box (nil if none).
func (s *Store) SessionClientBox(ctx context.Context, sessionID string) ([]byte, error) {
	var b []byte
	err := s.r.QueryRowContext(ctx, `SELECT client_box FROM sessions WHERE id = ? AND expires_at > ?`, sessionID, s.now().UnixMilli()).Scan(&b)
	return b, notFound(err)
}

// MailApps reports whether protocol logins (IMAP/SMTP/DAV) are allowed.
func (s *Store) MailApps(ctx context.Context, userID int64) (bool, error) {
	var on bool
	err := s.r.QueryRowContext(ctx, `SELECT mail_apps FROM users WHERE id = ?`, userID).Scan(&on)
	return on, notFound(err)
}

// SetMailApps turns protocol logins on or off. Off also deletes every app
// password (and, by trigger, its key slot) and bumps the auth epoch, so
// mail apps connected right now end too. Both in one transaction: a bump
// that failed on its own would leave IMAP sessions and cached DAV logins
// (with their unlocked keyring) running after mail apps were turned off.
func (s *Store) SetMailApps(ctx context.Context, userID int64, on bool) error {
	return s.Write(ctx, func(tx *Tx) error {
		q := `UPDATE users SET mail_apps = ?, updated_at = ? WHERE id = ?`
		if !on {
			q = `UPDATE users SET mail_apps = ?, updated_at = ?, auth_epoch = auth_epoch + 1 WHERE id = ?`
		}
		res, err := tx.ExecContext(ctx, q, b2i(on), tx.Now(), userID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		if !on {
			return tx.DeleteAppPasswords(ctx, userID)
		}
		return nil
	})
}

// SetRecoveryConfirmed records that the user saved the recovery key (zero
// time = not yet, e.g. after a new key was made).
func (tx *Tx) SetRecoveryConfirmed(ctx context.Context, userID int64, at time.Time) error {
	_, err := tx.ExecContext(ctx, `UPDATE users SET recovery_confirmed_at = ? WHERE id = ?`, timeMS(at), userID)
	return err
}

// RecoveryConfirmedAt is zero when the recovery key was never confirmed.
func (s *Store) RecoveryConfirmedAt(ctx context.Context, userID int64) (time.Time, error) {
	var ms int64
	err := s.r.QueryRowContext(ctx, `SELECT recovery_confirmed_at FROM users WHERE id = ?`, userID).Scan(&ms)
	return msTime(ms), notFound(err)
}

// SealProgress counts the user's messages whose blob is still plaintext and
// all of them (the sealing job works the first number down to zero).
func (s *Store) SealProgress(ctx context.Context, userID int64) (plain, total int64, err error) {
	err = s.r.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(b.sealed = 0), 0)
		FROM messages m JOIN blobs b ON b.id = m.blob_id WHERE m.user_id = ?`, userID).Scan(&total, &plain)
	return plain, total, err
}

// MailboxAddresses lists the exact addresses that deliver to userID as a
// mailbox ('mailbox' rows, enabled, on a verified domain; no catch-all,
// aliases or forwards), lower case, oldest first. With paired domains this
// includes the partner address (internal/paired).
func (s *Store) MailboxAddresses(ctx context.Context, userID int64) ([]string, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT lower(a.local_part || '@' || d.name) FROM addresses a JOIN domains d ON d.id = a.domain_id
		WHERE a.user_id = ? AND a.kind = 'mailbox' AND a.enabled = 1 AND d.verified_at > 0 AND a.local_part <> ?
		ORDER BY a.id`, userID, CatchAllLocalPart)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var e string
		if err := rows.Scan(&e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
