package store

// What someone who knew a password set by someone else could have changed
// besides credentials, so that the account comes back to them after the
// user took it over (docs/E2EE.md, "Reset by someone else"): a recovery
// email of theirs (a reset link to it takes the account again), forwarding
// to them and filters that forward (mail leaks on in plain text), and an
// authenticator app (the user locked out of their own account). Plus every
// pending emailed link (recovery or forwarding confirmation, reset): each
// one finishes a change of that kind later.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"time"
)

// hasTable reports whether a module table exists (auth_totp belongs to
// internal/auth, accounts_tokens to internal/accounts; without the module
// there is none).
func hasTable(ctx context.Context, q queryer, name string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&n)
	return n > 0, err
}

// forwardingFilters returns the enabled filters of the user, added or
// changed at or after since (ms), that forward mail (a filter whose actions
// cannot be read counts, to be safe).
func forwardingFilters(ctx context.Context, q queryer, userID, since int64) ([]AddedItem, error) {
	type row struct {
		it      AddedItem
		forward bool
	}
	rows, err := queryAll(ctx, q, func(sc interface{ Scan(...any) error }) (row, error) {
		var r row
		var id, at int64
		var actions string
		if err := sc.Scan(&id, &r.it.Name, &actions, &at); err != nil {
			return r, err
		}
		r.it.ID, r.it.CreatedAt = strconv.FormatInt(id, 10), time.UnixMilli(at)
		var acts []FilterAction
		r.forward = json.Unmarshal([]byte(actions), &acts) != nil
		for _, a := range acts {
			r.forward = r.forward || a.Type == FilterActionForward
		}
		return r, nil
	}, `SELECT id, name, actions, updated_at FROM user_filters WHERE user_id = ? AND enabled = 1 AND updated_at >= ? ORDER BY updated_at`, userID, since)
	if err != nil {
		return nil, err
	}
	out := []AddedItem{}
	for _, r := range rows {
		if r.forward {
			out = append(out, r.it)
		}
	}
	return out, nil
}

// changesSince adds to out the recovery email, forwarding targets, filters
// that forward and the authenticator app set at or after since (ms).
func changesSince(ctx context.Context, q queryer, userID, since int64, now time.Time, out *Added) error {
	scanItem := func(row interface{ Scan(...any) error }) (AddedItem, error) {
		var it AddedItem
		var at int64
		var pending int
		err := row.Scan(&it.Name, &at, &pending)
		it.CreatedAt, it.Pending = time.UnixMilli(at), pending == 1
		return it, err
	}
	var err error
	if out.RecoveryEmail, err = queryAll(ctx, q, scanItem,
		`SELECT recovery_email, recovery_email_at, 0 FROM users WHERE id = ? AND recovery_email <> '' AND recovery_email_at >= ?`, userID, since); err != nil {
		return err
	}
	if out.Forwarding, err = queryAll(ctx, q, scanItem,
		`SELECT target, created_at, verified_at = 0 FROM user_forward_targets WHERE user_id = ? AND created_at >= ? ORDER BY created_at`, userID, since); err != nil {
		return err
	}
	if ok, err := hasTable(ctx, q, "accounts_tokens"); err != nil {
		return err
	} else if ok {
		// A recovery address waiting for its confirmation link.
		pending, err := queryAll(ctx, q, scanItem, `SELECT data, created_at, 1 FROM accounts_tokens
			WHERE user_id = ? AND kind = 'recovery' AND used_at = 0 AND expires_at > ? AND created_at >= ? ORDER BY created_at`,
			userID, now.UnixMilli(), since)
		if err != nil {
			return err
		}
		out.RecoveryEmail = append(out.RecoveryEmail, pending...)
	}
	if out.Filters, err = forwardingFilters(ctx, q, userID, since); err != nil {
		return err
	}
	if ok, err := hasTable(ctx, q, "auth_totp"); err != nil {
		return err
	} else if ok {
		if out.TwoFactor, err = queryAll(ctx, q, scanItem,
			`SELECT 'totp', confirmed_at, 0 FROM auth_totp WHERE user_id = ? AND confirmed_at >= ? AND confirmed_at > 0`, userID, since); err != nil {
			return err
		}
	}
	return nil
}

// DropChangesSince undoes what changesSince lists, counted from since (ms):
// a recovery email set since is cleared, forwarding targets added since are
// removed (forwarding goes off when none is left), filters that forward and
// were added or changed since are disabled, and an authenticator app set up
// since is removed (with the recovery codes when no passkey is left either:
// two-factor sign-in is off then). Every pending emailed link of the user
// goes too, of every kind, and every push subscription made since.
// totpRemoved: the user must set the app up again.
func (tx *Tx) DropChangesSince(ctx context.Context, userID, since int64) (totpRemoved bool, err error) {
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE users SET recovery_email = '', recovery_email_at = ? WHERE id = ? AND recovery_email <> '' AND recovery_email_at >= ?`, []any{tx.Now(), userID, since}},
		{`DELETE FROM user_forward_targets WHERE user_id = ? AND created_at >= ?`, []any{userID, since}},
		{`UPDATE user_forwarding SET enabled = 0, updated_at = ? WHERE user_id = ? AND enabled = 1
			AND NOT EXISTS (SELECT 1 FROM user_forward_targets WHERE user_id = ?)`, []any{tx.Now(), userID, userID}},
	} {
		if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
			return false, err
		}
	}
	filters, err := forwardingFilters(ctx, tx, userID, since)
	if err != nil {
		return false, err
	}
	for _, f := range filters {
		if _, err := tx.ExecContext(ctx, `UPDATE user_filters SET enabled = 0 WHERE id = ? AND user_id = ?`, f.ID, userID); err != nil {
			return false, err
		}
	}
	if ok, err := hasTable(ctx, tx, "accounts_tokens"); err != nil {
		return false, err
	} else if ok {
		if _, err := tx.ExecContext(ctx, `DELETE FROM accounts_tokens WHERE user_id = ?`, userID); err != nil {
			return false, err
		}
	}
	// Push subscriptions made since (internal/notify): they name the sender
	// and subject of new mail. Each also ends with its session (by trigger).
	if ok, err := hasTable(ctx, tx, "notify_push_subs"); err != nil {
		return false, err
	} else if ok {
		if _, err := tx.ExecContext(ctx, `DELETE FROM notify_push_subs WHERE user_id = ? AND created_at >= ?`, userID, since); err != nil {
			return false, err
		}
	}
	if ok, err := hasTable(ctx, tx, "auth_totp"); err != nil || !ok {
		return false, err
	}
	var confirmed, created int64
	err = tx.QueryRowContext(ctx, `SELECT confirmed_at, created_at FROM auth_totp WHERE user_id = ?`, userID).Scan(&confirmed, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	// Set up since (or a setup started since and not confirmed yet).
	if !(confirmed > 0 && confirmed >= since) && !(confirmed == 0 && created >= since) {
		return false, nil
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_totp WHERE user_id = ?`, userID); err != nil {
		return false, err
	}
	if confirmed == 0 {
		return false, nil
	}
	// The app was on and is gone: removed for good. Without a passkey
	// either, two-factor sign-in is off and its recovery codes go
	// (auth.Service.RemoveTOTP does the same).
	var passkeys int
	if ok, err := hasTable(ctx, tx, "auth_passkeys"); err != nil {
		return false, err
	} else if ok {
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM auth_passkeys WHERE user_id = ?`, userID).Scan(&passkeys); err != nil {
			return false, err
		}
	}
	if passkeys == 0 {
		if _, err := tx.ExecContext(ctx, `DELETE FROM auth_recovery_codes WHERE user_id = ?`, userID); err != nil {
			return false, err
		}
	}
	return true, nil
}
