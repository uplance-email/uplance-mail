package keyring

// The notice after a reset by someone else (docs/E2EE.md, "Reset by someone
// else"). Whoever set the password knows it. Until a password change, the
// account is restricted to that change (store.User.PasswordChangeRequired),
// so nothing can be made in between; but the change may have been made by
// that person (which looks like the user's own). So the reset leaves a mark
// with its time, and once the password is changed the web app shows the
// user what was made since and offers to revoke it all. Only the user's
// explicit answer (revoke, or "got it") clears it; a password change does
// not, and while the password change is required it cannot be answered.

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"

	"uplancemail/internal/store"
)

// resetNoticeSetting is the user setting with the time (ms) of the last
// reset by someone else, until the user answered the notice.
const resetNoticeSetting = "keys.resetNotice"

// resetAtSetting is the time (ms) of the last reset by someone else, kept
// after the notice is answered: the user's own change counts what goes from
// it (store.Tx.DropByOther), also when the first key of a keyless account
// was made later than things made with the password in between.
const resetAtSetting = "keys.resetAt"

// totpRemovedSetting marks an authenticator app removed because it was set
// up after a reset by someone else: the user is asked to set it up again
// (GET /api/keys/reset-notice), until they have seen it.
const totpRemovedSetting = "keys.totpRemoved"

// initialSetting marks the last password set by someone else as the
// account's first (SetInitialByOther, at its creation), not a reset: the
// password change and the notice say so. A later reset by someone else
// clears it.
const initialSetting = "keys.resetInitial"

func putSetting(ctx context.Context, tx *store.Tx, userID int64, key, value string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO user_settings (user_id, key, value, updated_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (user_id, key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		userID, key, value, tx.Now())
	return err
}

func markResetNotice(ctx context.Context, tx *store.Tx, userID int64, initial bool) error {
	now := strconv.FormatInt(tx.Now(), 10)
	if err := putSetting(ctx, tx, userID, resetAtSetting, now); err != nil {
		return err
	}
	if initial {
		if err := putSetting(ctx, tx, userID, initialSetting, "1"); err != nil {
			return err
		}
	} else if _, err := tx.ExecContext(ctx, `DELETE FROM user_settings WHERE user_id = ? AND key = ?`, userID, initialSetting); err != nil {
		return err
	}
	return putSetting(ctx, tx, userID, resetNoticeSetting, now)
}

// SetInitially reports whether the last password someone else set for the
// user was the account's first (SetInitialByOther), not a reset.
func (s *Service) SetInitially(ctx context.Context, userID int64) (bool, error) {
	settings, err := s.st.UserSettings(ctx, userID)
	if err != nil {
		return false, err
	}
	return settings[initialSetting] != "", nil
}

// markTOTPRemoved records that the authenticator app was removed (when it was).
func markTOTPRemoved(ctx context.Context, tx *store.Tx, userID int64, removed bool) error {
	if !removed {
		return nil
	}
	return putSetting(ctx, tx, userID, totpRemovedSetting, strconv.FormatInt(tx.Now(), 10))
}

// resetAt is the time (ms) of the last reset by someone else, 0 = none.
// Resets from before keys.resetAt existed left only the notice's time.
func resetAt(ctx context.Context, tx *store.Tx, userID int64) (int64, error) {
	var v string
	err := tx.QueryRowContext(ctx, `SELECT value FROM user_settings WHERE user_id = ? AND key = ?`, userID, resetAtSetting).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return resetNoticeAt(ctx, tx, userID)
	}
	if err != nil {
		return 0, err
	}
	at, _ := strconv.ParseInt(v, 10, 64)
	return at, nil
}

// TOTPRemoved reports whether the authenticator app was removed because it
// was set up after a reset by someone else, and the user has not seen that
// yet.
func (s *Service) TOTPRemoved(ctx context.Context, userID int64) (bool, error) {
	settings, err := s.st.UserSettings(ctx, userID)
	if err != nil {
		return false, err
	}
	return settings[totpRemovedSetting] != "", nil
}

// TOTPRemovedSeen clears TOTPRemoved.
func (s *Service) TOTPRemovedSeen(ctx context.Context, userID int64) error {
	return s.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM user_settings WHERE user_id = ? AND key = ?`, userID, totpRemovedSetting)
		return err
	})
}

// resetNoticeAt is the time (ms) of the reset the notice is about, 0 = none.
func resetNoticeAt(ctx context.Context, tx *store.Tx, userID int64) (int64, error) {
	var v string
	err := tx.QueryRowContext(ctx, `SELECT value FROM user_settings WHERE user_id = ? AND key = ?`, userID, resetNoticeSetting).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	at, _ := strconv.ParseInt(v, 10, 64)
	return at, nil
}

// ResetNotice is what the notice shows: when the password was set by
// someone else, and what was made since.
type ResetNotice struct {
	At    time.Time
	Added *store.Added
	// Initial: the password was the account's first, set at its creation
	// (SetInitialByOther), not a reset.
	Initial bool
}

// ResetNoticeOf returns the open notice of the user, or nil.
func (s *Service) ResetNoticeOf(ctx context.Context, userID int64) (*ResetNotice, error) {
	settings, err := s.st.UserSettings(ctx, userID)
	if err != nil {
		return nil, err
	}
	at, _ := strconv.ParseInt(settings[resetNoticeSetting], 10, 64)
	if at <= 0 {
		return nil, nil
	}
	added, err := s.st.AddedSince(ctx, userID, at)
	if err != nil {
		return nil, err
	}
	return &ResetNotice{At: time.UnixMilli(at), Added: added, Initial: settings[initialSetting] != ""}, nil
}

// AnswerResetNotice closes the notice. revoke: everything made since the
// reset goes first (app passwords, passkeys, recovery slots, web sessions
// but keepSessionID; a recovery email set since, forwarding targets added
// since, filters that forward changed since are disabled, an authenticator
// app set up since, every pending emailed link), and every key generation
// made since is marked by_other, so the user's next password change
// replaces it with one made in their browser (PasswordSlots). False when
// there was no notice. Refused with ErrPasswordChangeRequired while the
// account must still change the password someone else set.
func (s *Service) AnswerResetNotice(ctx context.Context, userID int64, revoke bool, keepSessionID string) (bool, error) {
	found := false
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		// While the password set by someone else is still the password,
		// whoever answers may be that someone (ErrPasswordChangeRequired;
		// the routes refuse it already, this is the second line).
		var required int64
		if err := tx.QueryRowContext(ctx, `SELECT password_change_required_at FROM users WHERE id = ?`, userID).Scan(&required); err != nil {
			return err
		}
		if required != 0 {
			return ErrPasswordChangeRequired
		}
		at, err := resetNoticeAt(ctx, tx, userID)
		if err != nil || at == 0 {
			return err
		}
		found = true
		if revoke {
			totp, err := tx.RevokeAddedSince(ctx, userID, at, keepSessionID)
			if err != nil {
				return err
			}
			if err := markTOTPRemoved(ctx, tx, userID, totp); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM user_settings WHERE user_id = ? AND key = ?`, userID, resetNoticeSetting)
		return err
	})
	if err == nil && found && revoke {
		s.ForgetUser(userID)
		s.log.Info("everything made since a reset by someone else revoked", "user", userID)
	}
	return found, err
}
