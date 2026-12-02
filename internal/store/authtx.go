package store

import "context"

// Transaction-level variants of BumpAuthEpoch and DeleteUserSessions, for
// credential changes that must end sessions atomically with their own writes
// (two-factor changes in internal/auth).

// BumpAuthEpoch is Store.BumpAuthEpoch inside a transaction.
func (tx *Tx) BumpAuthEpoch(ctx context.Context, userID int64) error {
	res, err := tx.ExecContext(ctx, `UPDATE users SET auth_epoch = auth_epoch + 1 WHERE id = ?`, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteUserSessions is Store.DeleteUserSessions inside a transaction:
// exceptID "" ends every web session of the user.
func (tx *Tx) DeleteUserSessions(ctx context.Context, userID int64, exceptID string) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND id <> ?`, userID, exceptID)
	return err
}
