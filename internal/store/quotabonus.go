package store

import (
	"context"
	"fmt"
)

// Bonus storage (core migration 0017): users.quota_bytes is the effective
// quota every check reads, users.quota_bonus_bytes the part of it that is a
// bonus. The base quota is quota_bytes - quota_bonus_bytes, and every writer
// keeps quota_bytes = base + bonus: Tx.SetUserTier with applyQuota sets the
// base to the tier's quota, UserUpdate.QuotaBaseBytes (an administrator's
// typed quota) sets it by hand, and UserUpdate.QuotaBytes (the domain pool
// moving storage between an owner and their mailboxes) moves the base with
// the effective quota. An account without a quota (0 = unlimited) only has
// the bonus recorded.

// AddQuotaBonus changes the bonus storage of a user by delta and the
// effective quota with it. Taking a bonus back (delta < 0) never brings the
// quota below the base, nor below what the account uses right now (nor to
// 0, which would mean unlimited): the part that cannot be taken back stays
// with the account. Returns the bytes actually added (negative: taken back).
func (tx *Tx) AddQuotaBonus(ctx context.Context, userID, delta int64) (int64, error) {
	var quota, bonus, grant, used int64
	if err := tx.QueryRowContext(ctx, `SELECT quota_bytes, quota_bonus_bytes, quota_grant_bytes, used_bytes FROM users WHERE id = ?`, userID).
		Scan(&quota, &bonus, &grant, &used); err != nil {
		return 0, notFound(err)
	}
	next := max(bonus+delta, 0)
	if delta < 0 && quota > 0 {
		// A plan grant's storage (grants.go) is not the base: it can end.
		base := quota - bonus - grant
		// The least bonus that keeps the quota at or above the usage (and
		// above 0), never more than the bonus there is.
		keep := min(bonus, max(max(used, 1)-base, 0))
		next = max(next, keep)
	}
	d := next - bonus
	if d == 0 {
		return 0, nil
	}
	_, err := tx.ExecContext(ctx, `UPDATE users SET quota_bonus_bytes = ?, updated_at = ?,
		quota_bytes = CASE WHEN quota_bytes > 0 THEN quota_bytes + ? ELSE 0 END WHERE id = ?`,
		next, tx.Now(), d, userID)
	if err != nil {
		return 0, fmt.Errorf("store: quota bonus: %w", err)
	}
	return d, nil
}

// QuotaBonus is the extra storage of a user on top of the base quota.
func (s *Store) QuotaBonus(ctx context.Context, userID int64) (int64, error) {
	var bonus int64
	err := s.r.QueryRowContext(ctx, `SELECT quota_bonus_bytes FROM users WHERE id = ?`, userID).Scan(&bonus)
	return bonus, notFound(err)
}
