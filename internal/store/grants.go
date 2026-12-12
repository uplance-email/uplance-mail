package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Plan grants (core migration 0018, docs/BILLING.md "Plan grants"): a
// time-limited tier on top of the account's base tier (users.tier_id),
// e.g. the 14-day Business trial or a month of Business for a paid
// referral. They are a layer of their own:
//
//   - The base tier is what billing and the team set: SetUserTier, billing's
//     applied_tier_id and the "set by hand" detection only ever see it. A
//     grant never changes it.
//   - The effective tier is the grant's tier while a grant is active (not
//     revoked, starts_at <= now < ends_at) AND the base tier is the default
//     tier; otherwise the base tier. So a grant never applies over a paid
//     plan or a tier the team set (it is ignored while that holds), and two
//     grants never add up: the one with the most storage wins.
//   - Feature limits follow the effective tier: storage (quota_grant_bytes,
//     RefreshGrantQuota), own domains, aliases (UserLimits.MaxDomains,
//     MaxAliases), team mailboxes, hide-my-email aliases and booking pages
//     (the modules ask EffectiveTierID). Sending never does: messages per
//     hour and day, recipients per message and the send pool always come
//     from the base tier (UserLimits.Send*, MaxRcpts; SendPolicy).
//   - When a grant ends (expiry or revocation) nothing is deleted and the
//     base tier stays: the account simply has the base tier's limits again,
//     like after a downgrade (over the storage quota: no new mail until there
//     is room; beyond a count limit: what exists stays, nothing new).

// Grant sources (tier_grants.source).
const (
	GrantTrial    = "trial"
	GrantReferral = "referral"
	GrantAdmin    = "admin"
)

// TierGrant is one tier_grants row.
type TierGrant struct {
	ID         int64
	UserID     int64
	TierID     int64
	TierName   string
	Source     string
	StartsAt   time.Time
	EndsAt     time.Time
	RevokedAt  time.Time // zero = not revoked
	Reference  string
	RemindedAt time.Time
	CreatedAt  time.Time
}

// ActiveAt reports whether the grant is in force at now (it may still be
// ignored: a grant applies only over the default tier).
func (g *TierGrant) ActiveAt(now time.Time) bool {
	return g.RevokedAt.IsZero() && !now.Before(g.StartsAt) && now.Before(g.EndsAt)
}

const grantCols = `g.id, g.user_id, g.tier_id, t.name, g.source, g.starts_at, g.ends_at, g.revoked_at, g.reference, g.reminded_at, g.created_at`

func scanGrant(row interface{ Scan(...any) error }) (*TierGrant, error) {
	var g TierGrant
	var starts, ends, revoked, reminded, created int64
	if err := row.Scan(&g.ID, &g.UserID, &g.TierID, &g.TierName, &g.Source, &starts, &ends, &revoked, &g.Reference, &reminded, &created); err != nil {
		return nil, notFound(err)
	}
	g.StartsAt, g.EndsAt, g.CreatedAt = time.UnixMilli(starts).UTC(), time.UnixMilli(ends).UTC(), time.UnixMilli(created).UTC()
	g.RevokedAt, g.RemindedAt = msTime(revoked), msTime(reminded)
	return &g, nil
}

// effectiveTierExpr is an SQL expression for the effective tier id of the
// users row alias u whose base tier row is alias t. It takes two arguments,
// both the current time in unix ms.
const effectiveTierExpr = `CASE WHEN t.is_default = 1 THEN COALESCE((SELECT g.tier_id FROM tier_grants g JOIN tiers gt ON gt.id = g.tier_id
		WHERE g.user_id = u.id AND g.revoked_at = 0 AND g.starts_at <= ? AND g.ends_at > ?
		ORDER BY (gt.quota_bytes = 0) DESC, gt.quota_bytes DESC, g.id LIMIT 1), u.tier_id) ELSE u.tier_id END`

// EffectiveTierID is the tier whose feature limits apply to the user now
// (storage, own domains, aliases, team mailboxes, booking pages): an
// active grant's tier over the default tier, else the base tier. Sending
// limits never use it (UserLimits).
func (s *Store) EffectiveTierID(ctx context.Context, userID int64) (int64, error) {
	return effectiveTierID(ctx, s.r, userID, s.now())
}

// EffectiveTierAt is EffectiveTierID at the given time.
func (s *Store) EffectiveTierAt(ctx context.Context, userID int64, now time.Time) (int64, error) {
	return effectiveTierID(ctx, s.r, userID, now)
}

// EffectiveTier reads the effective tier (EffectiveTierID).
func (s *Store) EffectiveTier(ctx context.Context, userID int64) (*Tier, error) {
	id, err := s.EffectiveTierID(ctx, userID)
	if err != nil {
		return nil, err
	}
	return s.TierByID(ctx, id)
}

// EffectiveTier is Store.EffectiveTier inside a transaction.
func (tx *Tx) EffectiveTier(ctx context.Context, userID int64, now time.Time) (*Tier, error) {
	id, err := effectiveTierID(ctx, tx, userID, now)
	if err != nil {
		return nil, err
	}
	return tierByID(ctx, tx, id)
}

func effectiveTierID(ctx context.Context, q queryer, userID int64, now time.Time) (int64, error) {
	var id int64
	ms := now.UnixMilli()
	err := q.QueryRowContext(ctx, `SELECT `+effectiveTierExpr+` FROM users u JOIN tiers t ON t.id = u.tier_id WHERE u.id = ?`,
		ms, ms, userID).Scan(&id)
	return id, notFound(err)
}

// AddTierGrant stores a grant and brings the account's storage in line
// (RefreshGrantQuota). The caller decides whether the account may have it
// (billing: trial and referral rules); this only checks the row itself. The
// grant's tier must exist and not be the default tier.
func (tx *Tx) AddTierGrant(ctx context.Context, g TierGrant, now time.Time) (int64, error) {
	switch g.Source {
	case GrantTrial, GrantReferral, GrantAdmin:
	default:
		return 0, fmt.Errorf("%w: grant source %q", ErrInvalid, g.Source)
	}
	if !g.EndsAt.After(g.StartsAt) || g.UserID <= 0 || len(g.Reference) > 200 {
		return 0, fmt.Errorf("%w: grant", ErrInvalid)
	}
	t, err := tierByID(ctx, tx, g.TierID)
	if err != nil {
		return 0, fmt.Errorf("%w: grant tier", err)
	}
	if t.IsDefault {
		return 0, fmt.Errorf("%w: a grant of the default tier", ErrInvalid)
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO tier_grants (user_id, tier_id, source, starts_at, ends_at, reference, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, g.UserID, g.TierID, g.Source, g.StartsAt.UnixMilli(), g.EndsAt.UnixMilli(), g.Reference, tx.Now())
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	return id, tx.RefreshGrantQuota(ctx, g.UserID, now)
}

// RevokeTierGrant ends a grant at once (idempotent: false when it was
// revoked already or does not exist) and brings the storage in line.
func (tx *Tx) RevokeTierGrant(ctx context.Context, id int64, now time.Time) (bool, error) {
	var uid int64
	err := tx.QueryRowContext(ctx, `SELECT user_id FROM tier_grants WHERE id = ? AND revoked_at = 0`, id).Scan(&uid)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE tier_grants SET revoked_at = ? WHERE id = ?`, max(now.UnixMilli(), 1), id); err != nil {
		return false, err
	}
	return true, tx.RefreshGrantQuota(ctx, uid, now)
}

// TierGrantByID reads one grant.
func (tx *Tx) TierGrantByID(ctx context.Context, id int64) (*TierGrant, error) {
	return scanGrant(tx.QueryRowContext(ctx, `SELECT `+grantCols+` FROM tier_grants g JOIN tiers t ON t.id = g.tier_id WHERE g.id = ?`, id))
}

// TierGrants lists a user's grants, the newest first.
func (s *Store) TierGrants(ctx context.Context, userID int64) ([]*TierGrant, error) {
	return queryAll(ctx, s.r, scanGrant, `SELECT `+grantCols+` FROM tier_grants g JOIN tiers t ON t.id = g.tier_id
		WHERE g.user_id = ? ORDER BY g.starts_at DESC, g.id DESC`, userID)
}

// TierGrants is Store.TierGrants inside a transaction.
func (tx *Tx) TierGrants(ctx context.Context, userID int64) ([]*TierGrant, error) {
	return queryAll(ctx, tx, scanGrant, `SELECT `+grantCols+` FROM tier_grants g JOIN tiers t ON t.id = g.tier_id
		WHERE g.user_id = ? ORDER BY g.starts_at DESC, g.id DESC`, userID)
}

// LatestGrantEnd is the latest end of the user's grants that are not
// revoked and end after now (zero = none): a new grant of the same kind
// starts there, so a month of Business given during a trial is added after
// it instead of overlapping.
func (tx *Tx) LatestGrantEnd(ctx context.Context, userID, tierID int64, now time.Time) (time.Time, error) {
	var end sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT max(ends_at) FROM tier_grants WHERE user_id = ? AND tier_id = ? AND revoked_at = 0 AND ends_at > ?`,
		userID, tierID, now.UnixMilli()).Scan(&end)
	if err != nil || !end.Valid {
		return time.Time{}, err
	}
	return time.UnixMilli(end.Int64).UTC(), nil
}

// RefreshGrantQuota brings users.quota_bytes in line with the account's
// grants at now: while a grant applies (EffectiveTier is not the base tier),
// quota_grant_bytes is the difference between the grant tier's quota and
// the base tier's (never below 0; nothing when either tier, or the account,
// has no quota), else 0, and quota_bytes moves by the change. Taking grant
// storage back never leaves quota_bytes at 0 (which means unlimited): an
// account whose storage was handed to its team mailboxes keeps 1 byte, i.e.
// is over quota like any account after a downgrade. Grant storage is never
// given to the mailboxes on the account's domains (MovePoolQuota); what was
// given before that rule is taken back from them (takeBackGivenGrant).
func (tx *Tx) RefreshGrantQuota(ctx context.Context, userID int64, now time.Time) error {
	var quota, gb, baseID, baseQuota int64
	if err := tx.QueryRowContext(ctx, `SELECT u.quota_bytes, u.quota_grant_bytes, u.tier_id, t.quota_bytes
		FROM users u JOIN tiers t ON t.id = u.tier_id WHERE u.id = ?`, userID).Scan(&quota, &gb, &baseID, &baseQuota); err != nil {
		return notFound(err)
	}
	eff, err := tx.EffectiveTier(ctx, userID, now)
	if err != nil {
		return err
	}
	want := int64(0)
	if quota > 0 && eff.ID != baseID && eff.QuotaBytes > 0 && baseQuota > 0 {
		want = max(eff.QuotaBytes-baseQuota, 0)
	}
	if quota == 0 {
		// Unlimited: nothing to add, nothing to keep.
		want = 0
	}
	d := want - gb
	if d == 0 {
		return nil
	}
	next := quota
	if quota > 0 {
		next = max(quota+d, 1)
		if short := 1 - (quota + d); short > 0 {
			if err := tx.takeBackGivenGrant(ctx, userID, short); err != nil {
				return err
			}
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE users SET quota_grant_bytes = ?, quota_bytes = ?, updated_at = ? WHERE id = ?`,
		want, next, tx.Now(), userID)
	return err
}

// MovePoolQuota moves storage between a domain owner and one of the
// mailboxes on the owner's domains (the domains storage pool), in one
// transaction: the owner's quota_bytes changes by ownerDelta, relative to
// the stored value, so a plan grant that starts or ends meanwhile
// (RefreshGrantQuota, which moves quota_bytes and quota_grant_bytes
// together) is never overwritten; and when mailboxID is not 0, that
// mailbox's quota becomes mailboxQuota. Storage is only ever given out of
// the owner's base storage (quota_bytes - quota_grant_bytes: the base
// tier's quota plus the bonus, less what was given out already), never out
// of a grant's: taking it must leave that above 0, else ErrQuotaExceeded
// and nothing changes. An owner without a quota (unlimited) has no pool.
func (s *Store) MovePoolQuota(ctx context.Context, ownerID, ownerDelta, mailboxID, mailboxQuota int64) error {
	return s.Write(ctx, func(tx *Tx) error {
		if ownerDelta != 0 {
			res, err := tx.ExecContext(ctx, `UPDATE users SET quota_bytes = quota_bytes + ?1, updated_at = ?2
				WHERE id = ?3 AND quota_bytes > 0 AND (?1 >= 0 OR quota_bytes - quota_grant_bytes + ?1 > 0)`,
				ownerDelta, tx.Now(), ownerID)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return ErrQuotaExceeded
			}
		}
		if mailboxID != 0 {
			res, err := tx.ExecContext(ctx, `UPDATE users SET quota_bytes = ?, updated_at = ? WHERE id = ?`, mailboxQuota, tx.Now(), mailboxID)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return ErrNotFound
			}
		}
		return nil
	})
}

// takeBackGivenGrant handles grant storage that was handed to the mailboxes
// on the owner's domains (possible in v1.14.0, where the pool counted
// the grant): when the grant's storage is taken back, short bytes more than
// the owner's own quota holds. They are taken from those mailboxes'
// quotas, the largest first, never below 1 byte (0 would mean unlimited):
// nothing is deleted, a mailbox may be over its quota, as after a
// downgrade. So no grant storage outlives the grant in a mailbox.
func (tx *Tx) takeBackGivenGrant(ctx context.Context, ownerID, short int64) error {
	type mb struct{ id, quota int64 }
	list, err := queryAll(ctx, tx, func(row interface{ Scan(...any) error }) (*mb, error) {
		var m mb
		return &m, row.Scan(&m.id, &m.quota)
	}, `SELECT u.id, u.quota_bytes FROM users u WHERE u.id <> ?1 AND u.quota_bytes > 1 AND u.id IN (
		SELECT a.user_id FROM addresses a JOIN domains d ON d.id = a.domain_id
		 WHERE d.kind = 'user' AND d.owner_user_id = ?1 AND a.kind = 'mailbox' AND a.user_id IS NOT NULL)
		ORDER BY u.quota_bytes DESC, u.id`, ownerID)
	if err != nil {
		return err
	}
	for _, m := range list {
		if short <= 0 {
			break
		}
		take := min(short, m.quota-1)
		if _, err := tx.ExecContext(ctx, `UPDATE users SET quota_bytes = quota_bytes - ?, updated_at = ? WHERE id = ?`, take, tx.Now(), m.id); err != nil {
			return err
		}
		short -= take
	}
	return nil
}

// SyncGrantQuotas runs RefreshGrantQuota for every account whose grant
// storage may be out of date at now: one with grant storage, or with a
// grant in force. A worker calls it every minute, so a grant that starts or
// ends by the clock (no event) changes the storage within a minute. Returns
// how many accounts were looked at.
func (s *Store) SyncGrantQuotas(ctx context.Context, now time.Time) (int, error) {
	ms := now.UnixMilli()
	rows, err := s.r.QueryContext(ctx, `SELECT id FROM users WHERE quota_grant_bytes <> 0
		UNION SELECT user_id FROM tier_grants WHERE revoked_at = 0 AND starts_at <= ? AND ends_at > ?`, ms, ms)
	if err != nil {
		return 0, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(ids) == 0 {
		return 0, err
	}
	err = s.Write(ctx, func(tx *Tx) error {
		for _, id := range ids {
			if err := tx.RefreshGrantQuota(ctx, id, now); err != nil && !errors.Is(err, ErrNotFound) {
				return err
			}
		}
		return nil
	})
	return len(ids), err
}
