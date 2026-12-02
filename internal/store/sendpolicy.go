package store

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"strings"
)

// Sending pools and trusted senders (migration 0011, docs/BULK.md). The
// store only keeps the names; which addresses a pool has is configuration
// of the outbound module (UPLANCEMAIL_OUTBOUND_POOLS), and the outbound
// module decides per message whether a pool applies (a sender domain of the
// customer's own) and what "trusted" changes in its spam scan.

// poolNameRe is the form of a pool name (the same rule as the outbound
// configuration parser).
var poolNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// ValidPoolName reports whether name can name a sending pool.
func ValidPoolName(name string) bool { return poolNameRe.MatchString(name) }

// SendPolicy is how an account's outgoing mail leaves the server.
type SendPolicy struct {
	// Pool is the effective pool: the user's own setting, else the tier's;
	// "" = the main address.
	Pool string
	// UserPool is the user's own setting: nil = the tier's, "" = the main
	// address whatever the tier says.
	UserPool *string
	// TierPool is the tier's pool ("" = the main address).
	TierPool string
	// Trusted: the outbound spam scan leaves out the bulk, campaign and
	// new-account scores for this account.
	Trusted bool
}

// SendPolicy returns a user's sending pool and trusted flag (ErrNotFound if
// there is no such user).
func (s *Store) SendPolicy(ctx context.Context, userID int64) (SendPolicy, error) {
	return sendPolicy(ctx, s.r, userID)
}

func sendPolicy(ctx context.Context, q queryer, userID int64) (SendPolicy, error) {
	var p SendPolicy
	var own, tier sql.NullString
	err := q.QueryRowContext(ctx, `SELECT u.send_pool, t.send_pool, u.trusted_sender FROM users u
		LEFT JOIN tiers t ON t.id = u.tier_id WHERE u.id = ?`, userID).Scan(&own, &tier, &p.Trusted)
	if err != nil {
		return SendPolicy{}, notFound(err)
	}
	p.TierPool = tier.String
	p.Pool = p.TierPool
	if own.Valid {
		v := own.String
		p.UserPool, p.Pool = &v, v
	}
	return p, nil
}

// SetUserSendPool sets the user's own pool: nil = the tier's, "" = the main
// address, else a pool name (the caller checks that the pool exists).
func (s *Store) SetUserSendPool(ctx context.Context, userID int64, pool *string) error {
	if pool != nil && *pool != "" && !ValidPoolName(*pool) {
		return fmt.Errorf("%w: pool name", ErrInvalid)
	}
	return s.execOne(ctx, `UPDATE users SET send_pool = ?, updated_at = ? WHERE id = ?`, nullStr(pool), s.now().UnixMilli(), userID)
}

// SetTierSendPool sets the pool of a tier's users ("" = the main address).
func (s *Store) SetTierSendPool(ctx context.Context, tierID int64, pool string) error {
	if pool != "" && !ValidPoolName(pool) {
		return fmt.Errorf("%w: pool name", ErrInvalid)
	}
	var v any
	if pool != "" {
		v = pool
	}
	return s.execOne(ctx, `UPDATE tiers SET send_pool = ? WHERE id = ?`, v, tierID)
}

// SetTrustedSender sets or clears the user's trusted-sender flag.
func (s *Store) SetTrustedSender(ctx context.Context, userID int64, trusted bool) error {
	return s.execOne(ctx, `UPDATE users SET trusted_sender = ?, updated_at = ? WHERE id = ?`, b2i(trusted), s.now().UnixMilli(), userID)
}

// PoolLimits are the send limits of a user's pool mail: the per-user pool
// overrides (migration 0012), else the user's normal limits. Own* are the
// overrides themselves (nil = none).
type PoolLimits struct {
	SendPerHour, SendPerDay       int64
	OwnSendPerHour, OwnSendPerDay *int64
}

// PoolLimits resolves the pool send limits of a user.
func (s *Store) PoolLimits(ctx context.Context, userID int64) (PoolLimits, error) {
	base, err := s.UserLimits(ctx, userID)
	if err != nil {
		return PoolLimits{}, err
	}
	var h, d sql.NullInt64
	if err := s.r.QueryRowContext(ctx, `SELECT pool_send_per_hour, pool_send_per_day FROM users WHERE id = ?`, userID).Scan(&h, &d); err != nil {
		return PoolLimits{}, notFound(err)
	}
	l := PoolLimits{SendPerHour: base.SendPerHour, SendPerDay: base.SendPerDay}
	if h.Valid {
		l.SendPerHour, l.OwnSendPerHour = h.Int64, &h.Int64
	}
	if d.Valid {
		l.SendPerDay, l.OwnSendPerDay = d.Int64, &d.Int64
	}
	return l, nil
}

// SetUserPoolSendLimits sets or clears (nil = the normal limits) the
// limits of a user's pool mail.
func (s *Store) SetUserPoolSendLimits(ctx context.Context, userID int64, perHour, perDay *int64) error {
	for _, v := range []*int64{perHour, perDay} {
		if v != nil && *v < Unlimited {
			return fmt.Errorf("%w: pool send limit", ErrInvalid)
		}
	}
	return s.execOne(ctx, `UPDATE users SET pool_send_per_hour = ?, pool_send_per_day = ?, updated_at = ? WHERE id = ?`,
		nullInt(perHour), nullInt(perDay), s.now().UnixMilli(), userID)
}

func nullStr(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}

// BillingUser is the account that pays for (and whose pool and suppression
// list apply to) mail of userID: the owner of the user-owned domain its
// address is on, else the account itself (internal/outbound billingUser).
func (s *Store) BillingUser(ctx context.Context, userID int64) (int64, error) {
	var kind string
	var owner int64
	err := s.r.QueryRowContext(ctx, `SELECT d.kind, COALESCE(d.owner_user_id, 0) FROM users u
		JOIN domains d ON d.name = lower(substr(u.email, instr(u.email, '@') + 1)) WHERE u.id = ?`, userID).Scan(&kind, &owner)
	if err == sql.ErrNoRows {
		return userID, nil
	} else if err != nil {
		return 0, err
	}
	if kind == DomainUser && owner > 0 {
		return owner, nil
	}
	return userID, nil
}

// BulkGrants counts the bulk sending grants ClearBulkSending took back.
type BulkGrants struct {
	Accounts   int // accounts that had any
	Pools      int // own sending pools (send_pool set to a pool)
	Trusted    int // trusted-sender flags
	PoolLimits int // own pool limits
}

// Any reports whether anything was taken back.
func (g BulkGrants) Any() bool { return g.Accounts > 0 }

// ClearBulkSending takes back what administrators granted an account for
// bulk sending (docs/BULK.md: its own sending pool, the trusted-sender
// flag, pool limits), and the same for the mailboxes on the customer
// domains it owns (they send bulk mail as the paying account). An explicit
// "main address" pool (the empty name) is no grant and stays. For internal/billing,
// when a plan that allowed bulk sending ends.
func (tx *Tx) ClearBulkSending(ctx context.Context, userID int64) (BulkGrants, error) {
	var g BulkGrants
	rows, err := tx.QueryContext(ctx, `SELECT id, COALESCE(send_pool, '') <> '', trusted_sender,
		pool_send_per_hour IS NOT NULL OR pool_send_per_day IS NOT NULL FROM users
		WHERE id = ?1 OR lower(substr(email, instr(email, '@') + 1)) IN
			(SELECT name FROM domains WHERE kind = 'user' AND owner_user_id = ?1)`, userID)
	if err != nil {
		return g, err
	}
	var ids []any
	for rows.Next() {
		var id int64
		var pool, trusted, limits bool
		if err := rows.Scan(&id, &pool, &trusted, &limits); err != nil {
			rows.Close()
			return g, err
		}
		if !pool && !trusted && !limits {
			continue
		}
		g.Accounts++
		g.Pools += b2i(pool)
		g.Trusted += b2i(trusted)
		g.PoolLimits += b2i(limits)
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(ids) == 0 {
		return g, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE users SET send_pool = CASE WHEN send_pool <> '' THEN NULL ELSE send_pool END,
		trusted_sender = 0, pool_send_per_hour = NULL, pool_send_per_day = NULL, updated_at = ?
		WHERE id IN (`+strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")+`)`, append([]any{tx.Now()}, ids...)...)
	return g, err
}
