package booking

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"uplancemail/internal/store"
)

// defaultMaxPages is the cap of tiers without a booking_tier_limits row: the
// instance setting booking.max_pages (-1 = unlimited), else DefaultMaxPages.
func defaultMaxPages(ctx context.Context, st *store.Store) int64 {
	if v, ok, err := st.GetSetting(ctx, SettingMaxPages); err == nil && ok {
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && n >= store.Unlimited {
			return n
		}
	}
	return DefaultMaxPages
}

// AllMaxPages returns the cap of every tier that has its own, and the cap of
// the others. -1 = unlimited. For /admin/tiers.
func AllMaxPages(ctx context.Context, st *store.Store) (map[int64]int64, int64, error) {
	rows, err := st.Reader().QueryContext(ctx, `SELECT tier_id, max_pages FROM booking_tier_limits`)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := map[int64]int64{}
	for rows.Next() {
		var id, n int64
		if err := rows.Scan(&id, &n); err != nil {
			return nil, 0, err
		}
		out[id] = n
	}
	return out, defaultMaxPages(ctx, st), rows.Err()
}

// SetMaxPages stores the cap of a tier (-1 = unlimited).
func SetMaxPages(ctx context.Context, st *store.Store, tierID, n int64) error {
	if n < store.Unlimited {
		return fmt.Errorf("%w: max booking pages must be -1 (unlimited) or >= 0", store.ErrInvalid)
	}
	return st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO booking_tier_limits (tier_id, max_pages) VALUES (?, ?)
			ON CONFLICT (tier_id) DO UPDATE SET max_pages = excluded.max_pages`, tierID, n)
		if err != nil && strings.Contains(err.Error(), "FOREIGN KEY") {
			return fmt.Errorf("%w: tier", store.ErrNotFound)
		}
		return err
	})
}

// MaxPages is the cap of a tier (for the pricing page and the account).
func MaxPages(ctx context.Context, st *store.Store, tierID int64) (int64, error) {
	var n int64
	err := st.Reader().QueryRowContext(ctx, `SELECT max_pages FROM booking_tier_limits WHERE tier_id = ?`, tierID).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return defaultMaxPages(ctx, st), nil
	}
	return n, err
}

// UserMaxPages is the booking-page limit of a user: that of their effective
// tier, which a plan grant may raise (store/grants.go). After the grant ends
// the pages beyond the limit stay but take no bookings (overLimit).
func UserMaxPages(ctx context.Context, st *store.Store, userID int64) (int64, error) {
	tierID, err := st.EffectiveTierID(ctx, userID)
	if err != nil {
		return 0, err
	}
	return MaxPages(ctx, st, tierID)
}
