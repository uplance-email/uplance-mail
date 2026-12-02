package store

import (
	"context"
	"fmt"
	"strconv"

	"uplancemail/internal/accountnum"
)

// Steps that run after the SQL migrations (of core and of every feature),
// on every start, under the writer lock (see migrate). Each is cheap when
// there is nothing to do.
//
//   - assignAccountNumbers gives every user without one an account number
//     (users that existed before core migration 0003). Numbers come from
//     crypto/rand, which SQL cannot call.
//   - vacuumForPrivacy runs VACUUM once (per privacyVacuumVersion), so the
//     IP addresses that the migrations dropped (core 0003, logs 0002,
//     inbound 0003, outbound 0005, webmail 0005) do not linger in free pages
//     of the database file or in the write-ahead log. Every connection also
//     has secure_delete on (see Open), which overwrites deleted content from
//     then on.

// privacyVacuumVersion is bumped when a new migration drops personal data
// whose old pages should be wiped with another VACUUM.
const privacyVacuumVersion = 1

// settingPrivacyVacuum records the last privacyVacuumVersion that ran.
const settingPrivacyVacuum = "core.privacy_vacuum"

func (s *Store) postMigrate(ctx context.Context, fresh bool) error {
	if err := s.assignAccountNumbers(ctx); err != nil {
		return err
	}
	return s.vacuumForPrivacy(ctx, fresh)
}

func (s *Store) assignAccountNumbers(ctx context.Context) error {
	n := 0
	_, err := s.writeLocked(ctx, func(tx *Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id FROM users WHERE account_number = ''`)
		if err != nil {
			return err
		}
		var ids []int64
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, id := range ids {
			for try := 0; ; try++ {
				_, err := tx.ExecContext(ctx, `UPDATE users SET account_number = ? WHERE id = ?`, accountnum.New(), id)
				if err == nil {
					break
				}
				if !isUniqueViolation(err) || try >= 3 {
					return fmt.Errorf("store: account number for user %d: %w", id, err)
				}
			}
			n++
		}
		return nil
	})
	if err == nil && n > 0 {
		s.log.Info("assigned account numbers", "users", n)
	}
	return err
}

func (s *Store) vacuumForPrivacy(ctx context.Context, fresh bool) error {
	var v string
	_ = s.w.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, settingPrivacyVacuum).Scan(&v)
	if done, _ := strconv.Atoi(v); done >= privacyVacuumVersion {
		return nil
	}
	if !fresh {
		// VACUUM rebuilds the file from the live rows only; secure_delete makes
		// SQLite zero what it frees on the way. It cannot run in a transaction.
		if _, err := s.w.ExecContext(ctx, `VACUUM`); err != nil {
			return fmt.Errorf("store: vacuum: %w", err)
		}
		// Old pages may also sit in the write-ahead log until a checkpoint.
		if _, err := s.w.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			return fmt.Errorf("store: checkpoint: %w", err)
		}
		s.log.Info("vacuumed the database to wipe removed personal data")
	}
	_, err := s.writeLocked(ctx, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
			ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
			settingPrivacyVacuum, strconv.Itoa(privacyVacuumVersion), tx.Now())
		return err
	})
	return err
}
