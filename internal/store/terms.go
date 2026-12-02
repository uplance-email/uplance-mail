package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// TermsAcceptance is the proof that an account accepted a version of the
// terms of use (core migration 0014): the version and the time, nothing
// else.
type TermsAcceptance struct {
	Version    string
	AcceptedAt time.Time
}

// RecordTermsAcceptance stores that userID accepted the terms of use in
// version at the time at. A second acceptance of the same version keeps the
// first time.
func (tx *Tx) RecordTermsAcceptance(ctx context.Context, userID int64, version string, at time.Time) error {
	version = strings.TrimSpace(version)
	if userID <= 0 || version == "" || len(version) > 40 {
		return fmt.Errorf("%w: terms acceptance", ErrInvalid)
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO user_terms (user_id, version, accepted_at) VALUES (?, ?, ?)
		ON CONFLICT (user_id, version) DO NOTHING`, userID, version, at.UnixMilli())
	return err
}

// LatestTermsAcceptance is userID's most recent acceptance, or nil when the
// account never accepted terms here (accounts made by an administrator, the
// CLI, an import, or before migration 0014).
func (s *Store) LatestTermsAcceptance(ctx context.Context, userID int64) (*TermsAcceptance, error) {
	var a TermsAcceptance
	var at int64
	err := s.r.QueryRowContext(ctx, `SELECT version, accepted_at FROM user_terms WHERE user_id = ?
		ORDER BY accepted_at DESC, version DESC LIMIT 1`, userID).Scan(&a.Version, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	a.AcceptedAt = time.UnixMilli(at).UTC()
	return &a, nil
}
