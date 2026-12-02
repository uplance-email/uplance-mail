package diagnostics

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"uplancemail/internal/store"
)

const (
	kindServer = "server"
	kindDomain = "domain"
)

func (s *service) saveReport(ctx context.Context, kind string, r *Report) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return s.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO diagnostics_reports (kind, subject, status, report, checked_at) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (kind, subject) DO UPDATE SET status = excluded.status, report = excluded.report, checked_at = excluded.checked_at`,
			kind, r.Subject, r.Status, string(raw), r.CheckedAt.UnixMilli())
		return err
	})
}

// loadReport returns the cached report, or nil.
func (s *service) loadReport(ctx context.Context, kind, subject string) (*Report, error) {
	var raw string
	err := s.st.Reader().QueryRowContext(ctx, `SELECT report FROM diagnostics_reports WHERE kind = ? AND subject = ?`, kind, subject).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r Report
	return &r, json.Unmarshal([]byte(raw), &r)
}

// reportSummary is the status line of a cached report.
type reportSummary struct {
	Status    string
	CheckedAt time.Time
}

func (s *service) domainSummaries(ctx context.Context) (map[string]reportSummary, error) {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT subject, status, checked_at FROM diagnostics_reports WHERE kind = 'domain'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]reportSummary{}
	for rows.Next() {
		var name, st string
		var at int64
		if err := rows.Scan(&name, &st, &at); err != nil {
			return nil, err
		}
		out[name] = reportSummary{st, time.UnixMilli(at).UTC()}
	}
	return out, rows.Err()
}

// saveRun stores run (setting run.ID) and updates the listing history. It
// returns the listings that were not active before (newly listed).
func (s *service) saveRun(ctx context.Context, run *BlocklistRun) ([]ListResult, error) {
	now := run.CheckedAt.UnixMilli()
	var fresh []ListResult
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		fresh = nil
		res, err := tx.ExecContext(ctx, `INSERT INTO diagnostics_dnsbl_runs (checked_at, duration_ms, listed, unknown, clean, result) VALUES (?, ?, ?, ?, ?, '')`,
			now, run.DurationMs, run.Listed, run.Unknown, run.Clean)
		if err != nil {
			return err
		}
		if run.ID, err = res.LastInsertId(); err != nil {
			return err
		}
		raw, err := json.Marshal(run)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE diagnostics_dnsbl_runs SET result = ? WHERE id = ?`, string(raw), run.ID); err != nil {
			return err
		}
		for _, r := range run.Results {
			switch r.Status {
			case Listed:
				res, err := tx.ExecContext(ctx, `UPDATE diagnostics_dnsbl_listings SET last_seen = ?, reason = ? WHERE target = ? AND zone = ? AND cleared_at = 0`,
					now, r.Reason, r.Target, r.Zone)
				if err != nil {
					return err
				}
				if n, _ := res.RowsAffected(); n == 0 {
					if _, err := tx.ExecContext(ctx, `INSERT INTO diagnostics_dnsbl_listings (target, kind, zone, reason, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?)`,
						r.Target, r.Kind, r.Zone, r.Reason, now, now); err != nil {
						return err
					}
					fresh = append(fresh, r)
				}
			case Clean:
				if _, err := tx.ExecContext(ctx, `UPDATE diagnostics_dnsbl_listings SET cleared_at = ? WHERE target = ? AND zone = ? AND cleared_at = 0`,
					now, r.Target, r.Zone); err != nil {
					return err
				}
			}
		}
		cut := run.CheckedAt.Add(-90 * 24 * time.Hour).UnixMilli()
		if _, err := tx.ExecContext(ctx, `DELETE FROM diagnostics_dnsbl_runs WHERE checked_at < ?`, cut); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM diagnostics_dnsbl_listings WHERE cleared_at > 0 AND cleared_at < ?`,
			run.CheckedAt.Add(-365*24*time.Hour).UnixMilli())
		return err
	})
	return fresh, err
}

func (s *service) latestRun(ctx context.Context) (*BlocklistRun, error) {
	var raw string
	err := s.st.Reader().QueryRowContext(ctx, `SELECT result FROM diagnostics_dnsbl_runs ORDER BY id DESC LIMIT 1`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r BlocklistRun
	return &r, json.Unmarshal([]byte(raw), &r)
}

// RunSummary is one history row.
type RunSummary struct {
	ID         int64     `json:"id"`
	CheckedAt  time.Time `json:"checkedAt"`
	DurationMs int64     `json:"durationMs"`
	Listed     int       `json:"listed"`
	Unknown    int       `json:"unknown"`
	Clean      int       `json:"clean"`
}

func (s *service) runHistory(ctx context.Context, limit int) ([]RunSummary, error) {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT id, checked_at, duration_ms, listed, unknown, clean FROM diagnostics_dnsbl_runs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RunSummary{}
	for rows.Next() {
		var r RunSummary
		var at int64
		if err := rows.Scan(&r.ID, &at, &r.DurationMs, &r.Listed, &r.Unknown, &r.Clean); err != nil {
			return nil, err
		}
		r.CheckedAt = time.UnixMilli(at).UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

// Listing is one listing episode.
type Listing struct {
	ID        int64      `json:"id"`
	Target    string     `json:"target"`
	Kind      string     `json:"kind"`
	Zone      string     `json:"zone"`
	Reason    string     `json:"reason"`
	FirstSeen time.Time  `json:"firstSeen"`
	LastSeen  time.Time  `json:"lastSeen"`
	ClearedAt *time.Time `json:"clearedAt"`
	DelistURL string     `json:"delistUrl"`
}

func (s *service) listings(ctx context.Context, limit int) ([]Listing, error) {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT id, target, kind, zone, reason, first_seen, last_seen, cleared_at
		FROM diagnostics_dnsbl_listings ORDER BY cleared_at = 0 DESC, last_seen DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Listing{}
	for rows.Next() {
		var l Listing
		var first, last, cleared int64
		if err := rows.Scan(&l.ID, &l.Target, &l.Kind, &l.Zone, &l.Reason, &first, &last, &cleared); err != nil {
			return nil, err
		}
		l.FirstSeen, l.LastSeen = time.UnixMilli(first).UTC(), time.UnixMilli(last).UTC()
		if cleared > 0 {
			t := time.UnixMilli(cleared).UTC()
			l.ClearedAt = &t
		}
		l.DelistURL = delistURL(l.Zone, l.Target)
		out = append(out, l)
	}
	return out, rows.Err()
}
