package dmarcreports

import (
	"context"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/store"
)

// Retention of stored reports: setting dmarcreports.retention_days (default
// 90, at most 365). Reports (DMARC and TLS-RPT) are deleted by the time they
// were stored; their records, policies and failure details cascade. The
// reverse DNS cache keeps only the IPs a stored record still names: an IP
// address is personal data and must not outlive the reports it came from.
const (
	SettingRetention = "dmarcreports.retention_days"
	DefaultRetention = 90
	MaxRetention     = 365
)

func (s *service) retentionDays(ctx context.Context) int {
	v, ok, err := s.st.GetSetting(ctx, SettingRetention)
	if err != nil || !ok {
		return DefaultRetention
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 1 {
		return DefaultRetention
	}
	return min(n, MaxRetention)
}

// prune deletes reports stored longer ago than the retention, in small
// transactions so the single store writer is never held for long.
func (s *service) prune(ctx context.Context, now time.Time) {
	const chunk = 500
	cut := now.AddDate(0, 0, -s.retentionDays(ctx)).UnixMilli()
	for _, table := range []string{"dmarcreports_reports", "dmarcreports_tls_reports"} {
		for ctx.Err() == nil {
			var n int64
			err := s.st.Write(ctx, func(tx *store.Tx) error {
				res, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE id IN (SELECT id FROM `+table+` WHERE received_at < ? LIMIT ?)`, cut, chunk)
				if err != nil {
					return err
				}
				n, _ = res.RowsAffected()
				return nil
			})
			if err != nil {
				s.a.Log.Warn("dmarcreports: prune failed", "table", table, "err", err)
				break
			}
			if n < chunk {
				break
			}
		}
	}
	for ctx.Err() == nil {
		var n int64
		err := s.st.Write(ctx, func(tx *store.Tx) error {
			res, err := tx.ExecContext(ctx, `DELETE FROM dmarcreports_rdns WHERE ip IN (SELECT n.ip FROM dmarcreports_rdns n
				WHERE NOT EXISTS (SELECT 1 FROM dmarcreports_records r WHERE r.source_ip = n.ip) LIMIT ?)`, chunk)
			if err != nil {
				return err
			}
			n, _ = res.RowsAffected()
			return nil
		})
		if err != nil {
			s.a.Log.Warn("dmarcreports: prune failed", "table", "dmarcreports_rdns", "err", err)
			break
		}
		if n < chunk {
			break
		}
	}
}
