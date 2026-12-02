package jobs

import (
	"context"
	"time"

	"uplancemail/internal/store"
)

// Retention: an application is kept only while the team may still need it
// (the privacy policy states the same periods, web/src/features/legal). A
// rejected one goes 6 months after its last change, any other 12 months
// after it. The posting stays.
const (
	rejectedRetention = 183 * 24 * time.Hour
	idleRetention     = 365 * 24 * time.Hour
	retentionEvery    = time.Hour
)

// purge deletes the applications past their period at now and reports how many.
func (s *service) purge(ctx context.Context, now time.Time) (int64, error) {
	ms := func(d time.Duration) int64 { return now.Add(-d).UnixMilli() }
	var n int64
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM job_applications
			WHERE (status = 'rejected' AND updated_at < ?) OR updated_at < ?`, ms(rejectedRetention), ms(idleRetention))
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return n, err
}

func (s *service) runRetention(ctx context.Context) {
	t := time.NewTicker(retentionEvery)
	defer t.Stop()
	for {
		if n, err := s.purge(ctx, s.now()); err != nil {
			if ctx.Err() == nil {
				s.log.Warn("jobs: retention", "err", err)
			}
		} else if n > 0 {
			s.log.Info("jobs: old applications deleted", "applications", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
