package support

import (
	"context"
	"time"

	"uplancemail/internal/store"
)

// Retention (the privacy policy, "Support"): tickets are business data the
// team reads, kept only as long as they are needed. A ticket marked spam
// goes 30 days after its last change, a solved one 12 months after, and any
// ticket untouched for 24 months; its messages and files go with it (ON
// DELETE CASCADE). Deleting an account keeps its tickets (user_id becomes
// NULL) until these periods end, as for the other business records.
const (
	spamRetention   = 30 * 24 * time.Hour
	solvedRetention = 365 * 24 * time.Hour
	idleRetention   = 2 * 365 * 24 * time.Hour
	retentionEvery  = time.Hour
)

// purge deletes what is past its period at now and reports how many tickets.
func (s *service) purge(ctx context.Context, now time.Time) (int64, error) {
	ms := func(d time.Duration) int64 { return now.Add(-d).UnixMilli() }
	var n int64
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM support_tickets
			WHERE (status = 'spam' AND updated_at < ?) OR (status = 'solved' AND updated_at < ?) OR updated_at < ?`,
			ms(spamRetention), ms(solvedRetention), ms(idleRetention))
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
				s.log.Warn("support: retention", "err", err)
			}
		} else if n > 0 {
			s.log.Info("support: old tickets deleted", "tickets", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
