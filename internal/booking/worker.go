package booking

import (
	"context"
	"errors"
	"time"

	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// workerEvery is how often reminders and retention run.
const workerEvery = time.Minute

// runWorker sends the reminders that are due and applies the retention:
//
//   - the visitor's address (and their language and time zone) is deleted
//     once the slot is over; a cancellation deletes it at once;
//   - a booking row (time, status and the sealed details) is deleted 90
//     days after the slot; the owner's sealed notice stays in their mailbox;
//   - uploaded busy times are deleted a day after they ended.
func (s *service) runWorker(ctx context.Context) {
	t := time.NewTicker(workerEvery)
	defer t.Stop()
	for {
		if err := s.remind(ctx, s.now()); err != nil && ctx.Err() == nil {
			s.log.Warn("booking: reminders", "err", err)
		}
		if _, err := s.purge(ctx, s.now()); err != nil && ctx.Err() == nil {
			s.log.Warn("booking: retention", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// remind sends the due reminders (24 hours before the slot, for bookings
// made more than 26 hours ahead), at most 50 a round.
func (s *service) remind(ctx context.Context, now time.Time) error {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT id FROM booking_bookings WHERE reminder_due IS NOT NULL AND reminder_due <= ?
		AND status = 'confirmed' ORDER BY reminder_due LIMIT 50`, now.UnixMilli())
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		if err := s.remindOne(ctx, id, now); err != nil {
			return err
		}
	}
	return nil
}

func (s *service) remindOne(ctx context.Context, id int64, now time.Time) error {
	b, err := loadInfo(ctx, s.st.Reader(), `b.id = ?`, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	var vm *store.Prepared
	if b.status == statusConfirmed && b.start.After(now) {
		if vm, err = s.visitorMessage(ctx, b, "remind", "", false); err != nil {
			return err
		}
		if vm != nil {
			defer vm.Close()
		}
	}
	return s.st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE booking_bookings SET reminder_due = NULL WHERE id = ? AND reminder_due IS NOT NULL
			AND status = 'confirmed'`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 || vm == nil {
			return nil
		}
		if err := s.submitVisitor(ctx, tx, b, vm); err != nil {
			// A reminder is a courtesy: over the owner's limit (or any
			// refusal) it is dropped, never retried forever.
			var le *submit.LimitError
			if errors.As(err, &le) || errors.Is(err, submit.ErrUnavailable) {
				s.log.Info("booking: reminder not sent", "booking", id, "err", err)
				return nil
			}
			return err
		}
		return nil
	})
}

// purgeCounts says what a retention round removed.
type purgeCounts struct {
	Addresses, Bookings, Busy int64
}

func (s *service) purge(ctx context.Context, now time.Time) (purgeCounts, error) {
	var c purgeCounts
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE booking_bookings SET email = NULL, lang = NULL, tz = NULL, reminder_due = NULL
			WHERE email IS NOT NULL AND end_at <= ?`, now.UnixMilli())
		if err != nil {
			return err
		}
		c.Addresses, _ = res.RowsAffected()
		if res, err = tx.ExecContext(ctx, `DELETE FROM booking_bookings WHERE end_at < ?`, now.Add(-retainBookings).UnixMilli()); err != nil {
			return err
		}
		c.Bookings, _ = res.RowsAffected()
		if res, err = tx.ExecContext(ctx, `DELETE FROM booking_busy WHERE end_at < ?`, now.Add(-24*time.Hour).UnixMilli()); err != nil {
			return err
		}
		c.Busy, _ = res.RowsAffected()
		return nil
	})
	if c.Addresses+c.Bookings > 0 {
		s.log.Info("booking: retention", "addresses", c.Addresses, "bookings", c.Bookings)
	}
	return c, err
}
