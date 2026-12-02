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
//   - a request the visitor did not confirm in time is deleted with
//     everything it held (address, sealed details and notice);
//   - the visitor's address (and their language and time zone) is deleted
//     once the slot is over; a cancellation deletes it at once;
//   - recipient counts (HMACs) after 48 hours, slug holds when they end;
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
		if err := s.updatePauses(ctx, s.now()); err != nil && ctx.Err() == nil {
			s.log.Warn("booking: bounce pauses", "err", err)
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
		if vm, err = s.visitorMessage(ctx, b, mailRemind, s.links(ctx, b), false); err != nil {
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
		if err := s.submitVisitor(ctx, tx, b, vm, submit.SourceBooking); err != nil {
			// A reminder is a courtesy: when the owner may not send
			// (limit, suspension, flag, account) it is dropped. The
			// refusals come before the queue writes anything.
			s.log.Info("booking: reminder not sent", "booking", id, "err", err)
		}
		return nil
	})
}

// purgeCounts says what a retention round removed.
type purgeCounts struct {
	Addresses, Bookings, Busy, Expired int64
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
		if res, err = tx.ExecContext(ctx, `DELETE FROM booking_bookings WHERE status = 'held' AND hold_until <= ?`, now.UnixMilli()); err != nil {
			return err
		}
		c.Expired, _ = res.RowsAffected()
		if _, err = tx.ExecContext(ctx, `DELETE FROM booking_rcpt_events WHERE at < ?`, now.Add(-48*time.Hour).UnixMilli()); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM booking_slug_holds WHERE until <= ?`, now.UnixMilli())
		return err
	})
	if c.Addresses+c.Bookings+c.Expired > 0 {
		s.log.Info("booking: retention", "addresses", c.Addresses, "bookings", c.Bookings, "expired", c.Expired)
	}
	return c, err
}
