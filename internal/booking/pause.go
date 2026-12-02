package booking

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/events"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// Bounce pause (booking review N1). Request mails go to addresses nobody
// has verified, so their bounces never count against the owner's own
// mail: the outbound queue records them in submit.BookingBounceBucket.
// When an owner's request mails bounced booking.bounce_pause times (default
// 5) in 24 hours, their booking pages take no requests until the count
// falls below again; the owner (a notice in their inbox) and the
// administrators (alert "booking.paused") are told once per pause.
const (
	SettingBouncePause  = "booking.bounce_pause"
	defaultBouncePause  = 5
	EventPaused         = events.Type("booking.paused")
	bounceWindow        = 24 * time.Hour
	bucketPrefixBounces = "outbound:booking:"
)

// bouncePaused reports whether the owner's booking requests are paused.
func bouncePaused(ctx context.Context, q queryer, userID int64) (bool, error) {
	var one int
	err := q.QueryRowContext(ctx, `SELECT 1 FROM booking_paused WHERE user_id = ?`, userID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// updatePauses starts and ends pauses from the bounce counts (worker).
func (s *service) updatePauses(ctx context.Context, now time.Time) error {
	limit := s.setting(ctx, SettingBouncePause, defaultBouncePause)
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT bucket, count(*) FROM rate_limit_events WHERE bucket LIKE ? AND at > ?
		GROUP BY bucket`, bucketPrefixBounces+"%", now.Add(-bounceWindow).UnixMilli())
	if err != nil {
		return err
	}
	over := map[int64]int{}
	for rows.Next() {
		var bucket string
		var n int
		if rows.Scan(&bucket, &n) != nil {
			continue
		}
		id, err := strconv.ParseInt(strings.TrimPrefix(bucket, bucketPrefixBounces), 10, 64)
		if err == nil && n >= limit && bucket == submit.BookingBounceBucket(id) {
			over[id] = n
		}
	}
	rows.Close()
	var started []int64
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		started = started[:0]
		cur := map[int64]bool{}
		rs, err := tx.QueryContext(ctx, `SELECT user_id FROM booking_paused`)
		if err != nil {
			return err
		}
		for rs.Next() {
			var id int64
			if rs.Scan(&id) == nil {
				cur[id] = true
			}
		}
		rs.Close()
		for id := range cur {
			if _, still := over[id]; !still {
				if _, err := tx.ExecContext(ctx, `DELETE FROM booking_paused WHERE user_id = ?`, id); err != nil {
					return err
				}
			}
		}
		for id, n := range over {
			if cur[id] {
				continue
			}
			res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO booking_paused (user_id, bounces, since)
				SELECT id, ?, ? FROM users WHERE id = ?`, n, now.UnixMilli(), id)
			if err != nil {
				return err
			}
			if k, _ := res.RowsAffected(); k > 0 {
				started = append(started, id)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, id := range started {
		s.log.Warn("booking: requests paused after bounces", "user", id, "bounces", over[id])
		s.toAdmins(ctx, EventPaused, map[string]any{"userId": id, "bounces": over[id]})
		if err := s.pauseNotice(ctx, id, over[id]); err != nil {
			s.log.Warn("booking: pause notice not filed", "user", id, "err", err)
		}
	}
	return nil
}

// toAdmins publishes typ to every active administrator (one alert in
// internal/notify).
func (s *service) toAdmins(ctx context.Context, typ events.Type, data map[string]any) {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT id FROM users WHERE is_admin = 1 AND status = 'active'`)
	if err != nil {
		return
	}
	defer rows.Close()
	var evs []events.Event
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			evs = append(evs, events.Event{Type: typ, UserID: id, Data: data})
		}
	}
	if len(evs) > 0 {
		s.a.Bus.Publish(evs...)
	}
}

// pauseNotice files a notice about the pause into the owner's inbox.
func (s *service) pauseNotice(ctx context.Context, userID int64, bounces int) error {
	u, err := s.st.UserByID(ctx, userID)
	if err != nil {
		return err
	}
	inbox, err := s.st.MailboxBySpecialUse(ctx, userID, store.SpecialInbox)
	if err != nil {
		return err
	}
	n := strconv.Itoa(bounces)
	subject := "Buchungsseiten pausiert"
	body := "Bestätigungsanfragen deiner Buchungsseiten sind " + n + "-mal in 24 Stunden unzustellbar zurückgekommen. " +
		"Das deutet darauf hin, dass jemand Fantasieadressen in deine Seiten einträgt. Deine Seiten nehmen deshalb vorübergehend " +
		"keine Anfragen an, bis die Zahl in den letzten 24 Stunden wieder sinkt. Dein eigener Mailversand ist davon nicht betroffen; " +
		"bestätigte Buchungen bleiben bestehen.\n\nBuchungsseiten: " + s.manageURL() + "\n"
	if s.ownerLang(ctx, userID) == langEN {
		subject = "Booking pages paused"
		body = "Confirmation requests from your booking pages bounced " + n + " times in 24 hours. This suggests someone is entering made-up " +
			"addresses on your pages. Your pages therefore take no requests for now, until the number in the last 24 hours drops again. " +
			"Your own mail is not affected; confirmed bookings stay.\n\nBooking pages: " + s.manageURL() + "\n"
	}
	now := s.now()
	raw := mailMsg{to: u.Email, subject: subject, body: body}.render(s.noticeDomain(ctx), now)
	p, err := s.st.PrepareMessage(ctx, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	defer p.Close()
	sp, err := s.st.SealFor(ctx, p, userID)
	if err != nil {
		return err
	}
	if sp != p {
		defer sp.Close()
	}
	return s.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.AppendMessage(ctx, store.AppendParams{MailboxID: inbox.ID, Message: sp, IgnoreQuota: true})
		return err
	})
}
