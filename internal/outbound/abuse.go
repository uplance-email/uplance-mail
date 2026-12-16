package outbound

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"uplancemail/internal/events"
	"uplancemail/internal/notices"
	"uplancemail/internal/store"
)

// checkBounceRate flags a user whose recipients bounce too often within 24
// hours: a strong sign of a compromised account or a bought address list,
// and the fastest way to get the server's IP blocklisted.
func (q *Queue) checkBounceRate(ctx context.Context, userID int64) {
	since := q.now().Add(-24 * time.Hour)
	bounces, err := q.st.CountRateEvents(ctx, bounceBucket(userID), since)
	if err != nil || bounces < q.opts.BounceMin {
		return
	}
	sent, err := q.st.CountRateEvents(ctx, sendBucket(userID), since)
	if err != nil {
		return
	}
	// Pool mail is counted in a bucket of its own (checkUser); its bounces
	// land here as well, so its sends count too.
	pooled, err := q.st.CountRateEvents(ctx, poolSendBucket(userID), since)
	if err != nil {
		return
	}
	sent += pooled
	ratio := float64(bounces) / float64(max(sent, 1))
	if ratio <= q.opts.BounceRate {
		return
	}
	now := q.now()
	reason := fmt.Sprintf("bounce rate %.0f%% (%d of %d recipients in 24h)", ratio*100, bounces, sent)
	flagged := false
	err = q.st.Write(ctx, func(tx *store.Tx) error {
		var cleared int64
		err := tx.QueryRowContext(ctx, `SELECT cleared_at FROM outbound_flags WHERE user_id = ?`, userID).Scan(&cleared)
		switch {
		case err == sql.ErrNoRows:
		case err != nil:
			return err
		case cleared == 0:
			return nil // already flagged
		case now.Sub(time.UnixMilli(cleared)) < 24*time.Hour:
			return nil // an admin looked at it recently
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO outbound_flags (user_id, reason, bounces, sent, flagged_at, cleared_at)
			VALUES (?, ?, ?, ?, ?, 0) ON CONFLICT (user_id) DO UPDATE SET reason = excluded.reason, bounces = excluded.bounces,
			sent = excluded.sent, flagged_at = excluded.flagged_at, cleared_at = 0`, userID, reason, bounces, sent, now.UnixMilli()); err != nil {
			return err
		}
		if err := tx.Audit(ctx, store.AuditEntry{UserID: userID, Actor: "system", Action: "outbound.flagged", Target: fmt.Sprint(userID),
			Detail: map[string]any{"bounces": bounces, "sent": sent, "hold": q.opts.HoldFlagged}}); err != nil {
			return err
		}
		mods, err := moderatorIDs(ctx, tx, userID) // who reviews bounce flags (and may act on userID)
		if err != nil {
			return err
		}
		for _, id := range mods {
			tx.Emit(events.Event{Type: EventFlagged, UserID: id, Data: map[string]any{"userId": userID, "reason": reason}})
		}
		// The account learns it too, with what to fix (once per flag:
		// the row above stays until an admin clears it).
		if _, err := notices.Add(ctx, tx, notices.Notice{UserID: userID, Kind: notices.KindBounceFlagged, Ref: fmt.Sprintf("bounces:%d", userID),
			Facts: notices.Facts{At: now, Bounces: int(bounces), Sent: int(sent), Held: q.opts.HoldFlagged}}); err != nil {
			return err
		}
		flagged = true
		return nil
	})
	if err != nil {
		q.log.Warn("bounce flag write failed", "user", userID, "err", err)
	} else if flagged {
		q.log.Warn("user flagged for high bounce rate", "user", userID, "reason", reason, "hold", q.opts.HoldFlagged)
	}
}
