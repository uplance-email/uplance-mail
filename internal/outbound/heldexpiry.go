package outbound

// Held mail does not wait forever (spamflow.go, heldconsent.go). Once an
// hour (maintain):
//
//   - expireHeld rejects held messages older than SpamSettings.HeldMaxDays
//     (default 7) like a moderator would: the recipients fail, the sender
//     gets a DSN (user mail, rejectDsn) and a statement of reasons saying
//     nobody released it in time, the blob is released (it no longer counts
//     against the queue bytes). Never while the sender may still allow a
//     review or withdraw it, nor within a day after that window.
//   - rescanHeld scans again the messages held only because the virus
//     scanner failed (reason virus=scan-error, score below the hold
//     score). Clean ones are released; anything else stays held for a
//     moderator with the new result. One scanner error ends the round, so
//     an unreachable clamd costs one timeout per hour.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"time"

	"uplancemail/internal/events"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

const (
	defaultHeldMaxDays = 7  // a week: well after the default 72-hour consent window
	maxHeldDays        = 90 // the setting's upper bound
	heldSweepBatch     = 100
	heldRescanBatch    = 20
	// heldConsentGrace keeps a held message after its consent window, so a
	// moderator has a day to decide on what the sender allowed.
	heldConsentGrace = 24 * time.Hour
)

// maintainHeld runs both sweeps (outside the maintenance transaction: they
// build DSNs and scan over the network).
func (q *Queue) maintainHeld(ctx context.Context) {
	if n, err := q.expireHeld(ctx); err != nil && ctx.Err() == nil {
		q.log.Warn("expiring held mail failed", "err", err)
	} else if n > 0 {
		q.log.Info("held mail expired unsent", "messages", n)
	}
	if n, err := q.rescanHeld(ctx); err != nil && ctx.Err() == nil {
		q.log.Warn("rescanning held mail failed", "err", err)
	} else if n > 0 {
		q.log.Info("held mail released after a virus rescan", "messages", n)
	}
}

// expireHeld rejects the held messages that waited longer than
// HeldMaxDays and reports how many.
func (q *Queue) expireHeld(ctx context.Context) (int, error) {
	set := q.spam.settings(ctx)
	days := set.HeldMaxDays
	if days <= 0 {
		days = defaultHeldMaxDays
	}
	now := q.now()
	rows, err := q.st.Reader().QueryContext(ctx, `SELECT m.id FROM outbound_messages m WHERE m.hold = 'held' AND m.created_at < ?
		AND NOT EXISTS (SELECT 1 FROM outbound_spam s WHERE s.message_id = m.id AND s.decision = '' AND s.consent = ? AND s.consent_until > ?)
		ORDER BY m.id LIMIT ?`,
		now.Add(-time.Duration(days)*24*time.Hour).UnixMilli(), consentAsked, now.Add(-heldConsentGrace).UnixMilli(), heldSweepBatch)
	if err != nil {
		return 0, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	for _, id := range ids {
		if ctx.Err() != nil {
			return n, ctx.Err()
		}
		ok, err := q.expireOne(ctx, id, set, days)
		if err != nil {
			q.log.Warn("expiring held message failed", "queue_id", id, "err", err)
			continue
		}
		if ok {
			n++
		}
	}
	return n, nil
}

func (q *Queue) expireOne(ctx context.Context, id int64, set *SpamSettings, days int) (bool, error) {
	m, err := q.loadMessage(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	diag := fmt.Sprintf("Not delivered: held for review and not released within %d days. The notice in your mailbox explains why.", days)
	var dsn *store.Prepared
	if set.RejectDSN && m.Kind == submit.KindUser && m.MailFrom != "" && m.BlobID != 0 {
		rcpts, err := q.queuedRcpts(ctx, id)
		if err != nil {
			return false, err
		}
		if len(rcpts) > 0 {
			if dsn, err = q.rejectDSN(ctx, m, rcpts, diag); err != nil {
				q.log.Error("building DSN for expired held mail failed", "queue_id", id, "err", err)
			}
			if dsn != nil {
				defer dsn.Close()
			}
		}
	}
	done := false
	now := q.now()
	err = q.st.Write(ctx, func(tx *store.Tx) error {
		done = false
		spamID, held, err := stillHeld(ctx, tx, id)
		if err != nil || !held {
			return err
		}
		s, err := openHeld(ctx, tx, id)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if s != nil && s.awaitingSender(now.Add(-heldConsentGrace)) {
			return nil // the window was extended meanwhile
		}
		if s != nil {
			if err := q.rejectNotice(ctx, tx, id, s, "", days); err != nil {
				return err
			}
		}
		if err := q.failQueued(ctx, tx, id, diag, dsn); err != nil {
			return err
		}
		if spamID > 0 {
			if _, err := tx.ExecContext(ctx, `UPDATE outbound_spam SET decision = 'rejected', subject = '', decided_by = 0, decided_at = ? WHERE id = ?`,
				now.UnixMilli(), spamID); err != nil {
				return err
			}
		}
		shown := m.UserID
		if s != nil {
			shown = s.shownUser()
		} else if m.Hidden {
			shown = 0
		}
		if err := tx.Audit(ctx, store.AuditEntry{UserID: shown, Actor: "system", Action: "outbound.held_expired", Target: fmt.Sprint(id),
			Detail: map[string]any{"days": days, "dsn": dsn != nil}}); err != nil {
			return err
		}
		mods, err := moderatorIDs(ctx, tx, shown)
		if err != nil {
			return err
		}
		for _, a := range mods {
			tx.Emit(events.Event{Type: EventHeld, UserID: a, Data: map[string]any{"queueId": id, "expired": true}})
		}
		done = true
		return nil
	})
	return done, err
}

// stillHeld is heldEntry for the sweeps: held is false (no error) when a
// moderator or the sender decided meanwhile.
func stillHeld(ctx context.Context, tx *store.Tx, id int64) (spamID int64, held bool, err error) {
	var hold string
	err = tx.QueryRowContext(ctx, `SELECT hold FROM outbound_messages WHERE id = ?`, id).Scan(&hold)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && hold != "held") {
		return 0, false, nil
	} else if err != nil {
		return 0, false, err
	}
	err = tx.QueryRowContext(ctx, `SELECT id FROM outbound_spam WHERE message_id = ? AND decision = '' ORDER BY id DESC LIMIT 1`, id).Scan(&spamID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, false, err
	}
	return spamID, true, nil
}

// rescanHeld scans again the messages held only for a virus scanner error
// and releases the clean ones; it reports how many.
func (q *Queue) rescanHeld(ctx context.Context) (int, error) {
	set := q.spam.settings(ctx)
	if !set.Enabled || !set.VirusScan {
		return 0, nil
	}
	rows, err := q.st.Reader().QueryContext(ctx, `SELECT s.message_id FROM outbound_spam s JOIN outbound_messages m ON m.id = s.message_id
		WHERE m.hold = 'held' AND s.verdict = 'hold' AND s.decision = '' AND s.virus = '' AND s.score < ?
			AND s.reasons LIKE '%"virus=scan-error"%'
		ORDER BY s.id LIMIT ?`, set.HoldScore, heldRescanBatch)
	if err != nil {
		return 0, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	for _, id := range ids {
		if ctx.Err() != nil {
			return n, ctx.Err()
		}
		released, scannerDown, err := q.rescanOne(ctx, id, set)
		if err != nil {
			q.log.Warn("rescanning held message failed", "queue_id", id, "err", err)
			continue
		}
		if released {
			n++
		}
		if scannerDown {
			break // still unreachable: next hour
		}
	}
	return n, nil
}

// rescanOne scans held message id again. A clean result releases it; a
// result that is not clean replaces the stored one (the message stays held
// for a moderator); a scanner error changes nothing.
func (q *Queue) rescanOne(ctx context.Context, id int64, set *SpamSettings) (released, scannerDown bool, err error) {
	m, err := q.loadMessage(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return false, false, nil
	} else if err != nil {
		return false, false, err
	}
	if m.BlobID == 0 {
		return false, false, nil
	}
	open := func() (io.ReadCloser, error) { return q.st.OpenBlob(ctx, m.BlobID) }
	var meta *mailmsg.Meta
	if f, err := open(); err == nil {
		meta = mailmsg.ParseMeta(f)
		f.Close()
	}
	rcpts, err := q.queuedRcpts(ctx, id)
	if err != nil {
		return false, false, err
	}
	now := q.now()
	in := scanInput{Kind: m.Kind, Meta: meta, Rcpts: len(rcpts), Size: m.Size, Open: open, Now: now}
	if m.Kind == submit.KindUser && m.UserID > 0 {
		in.User, _ = q.st.UserByID(ctx, m.UserID)
		in.Trusted = q.trustedPoolMail(ctx, m.UserID, m.Pool)
		// No campaign lookups: this message was counted when it was held.
	}
	// The scanner's error decides nothing here: hold, whatever the setting.
	rs := *set
	rs.VirusOnError = VirusErrorHold
	res := q.spam.scan(ctx, &rs, in)
	for _, r := range res.Reasons {
		if r.Reason == "virus=scan-error" {
			return false, true, nil
		}
	}
	q.logVerdict(id, m.UserID, string(m.Kind), res)
	err = q.st.Write(ctx, func(tx *store.Tx) error {
		released = false
		spamID, held, err := stillHeld(ctx, tx, id)
		if err != nil || !held {
			return err
		}
		s, err := openHeld(ctx, tx, id)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		if res.Verdict != verdictAllow {
			// Not clean after all: a moderator decides on the new result.
			_, err := tx.ExecContext(ctx, `UPDATE outbound_spam SET score = ?, reasons = ?, virus = ? WHERE id = ?`,
				res.Score, reasonsJSON(res.Reasons), truncate(res.Virus, 200), spamID)
			return err
		}
		ms := now.UnixMilli()
		if _, err := tx.ExecContext(ctx, `UPDATE outbound_messages SET hold = '', created_at = ? WHERE id = ?`, ms, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE outbound_rcpts SET next_attempt_at = ? WHERE message_id = ? AND status = 'queued'`, ms, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE outbound_spam SET decision = 'approved', subject = '', decided_by = 0, decided_at = ? WHERE id = ?`,
			ms, spamID); err != nil {
			return err
		}
		if err := tx.Audit(ctx, store.AuditEntry{UserID: s.shownUser(), Actor: "system", Action: "outbound.held_rescan_released",
			Target: fmt.Sprint(id)}); err != nil {
			return err
		}
		mods, err := moderatorIDs(ctx, tx, s.shownUser())
		if err != nil {
			return err
		}
		for _, a := range mods {
			tx.Emit(events.Event{Type: EventHeld, UserID: a, Data: map[string]any{"queueId": id, "released": true}})
		}
		released = true
		return nil
	})
	if released {
		q.Wake()
	}
	return released, false, err
}
