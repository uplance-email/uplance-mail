package webmail

// Snooze ("Später erinnern"). POST /api/messages/snooze moves messages to the
// user's "Snoozed" mailbox (a plain folder of that name, so IMAP clients see
// it too) and records when each one wakes in webmail_snoozes. A worker
// (module Start) files every due message in INBOX again, unread and dated
// now, so it shows at the top, and removes it from Snoozed. Wake times are
// in the database: the worker picks up where it left off after a restart.
//
// Nothing is decrypted: a sealed message is filed again from its stored
// OpenPGP blob and sealed meta (store.PrepareClientSealed), a plaintext one
// from its blob (sealed on the way for a keyed user, as any append is).
// Moving or deleting a snoozed message anywhere ends its snooze (the row
// cascades with the message id).
//
//	POST /api/messages/snooze    {ids, until}  -> MoveResultDTO + until
//	POST /api/messages/unsnooze  {ids}         -> MoveResultDTO (back to INBOX now)

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"uplancemail/internal/httpapi"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
)

const (
	// SnoozedMailbox is the well-known name of the snooze folder.
	SnoozedMailbox = "Snoozed"
	// roleSnoozed is how the API names it (?mailbox=snoozed, MailboxDTO.Role).
	roleSnoozed = "snoozed"

	maxSnoozeAhead = 366 * 24 * time.Hour
	snoozeBatch    = 50
)

func isSnoozedBox(m *store.Mailbox) bool {
	return m != nil && m.SpecialUse == "" && m.Name == SnoozedMailbox
}

type snoozeBody struct {
	IDs   []int64   `json:"ids"`
	Until time.Time `json:"until"`
}

// SnoozeResultDTO answers POST /api/messages/snooze.
type SnoozeResultDTO struct {
	MoveResultDTO
	Until time.Time `json:"until"`
}

func checkWakeTime(at, now time.Time) error {
	switch {
	case at.IsZero():
		return httpapi.Invalid(map[string]string{"until": "Choose when the message comes back."})
	case !at.After(now.Add(30 * time.Second)):
		return httpapi.Invalid(map[string]string{"until": "The time must be in the future."})
	case at.After(now.Add(maxSnoozeAhead)):
		return httpapi.Invalid(map[string]string{"until": "At most a year ahead."})
	}
	return nil
}

// POST /api/messages/snooze {ids, until}
func (h *handlers) snooze(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	user := httpapi.UserFrom(ctx)
	var b snoozeBody
	if err := httpapi.Decode(w, r, &b); err != nil {
		return err
	}
	now := time.Now()
	if err := checkWakeTime(b.Until, now); err != nil {
		return err
	}
	groups, err := h.groupIDs(ctx, user.ID, b.IDs)
	if err != nil {
		return err
	}
	if len(groups) == 0 {
		return httpapi.ErrNotFound // none of them is the user's (any more)
	}
	box, err := h.st.MailboxByName(ctx, user.ID, SnoozedMailbox)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	res := SnoozeResultDTO{MoveResultDTO: MoveResultDTO{Moved: []MovedDTO{}, Deleted: []int64{}}, Until: b.Until.UTC()}
	wake := b.Until.UnixMilli()
	err = h.st.Write(ctx, func(tx *store.Tx) error {
		res.Moved = res.Moved[:0]
		dst := box
		if dst == nil {
			mb, err := tx.CreateMailbox(ctx, user.ID, SnoozedMailbox, "")
			if err != nil {
				return err
			}
			dst = mb
		}
		res.MailboxID = dst.ID
		var ids []int64
		var move []*msgGroup
		for _, g := range groups {
			switch {
			case g.mailbox.ID == dst.ID: // snoozed already: a new time
				for _, id := range g.idByUID {
					ids = append(ids, id)
				}
			case g.mailbox.SpecialUse == store.SpecialDrafts:
				// Drafts are not snoozed.
			default:
				move = append(move, g)
			}
		}
		if err := moveGroups(ctx, tx, move, dst, nil, nil, &res.MoveResultDTO); err != nil {
			return err
		}
		for _, m := range res.Moved {
			ids = append(ids, m.NewID)
		}
		if len(ids) == 0 {
			return httpapi.Invalid(map[string]string{"ids": "None of these messages can be snoozed."})
		}
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, `INSERT INTO webmail_snoozes (message_id, user_id, wake_at, created_at) VALUES (?, ?, ?, ?)
				ON CONFLICT (message_id) DO UPDATE SET wake_at = excluded.wake_at`, id, user.ID, wake, now.UnixMilli()); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	h.kickSnooze()
	httpapi.JSON(w, http.StatusOK, res)
	return nil
}

// POST /api/messages/unsnooze {ids} — back to INBOX now (as they are: no
// new date, flags kept). Messages outside Snoozed are left alone.
func (h *handlers) unsnooze(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	user := httpapi.UserFrom(ctx)
	var b idsBody
	if err := httpapi.Decode(w, r, &b); err != nil {
		return err
	}
	groups, err := h.groupIDs(ctx, user.ID, b.IDs)
	if err != nil {
		return err
	}
	if len(groups) == 0 {
		return httpapi.ErrNotFound
	}
	inbox, err := h.st.MailboxBySpecialUse(ctx, user.ID, store.SpecialInbox)
	if err != nil {
		return err
	}
	var snoozed []*msgGroup
	for _, g := range groups {
		if isSnoozedBox(g.mailbox) {
			snoozed = append(snoozed, g)
		}
	}
	res := MoveResultDTO{MailboxID: inbox.ID, Moved: []MovedDTO{}, Deleted: []int64{}}
	if err := h.st.Write(ctx, func(tx *store.Tx) error {
		res.Moved = res.Moved[:0]
		// The rows go with the old message ids (ON DELETE CASCADE).
		return moveGroups(ctx, tx, snoozed, inbox, nil, nil, &res)
	}); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, res)
	return nil
}

// snoozeTimes answers the wake times of those of ids that are snoozed.
func (h *handlers) snoozeTimes(ctx context.Context, userID int64, ids []int64) (map[int64]time.Time, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	args := make([]any, 0, len(ids)+1)
	args = append(args, userID)
	for _, id := range ids {
		args = append(args, id)
	}
	rows, err := h.st.Reader().QueryContext(ctx, `SELECT message_id, wake_at FROM webmail_snoozes
		WHERE user_id = ? AND message_id IN (?`+strings.Repeat(", ?", len(ids)-1)+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]time.Time{}
	for rows.Next() {
		var id, at int64
		if err := rows.Scan(&id, &at); err != nil {
			return nil, err
		}
		out[id] = time.UnixMilli(at).UTC()
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- worker

func (h *handlers) kickSnooze() {
	select {
	case h.snoozeKick <- struct{}{}:
	default:
	}
}

// runSnooze is the wake worker (module Start).
func (h *handlers) runSnooze(ctx context.Context) error {
	for {
		wait := time.Minute
		next, err := h.processSnoozes(ctx)
		switch {
		case err != nil && ctx.Err() == nil:
			h.log.Warn("webmail: snooze", "err", err)
			wait = 10 * time.Second
		case !next.IsZero():
			wait = min(max(time.Until(next), 0), time.Minute)
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-h.snoozeKick:
		case <-t.C:
		}
		t.Stop()
	}
}

// processSnoozes wakes every due message and answers when the next one is
// due (zero: none waiting).
func (h *handlers) processSnoozes(ctx context.Context) (time.Time, error) {
	failed := map[int64]bool{}
	for ctx.Err() == nil {
		rows, err := h.st.Reader().QueryContext(ctx, `SELECT message_id, user_id, wake_at FROM webmail_snoozes
			WHERE wake_at <= ? ORDER BY wake_at, message_id LIMIT ?`, time.Now().UnixMilli(), snoozeBatch+len(failed))
		if err != nil {
			return time.Time{}, err
		}
		type due struct{ id, user, at int64 }
		var list []due
		for rows.Next() {
			var d due
			if err := rows.Scan(&d.id, &d.user, &d.at); err != nil {
				rows.Close()
				return time.Time{}, err
			}
			if !failed[d.id] {
				list = append(list, d)
			}
		}
		if err := rows.Close(); err != nil {
			return time.Time{}, err
		}
		for _, d := range list {
			if err := h.wake(ctx, d.user, d.id, d.at); err != nil {
				if ctx.Err() != nil {
					return time.Time{}, nil
				}
				failed[d.id] = true
				h.log.Warn("webmail: snooze wake failed", "user", d.user, "message", d.id, "err", err)
			}
		}
		if len(list) < snoozeBatch {
			break
		}
	}
	var next sql.NullInt64
	after := int64(-1 << 62)
	if len(failed) > 0 {
		// Failed ones are tried again in a minute, not in a tight loop.
		after = time.Now().UnixMilli()
	}
	if err := h.st.Reader().QueryRowContext(ctx, `SELECT min(wake_at) FROM webmail_snoozes WHERE wake_at > ?`, after).Scan(&next); err != nil {
		return time.Time{}, err
	}
	if !next.Valid {
		return time.Time{}, nil
	}
	return time.UnixMilli(next.Int64), nil
}

// wake files the snoozed message id in INBOX again, unread and dated now,
// keeping the address it was delivered to (replies go out from it), and
// removes it (and so its row) from where it is. wakeAt is the row's time
// when it was read: a snooze changed meanwhile is left alone.
func (h *handlers) wake(ctx context.Context, userID, id, wakeAt int64) error {
	drop := func() error {
		return h.st.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM webmail_snoozes WHERE message_id = ? AND wake_at = ?`, id, wakeAt)
			return err
		})
	}
	m, err := h.st.MessageByID(ctx, userID, id)
	if errors.Is(err, store.ErrNotFound) {
		return drop()
	}
	if err != nil {
		return err
	}
	inbox, err := h.st.MailboxBySpecialUse(ctx, userID, store.SpecialInbox)
	if err != nil {
		return err
	}
	if m.MailboxID == inbox.ID {
		return drop()
	}
	prep, err := h.refile(ctx, m)
	if err != nil {
		return err
	}
	defer prep.Close()
	return h.st.Write(ctx, func(tx *store.Tx) error {
		var mailbox, at int64
		var uid uint32
		err := tx.QueryRowContext(ctx, `SELECT m.mailbox_id, m.uid, s.wake_at FROM webmail_snoozes s JOIN messages m ON m.id = s.message_id
			WHERE s.message_id = ? AND m.user_id = ?`, id, userID).Scan(&mailbox, &uid, &at)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && (at != wakeAt || mailbox != m.MailboxID || uid != m.UID)) {
			return nil // cancelled, moved or snoozed again meanwhile
		}
		if err != nil {
			return err
		}
		flags := m.Flags &^ (store.FlagSeen | store.FlagDeleted)
		if _, err := tx.AppendMessage(ctx, store.AppendParams{MailboxID: inbox.ID, Message: prep, Flags: flags,
			Keywords: m.Keywords, InternalDate: time.Now(), IgnoreQuota: true, DeliveredTo: m.DeliveredTo}); err != nil {
			return err
		}
		_, _, err = tx.Expunge(ctx, store.ExpungeParams{MailboxID: m.MailboxID, Sel: store.UIDSel{UIDs: []uint32{m.UID}}})
		return err
	})
}

// refile stages m's stored message again for an append, without
// decrypting anything.
func (h *handlers) refile(ctx context.Context, m *store.Message) (*store.Prepared, error) {
	f, err := h.st.OpenStored(m)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if m.Sealed {
		env := m.Envelope()
		meta := &mailmsg.Meta{MessageID: m.MessageID, InReplyTo: m.InReplyTo, References: env.References, Date: m.SentAt,
			From: env.From, Sender: env.Sender, ReplyTo: env.ReplyTo, To: env.To, Cc: env.Cc, Bcc: env.Bcc,
			HasAttachments: m.HasAttachments}
		limit := max(h.cfg.MaxMessageBytes, m.Size)*2 + 1<<20
		return h.st.PrepareClientSealed(ctx, m.UserID, f, limit, store.ClientSealed{Meta: meta, Size: m.Size, EncMeta: m.EncMeta})
	}
	prep, err := h.st.PrepareMessage(ctx, io.Reader(f))
	if err != nil {
		return nil, err
	}
	sealed, err := h.st.SealFor(ctx, prep, m.UserID)
	if err != nil {
		prep.Close()
		return nil, err
	}
	if sealed != prep {
		prep.Close()
	}
	return sealed, nil
}
