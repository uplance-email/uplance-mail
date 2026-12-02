package webmail

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/events"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// Undo send. With the preference web.undoSendSeconds > 0, POST /api/send
// builds the message, checks it as usual and parks it in webmail_outbox
// (answering 202 with the outbox id). A worker submits it to a.Outbound once
// the delay is over, unless POST /api/send/{id}/cancel took it back into
// Drafts first. Everything Submit enforces (sender, limits, the outbound spam
// block) and the Sent quota are checked again at that moment; a failure puts
// the message back into Drafts and tells the user's open tabs through the
// event bus (EventSendFailed). The outbox survives restarts: due rows go out
// on start, rows caught in the middle of a submit return to Drafts (sending
// them again could send them twice).
//
// Scheduled send. POST /api/send and POST /api/mail/send-encrypted take an
// optional sendAt: the message waits in the same outbox (kind "scheduled")
// until then, with the same checks when it goes. GET /api/send/scheduled
// lists the waiting ones, PATCH /api/send/{id} {sendAt} moves one, POST
// /api/send/{id}/cancel takes it back into Drafts. An encrypted one (the
// browser's PGP/MIME, docs/E2EE.md stage C) is checked again as an
// RFC 3156 message before it goes; the server never reads it. A scheduled
// message gets its Date header when it goes.

const (
	// prefUndoSend is internal/accounts' preference key (0, 5, 10, 20, 30).
	prefUndoSend       = "web.undoSendSeconds"
	defaultUndoSeconds = 10

	// EventSent / EventSendFailed are published on the bus (and so reach the
	// user's GET /api/events stream) when a delayed message went out or
	// could not. Data: OutboxEventData.
	EventSent       events.Type = "webmail.sent"
	EventSendFailed events.Type = "webmail.sendFailed"

	outboxPending = "pending"
	outboxSending = "sending"
	outboxBatch   = 50

	// maxOutbox is how many messages of one user may wait for the undo-send
	// window at a time; maxScheduled how many may wait for their time.
	maxOutbox    = 20
	maxScheduled = 100

	kindUndo      = "undo"
	kindScheduled = "scheduled"

	// A scheduled time lies between these from now.
	minScheduleAhead = 30 * time.Second
	maxScheduleAhead = 366 * 24 * time.Hour
)

var errScheduledFull = &httpapi.Error{Status: http.StatusTooManyRequests, Code: "outbox_full",
	Message: "Too many scheduled messages; send or cancel some first"}

// checkSendAt validates a scheduled send time.
func checkSendAt(at, now time.Time) error {
	switch {
	case !at.After(now.Add(minScheduleAhead)):
		return httpapi.Invalid(map[string]string{"sendAt": "The time must be in the future."})
	case at.After(now.Add(maxScheduleAhead)):
		return httpapi.Invalid(map[string]string{"sendAt": "At most a year ahead."})
	}
	return nil
}

var errOutboxFull = &httpapi.Error{Status: http.StatusTooManyRequests, Code: "outbox_full",
	Message: "Too many messages are waiting to be sent; try again in a moment", RetryAfter: 10 * time.Second}

// outboxRoom refuses another waiting message of size bytes when the user
// has maxOutbox of them, or when it does not fit the quota together with
// the ones already waiting: they are not in a mailbox yet, but each one
// ends up in Sent or (cancelled, failed) back in Drafts, where the quota is
// not asked again.
func outboxRoom(ctx context.Context, tx *store.Tx, userID, size int64, kind string) error {
	var n, waiting int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(o.kind = ?), 0), COALESCE(SUM(b.size + length(o.bcc_header) +
			COALESCE((SELECT s.size FROM blobs s WHERE s.id = o.sent_blob_id), 0)), 0)
		FROM webmail_outbox o JOIN blobs b ON b.id = o.blob_id WHERE o.user_id = ?`, kind, userID).Scan(&n, &waiting); err != nil {
		return err
	}
	if kind == kindScheduled && n >= maxScheduled {
		return errScheduledFull
	}
	if kind != kindScheduled && n >= maxOutbox {
		return errOutboxFull
	}
	var quota, used int64
	if err := tx.QueryRowContext(ctx, `SELECT quota_bytes, used_bytes FROM users WHERE id = ?`, userID).Scan(&quota, &used); err != nil {
		return err
	}
	if quota > 0 && used+waiting+size > quota+sentOverdraft(quota) {
		return errSentQuota
	}
	return nil
}

// OutboxEventData is the Data of EventSent and EventSendFailed.
type OutboxEventData struct {
	OutboxID int64  `json:"outboxId"`
	QueueID  int64  `json:"queueId,omitempty"` // sent
	SentID   int64  `json:"sentId,omitempty"`  // sent: the copy in Sent
	Warning  string `json:"warning,omitempty"` // sent, but the Sent copy failed
	DraftID  int64  `json:"draftId,omitempty"` // failed: the message, back in Drafts
	Code     string `json:"code,omitempty"`    // failed: an API error code (send_limit, quota_exceeded, ...)
	// Bulk mail (docs/BULK.md): recipients left out because they
	// unsubscribed or bounced permanently; the web app words the toast.
	Skipped       int    `json:"skipped,omitempty"`
	Undeliverable int    `json:"undeliverable,omitempty"`
	Error         string `json:"error,omitempty"` // failed: what went wrong, for the user
}

var errTooLate = httpapi.Conflict("already_sent", "Too late: the message has already been sent.")

func validUndo(n int) bool { return n == 0 || n == 5 || n == 10 || n == 20 || n == 30 }

// undoDelay is the user's undo-send window; 0 sends right away.
func (h *handlers) undoDelay(ctx context.Context, userID int64) time.Duration {
	n := defaultUndoSeconds
	if m, err := h.st.UserSettings(ctx, userID); err == nil {
		if v, ok := m[prefUndoSend]; ok {
			if x, err := strconv.Atoi(v); err == nil && validUndo(x) {
				n = x
			}
		}
	}
	return time.Duration(n) * time.Second
}

// outboxRow is one waiting message.
type outboxRow struct {
	ID, UserID, BlobID int64
	SentBlobID         int64 // the Sent copy when it is not the outgoing message (an alias's, encrypted to the user); 0 = none
	State              string
	Kind               string // kindUndo, kindScheduled
	Encrypted          bool   // the browser's PGP/MIME message
	SaveSent           bool   // file a copy in Sent (off for the Bcc copies of an encrypted one)
	SendAt, CreatedAt  time.Time
	MailFrom           string
	Rcpts              []string
	F                  followUp
}

const outboxCols = `id, user_id, blob_id, sent_blob_id, state, kind, encrypted, save_sent, send_at, created_at, mail_from, rcpts, bcc_header, meta`

func scanOutbox(row interface{ Scan(...any) error }) (*outboxRow, error) {
	var o outboxRow
	var rcpts, bcc, meta string
	var sendAt, created int64
	err := row.Scan(&o.ID, &o.UserID, &o.BlobID, &o.SentBlobID, &o.State, &o.Kind, &o.Encrypted, &o.SaveSent, &sendAt, &created,
		&o.MailFrom, &rcpts, &bcc, &meta)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	o.SendAt, o.CreatedAt = time.UnixMilli(sendAt).UTC(), time.UnixMilli(created).UTC()
	if err := json.Unmarshal([]byte(rcpts), &o.Rcpts); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(meta), &o.F); err != nil {
		return nil, err
	}
	if bcc != "" {
		o.F.BccHeader = []byte(bcc)
	}
	return &o, nil
}

func (h *handlers) loadOutbox(ctx context.Context, id int64) (*outboxRow, error) {
	return scanOutbox(h.st.Reader().QueryRowContext(ctx, `SELECT `+outboxCols+` FROM webmail_outbox WHERE id = ?`, id))
}

// parked is a message to park in the outbox.
type parked struct {
	kind      string
	sendAt    time.Time
	from      string
	rcpts     []string
	f         *followUp // its DraftID is the draft to delete now
	encrypted bool
	saveSent  bool
	// sentCopy: what to file in Sent when it is not the outgoing message
	// (an end-to-end message from an alias: its copy encrypted to the user).
	sentCopy *store.Prepared
}

// schedule parks a built, checked message in the outbox and answers 202.
func (h *handlers) schedule(w http.ResponseWriter, r *http.Request, user *store.User, b *ComposeBody, msg *built,
	prep *store.Prepared, rcpts []string, f *followUp, kind string, sendAt time.Time) error {
	id, err := h.park(r.Context(), user, prep, parked{kind: kind, sendAt: sendAt, from: msg.from.Address, rcpts: rcpts, f: f, saveSent: true})
	if err != nil {
		return err
	}
	h.cleanupUploads(user.ID, b.Attachments)
	writeParked(w, id, kind, sendAt)
	return nil
}

func writeParked(w http.ResponseWriter, id int64, kind string, sendAt time.Time) {
	at := sendAt.UTC()
	res := SendResultDTO{OutboxID: id, SendAt: &at, Scheduled: kind == kindScheduled}
	if kind == kindUndo {
		res.UndoSeconds = int(time.Until(sendAt).Round(time.Second) / time.Second)
	}
	httpapi.JSON(w, http.StatusAccepted, res)
}

// park stores prep in the outbox. The draft it came from is deleted now (a
// cancel brings the message back as a new draft) and the uploads it used
// are no longer needed: the blob holds the message.
func (h *handlers) park(ctx context.Context, user *store.User, prep *store.Prepared, p parked) (int64, error) {
	rj, err := json.Marshal(p.rcpts)
	if err != nil {
		return 0, err
	}
	meta := *p.f
	meta.DraftID = 0
	mj, err := json.Marshal(meta)
	if err != nil {
		return 0, err
	}
	var draft *store.Message
	var draftUploads []string
	if p.f.DraftID != 0 {
		if m, err := h.st.MessageByID(ctx, user.ID, p.f.DraftID); err == nil && m.Flags.Has(store.FlagDraft) {
			draft = m
			if draftUploads, err = h.draftUploads(ctx, user.ID, m.ID); err != nil {
				return 0, err
			}
		}
	}
	now := time.Now()
	var id int64
	var orphans []string
	err = h.st.Write(ctx, func(tx *store.Tx) error {
		size := prep.Size + int64(len(p.f.BccHeader))
		if p.sentCopy != nil {
			size += p.sentCopy.Size
		}
		if err := outboxRoom(ctx, tx, user.ID, size, p.kind); err != nil {
			return err
		}
		blobID, err := tx.RetainBlob(ctx, prep)
		if err != nil {
			return err
		}
		var sentBlobID int64
		if p.sentCopy != nil {
			if sentBlobID, err = tx.RetainBlob(ctx, p.sentCopy); err != nil {
				return err
			}
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO webmail_outbox (user_id, blob_id, send_at, mail_from, rcpts, bcc_header, meta, created_at,
				kind, encrypted, save_sent, sent_blob_id)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, user.ID, blobID, p.sendAt.UnixMilli(), p.from, string(rj), string(p.f.BccHeader), string(mj),
			now.UnixMilli(), p.kind, p.encrypted, p.saveSent, sentBlobID)
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		if draft != nil {
			if _, _, err := tx.Expunge(ctx, store.ExpungeParams{MailboxID: draft.MailboxID, Sel: store.UIDSel{UIDs: []uint32{draft.UID}}}); err != nil {
				return err
			}
			if orphans, err = forgetDraftUploads(ctx, tx, user.ID, draft.ID, draftUploads); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	for _, u := range orphans {
		h.uploads.remove(user.ID, u)
	}
	h.kickOutbox()
	return id, nil
}

// POST /api/send/{id}/cancel — takes a waiting message back: it returns to
// Drafts (answered as a MessageDTO). 409 already_sent once it is on its way.
func (h *handlers) cancelSend(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	user := httpapi.UserFrom(ctx)
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	o, err := h.loadOutbox(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return errTooLate // sent (and removed) or never there
		}
		return err
	}
	if o.UserID != user.ID {
		return httpapi.ErrNotFound
	}
	if o.State != outboxPending {
		return errTooLate
	}
	take := func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM webmail_outbox WHERE id = ? AND state = ?`, o.ID, outboxPending)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errTooLate
		}
		return releaseOutboxBlobs(ctx, tx, o)
	}
	if !o.SaveSent {
		// An extra copy (Bcc of an encrypted message): nothing to keep.
		if err := h.st.Write(ctx, take); err != nil {
			return err
		}
		httpapi.NoContent(w)
		return nil
	}
	m, err := h.restoreDraft(ctx, o, take)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, NewMessageDTO(m))
	return nil
}

// ScheduledDTO is a message waiting for its time (GET /api/send/scheduled).
type ScheduledDTO struct {
	ID        int64     `json:"id"`
	SendAt    time.Time `json:"sendAt"`
	CreatedAt time.Time `json:"createdAt"`
	Sending   bool      `json:"sending"` // on its way now: too late to change
	Encrypted bool      `json:"encrypted"`
	CopyOnly  bool      `json:"copyOnly"` // a Bcc copy of an encrypted message (no Sent copy)
	To        []string  `json:"to"`       // the envelope recipients
	Subject   string    `json:"subject"`  // "" for an encrypted message
}

func (h *handlers) scheduledDTO(ctx context.Context, o *outboxRow) ScheduledDTO {
	d := ScheduledDTO{ID: o.ID, SendAt: o.SendAt, CreatedAt: o.CreatedAt, Sending: o.State != outboxPending,
		Encrypted: o.Encrypted, CopyOnly: !o.SaveSent, To: o.Rcpts}
	if d.To == nil {
		d.To = []string{}
	}
	if !o.Encrypted {
		d.Subject = h.outboxSubject(ctx, o.BlobID)
	}
	return d
}

// outboxSubject reads the Subject of a plain waiting message (its header
// only; the message is the user's own).
func (h *handlers) outboxSubject(ctx context.Context, blobID int64) string {
	f, err := h.st.OpenBlob(ctx, blobID)
	if err != nil {
		return ""
	}
	defer f.Close()
	hdr, err := textproto.NewReader(bufio.NewReader(io.LimitReader(f, 256<<10))).ReadMIMEHeader()
	if err != nil && len(hdr) == 0 {
		return ""
	}
	s, err := new(mime.WordDecoder).DecodeHeader(hdr.Get("Subject"))
	if err != nil {
		return hdr.Get("Subject")
	}
	return s
}

// GET /api/send/scheduled — the user's scheduled messages, soonest first.
func (h *handlers) listScheduled(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	user := httpapi.UserFrom(ctx)
	rows, err := h.st.Reader().QueryContext(ctx, `SELECT `+outboxCols+` FROM webmail_outbox
		WHERE user_id = ? AND kind = ? ORDER BY send_at, id LIMIT ?`, user.ID, kindScheduled, maxScheduled*2)
	if err != nil {
		return err
	}
	var list []*outboxRow
	for rows.Next() {
		o, err := scanOutbox(rows)
		if err != nil {
			rows.Close()
			return err
		}
		list = append(list, o)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	out := make([]ScheduledDTO, 0, len(list))
	for _, o := range list {
		out = append(out, h.scheduledDTO(ctx, o))
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": out})
	return nil
}

type rescheduleBody struct {
	SendAt time.Time `json:"sendAt"`
}

// PATCH /api/send/{id} {sendAt} — moves a scheduled message to another
// time. 409 already_sent once it is on its way.
func (h *handlers) rescheduleSend(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	user := httpapi.UserFrom(ctx)
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var b rescheduleBody
	if err := httpapi.Decode(w, r, &b); err != nil {
		return err
	}
	o, err := h.loadOutbox(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return errTooLate
	}
	if err != nil {
		return err
	}
	if o.UserID != user.ID {
		return httpapi.ErrNotFound
	}
	if o.Kind != kindScheduled {
		return httpapi.Conflict("not_scheduled", "This message is not scheduled.")
	}
	if err := checkSendAt(b.SendAt, time.Now()); err != nil {
		return err
	}
	err = h.st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE webmail_outbox SET send_at = ? WHERE id = ? AND state = ?`, b.SendAt.UnixMilli(), o.ID, outboxPending)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errTooLate
		}
		return nil
	})
	if err != nil {
		return err
	}
	h.kickOutbox()
	if o, err = h.loadOutbox(ctx, id); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, h.scheduledDTO(ctx, o))
	return nil
}

// restoreDraft files the outbox message (with its Bcc header) in Drafts, in
// one transaction with inTx; an alias's end-to-end message returns as its
// copy encrypted to the user. It ignores the quota: the message was the
// user's already, and losing it would be worse.
func (h *handlers) restoreDraft(ctx context.Context, o *outboxRow, inTx func(tx *store.Tx) error) (*store.Message, error) {
	blobID := o.BlobID
	if o.SentBlobID != 0 {
		blobID = o.SentBlobID // the outgoing one is not encrypted to the user
	}
	f, err := h.st.OpenBlob(ctx, blobID)
	if err != nil {
		return nil, err
	}
	prep, err := h.st.PrepareMessage(ctx, io.MultiReader(bytes.NewReader(o.F.BccHeader), f))
	f.Close()
	if err != nil {
		return nil, err
	}
	defer prep.Close()
	if prep, err = h.st.SealFor(ctx, prep, o.UserID); err != nil {
		return nil, err
	}
	defer prep.Close() // the sealed copy (idempotent when unchanged)
	drafts, err := h.st.MailboxBySpecialUse(ctx, o.UserID, store.SpecialDrafts)
	if err != nil {
		return nil, err
	}
	var m *store.Message
	err = h.st.Write(ctx, func(tx *store.Tx) error {
		if err := inTx(tx); err != nil {
			return err
		}
		var err error
		m, err = tx.AppendMessage(ctx, store.AppendParams{MailboxID: drafts.ID, Message: prep, Flags: store.FlagDraft | store.FlagSeen, IgnoreQuota: true})
		return err
	})
	return m, err
}

// dropOutbox removes a row and its blob reference (no-op if already gone).
func dropOutbox(ctx context.Context, tx *store.Tx, o *outboxRow) error {
	res, err := tx.ExecContext(ctx, `DELETE FROM webmail_outbox WHERE id = ?`, o.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil
	}
	return releaseOutboxBlobs(ctx, tx, o)
}

// releaseOutboxBlobs drops the row's blob references.
func releaseOutboxBlobs(ctx context.Context, tx *store.Tx, o *outboxRow) error {
	if o.SentBlobID != 0 {
		if err := tx.ReleaseBlob(ctx, o.SentBlobID); err != nil {
			return err
		}
	}
	return tx.ReleaseBlob(ctx, o.BlobID)
}

// ---------------------------------------------------------------- worker

func (h *handlers) kickOutbox() {
	select {
	case h.outboxKick <- struct{}{}:
	default:
	}
}

// runOutbox is the outbox worker (module Start): leftovers first, then every
// message when its time comes.
func (h *handlers) runOutbox(ctx context.Context) error {
	h.recoverOutbox(ctx)
	for {
		wait := time.Minute
		next, err := h.processOutbox(ctx)
		switch {
		case err != nil && ctx.Err() == nil:
			h.log.Warn("webmail: outbox", "err", err)
			wait = 10 * time.Second
		case !next.IsZero():
			wait = min(max(time.Until(next), 0), time.Minute)
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-h.outboxKick:
		case <-t.C:
		}
		t.Stop()
	}
}

// processOutbox sends every due message and answers when the next one is due
// (zero: none waiting).
func (h *handlers) processOutbox(ctx context.Context) (time.Time, error) {
	for ctx.Err() == nil {
		ids, err := h.outboxIDs(ctx, `SELECT id FROM webmail_outbox WHERE state = ? AND send_at <= ? ORDER BY send_at, id LIMIT ?`,
			outboxPending, time.Now().UnixMilli(), outboxBatch)
		if err != nil {
			return time.Time{}, err
		}
		for _, id := range ids {
			h.sendOutbox(ctx, id)
		}
		if len(ids) < outboxBatch {
			break
		}
	}
	var next sql.NullInt64
	if err := h.st.Reader().QueryRowContext(ctx, `SELECT min(send_at) FROM webmail_outbox WHERE state = ?`, outboxPending).Scan(&next); err != nil {
		return time.Time{}, err
	}
	if !next.Valid {
		return time.Time{}, nil
	}
	return time.UnixMilli(next.Int64), nil
}

func (h *handlers) outboxIDs(ctx context.Context, q string, args ...any) ([]int64, error) {
	rows, err := h.st.Reader().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// recoverOutbox handles rows a previous run left in the middle of a submit:
// whether the queue took them is unknown, so they return to Drafts.
func (h *handlers) recoverOutbox(ctx context.Context) {
	ids, err := h.outboxIDs(ctx, `SELECT id FROM webmail_outbox WHERE state = ?`, outboxSending)
	if err != nil {
		if ctx.Err() == nil {
			h.log.Warn("webmail: outbox recovery", "err", err)
		}
		return
	}
	for _, id := range ids {
		o, err := h.loadOutbox(ctx, id)
		if err != nil {
			continue
		}
		h.log.Warn("webmail: message interrupted while sending; back in Drafts", "user", o.UserID, "outbox", o.ID)
		h.failOutbox(ctx, o, "interrupted", "Sending was interrupted. The message is back in Drafts: check Sent, then send it again if needed.")
	}
}

// sendOutbox claims one due message and submits it.
func (h *handlers) sendOutbox(ctx context.Context, id int64) {
	claimed := false
	err := h.st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE webmail_outbox SET state = ? WHERE id = ? AND state = ?`, outboxSending, id, outboxPending)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		claimed = n == 1
		return nil
	})
	if err != nil || !claimed {
		return // cancelled meanwhile, or the store is shutting down
	}
	o, err := h.loadOutbox(ctx, id)
	if err != nil {
		h.log.Warn("webmail: outbox load", "id", id, "err", err)
		return
	}
	if _, err := h.st.UserByID(ctx, o.UserID); errors.Is(err, store.ErrNotFound) {
		if err := h.st.Write(ctx, func(tx *store.Tx) error { return dropOutbox(ctx, tx, o) }); err != nil {
			h.log.Warn("webmail: outbox drop", "id", id, "err", err)
		}
		return
	}
	res, err := h.submitOutbox(ctx, o)
	if err != nil {
		if ctx.Err() != nil {
			// Shutting down: Submit did not get through; try again next start.
			bg := context.WithoutCancel(ctx)
			_ = h.st.Write(bg, func(tx *store.Tx) error {
				_, err := tx.ExecContext(bg, `UPDATE webmail_outbox SET state = ? WHERE id = ?`, outboxPending, o.ID)
				return err
			})
			return
		}
		code, msg := sendFailure(err)
		h.log.Info("webmail: delayed send failed", "user", o.UserID, "outbox", o.ID, "err", err)
		h.failOutbox(ctx, o, code, msg)
		return
	}
	h.bus.Publish(events.Event{Type: EventSent, UserID: o.UserID, MessageID: res.SentID,
		Data: OutboxEventData{OutboxID: o.ID, QueueID: res.QueueID, SentID: res.SentID, Warning: res.Warning, Skipped: res.Skipped, Undeliverable: res.Undeliverable}})
}

// submitOutbox hands the message to the outbound queue with the checks of an
// immediate send, then files the Sent copy (dropping the row in that
// transaction).
func (h *handlers) submitOutbox(ctx context.Context, o *outboxRow) (SendResultDTO, error) {
	now := time.Now()
	prep, err := h.prepareOutbox(ctx, o, o.BlobID, now)
	if err != nil {
		return SendResultDTO{}, err
	}
	defer prep.Close()
	sentPrep := prep
	if o.SaveSent && o.SentBlobID != 0 {
		// An alias's end-to-end message: its Sent copy is encrypted to the
		// user apart, and dated like the outgoing one.
		if sentPrep, err = h.prepareOutbox(ctx, o, o.SentBlobID, now); err != nil {
			return SendResultDTO{}, err
		}
		defer sentPrep.Close()
	}
	if o.SaveSent {
		if err := h.checkSentQuota(ctx, o.UserID, sentPrep.Size+int64(len(o.F.BccHeader))); err != nil {
			return SendResultDTO{}, err
		}
	}
	source := "web"
	if o.Encrypted {
		source = "web-e2ee"
	}
	receipt, err := h.out.Submit(ctx, submit.Submission{
		Kind: submit.KindUser, UserID: o.UserID, MailFrom: o.MailFrom, Rcpts: o.Rcpts,
		Message: prep, Source: source,
	})
	if err != nil {
		return SendResultDTO{}, err
	}
	res := SendResultDTO{QueueID: receipt.ID, OutboxID: o.ID}
	if o.SaveSent {
		h.finishSend(ctx, o.UserID, &o.F, sentPrep, &res, func(tx *store.Tx) error { return dropOutbox(ctx, tx, o) })
	} else if err := h.st.Write(ctx, func(tx *store.Tx) error { return rememberContacts(ctx, tx, o.UserID, o.F.Contacts) }); err != nil {
		h.log.Warn("webmail: remember contacts", "user", o.UserID, "err", err)
	}
	if w := skippedWarning(receipt); w != "" && res.Warning == "" {
		res.Warning = w
	}
	res.Skipped, res.Undeliverable = receipt.Skipped, receipt.Undeliverable
	// If filing the copy failed, its transaction (and the drop) rolled back:
	// the message is queued all the same, so the row must go.
	if err := h.st.Write(context.WithoutCancel(ctx), func(tx *store.Tx) error { return dropOutbox(ctx, tx, o) }); err != nil {
		h.log.Error("webmail: outbox drop after send", "id", o.ID, "err", err)
	}
	return res, nil
}

// prepareOutbox stages one of the row's blobs for sending or filing: an
// encrypted one passes the checks of POST /api/mail/send-encrypted once
// more, a scheduled one is dated now.
func (h *handlers) prepareOutbox(ctx context.Context, o *outboxRow, blobID int64, now time.Time) (*store.Prepared, error) {
	f, err := h.st.OpenBlob(ctx, blobID)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var src io.Reader = f
	if o.Encrypted {
		raw, err := io.ReadAll(io.LimitReader(f, h.cfg.MaxMessageBytes+1))
		if err == nil {
			_, err = checkPGPMIME(raw)
		}
		if err != nil {
			return nil, err
		}
		src = bytes.NewReader(raw)
	}
	if o.Kind == kindScheduled {
		if src, err = withFreshDate(src, now); err != nil {
			return nil, err
		}
	}
	return h.st.PrepareMessage(ctx, src)
}

// failOutbox returns the message to Drafts and tells the user. An extra
// copy without a Sent copy (Bcc of an encrypted message) is dropped.
func (h *handlers) failOutbox(ctx context.Context, o *outboxRow, code, msg string) {
	if !o.SaveSent {
		if err := h.st.Write(ctx, func(tx *store.Tx) error { return dropOutbox(ctx, tx, o) }); err != nil {
			h.log.Error("webmail: could not drop an unsent copy", "user", o.UserID, "outbox", o.ID, "err", err)
			return
		}
		h.bus.Publish(events.Event{Type: EventSendFailed, UserID: o.UserID,
			Data: OutboxEventData{OutboxID: o.ID, Code: code, Error: strings.TrimSuffix(msg, " The message is back in Drafts.")}})
		return
	}
	m, err := h.restoreDraft(ctx, o, func(tx *store.Tx) error { return dropOutbox(ctx, tx, o) })
	if err != nil {
		// The row stays ("sending"): the next start tries again.
		h.log.Error("webmail: could not return an unsent message to Drafts", "user", o.UserID, "outbox", o.ID, "err", err)
		return
	}
	h.bus.Publish(events.Event{Type: EventSendFailed, UserID: o.UserID, MailboxID: m.MailboxID, MessageID: m.ID,
		Data: OutboxEventData{OutboxID: o.ID, DraftID: m.ID, Code: code, Error: msg}})
}

// sendFailure explains a failed delayed send to the user.
func sendFailure(err error) (code, msg string) {
	const back = " The message is back in Drafts."
	var apiErr *httpapi.Error
	var lim *submit.LimitError
	var rcpt *submit.RecipientError
	switch {
	case errors.As(err, &apiErr):
		return apiErr.Code, "Not sent: " + apiErr.Message + back
	case errors.As(err, &lim):
		m := "Not sent: you reached your sending limit."
		if lim.RetryAfter > 0 {
			m = "Not sent: you reached your sending limit. Try again in " + strconv.Itoa(int(lim.RetryAfter.Minutes())+1) + " min."
		}
		return "send_limit", m + back
	case errors.As(err, &rcpt):
		code := rcpt.Code
		if code == "" {
			code = "invalid_recipient"
		}
		return code, "Not sent: cannot send to " + rcpt.Rcpt + " (" + rcpt.Reason + ")." + back
	case errors.Is(err, submit.ErrSenderRefused):
		return "sender_not_allowed", "Not sent: you cannot send from this address." + back
	case errors.Is(err, submit.ErrNoRecipients):
		return "no_recipients", "Not sent: the message has no recipients." + back
	case errors.Is(err, submit.ErrUnavailable):
		return "sending_unavailable", "Not sent: sending mail is temporarily unavailable." + back
	case errors.Is(err, store.ErrQuotaExceeded):
		return "quota_exceeded", "Not sent: your mailbox is full." + back
	}
	return "send_failed", "The message could not be sent." + back
}

// withFreshDate answers r with its top-level Date header replaced by one
// for now: a scheduled message is dated when it goes, not when it was
// written.
func withFreshDate(r io.Reader, now time.Time) (io.Reader, error) {
	br := bufio.NewReader(r)
	var hdr bytes.Buffer
	skipping := false
	for {
		line, err := br.ReadBytes('\n')
		if err != nil && err != io.EOF {
			return nil, err
		}
		if hdr.Len()+len(line) > 1<<20 {
			return nil, errors.New("webmail: header too long")
		}
		if len(bytes.TrimRight(line, "\r\n")) == 0 { // the end of the header
			hdr.Write(line)
			break
		}
		if line[0] == ' ' || line[0] == '\t' { // a folded line
			if !skipping {
				hdr.Write(line)
			}
		} else {
			skipping = len(line) >= 5 && strings.EqualFold(string(line[:5]), "date:")
			if !skipping {
				hdr.Write(line)
			}
		}
		if err == io.EOF {
			break
		}
	}
	date := "Date: " + now.UTC().Format(time.RFC1123Z) + "\r\n"
	return io.MultiReader(strings.NewReader(date), &hdr, br), nil
}
