package webmail

import (
	"context"
	"net/http"
	"strings"
	"time"

	"uplancemail/internal/httpapi"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
)

// Conversation view: GET /api/threads lists a mailbox one conversation per
// row, newest activity first. The order comes from webmail_thread_heads
// (migration 0004, maintained by triggers on messages), so a page costs an
// index range scan plus a lookup of the threads on it, whatever the size of
// the mailbox.

// maxParticipants caps ThreadDTO.Participants.
const maxParticipants = 10

// ThreadDTO is one conversation in a mailbox listing. The embedded message
// is the newest one of the thread in that mailbox (opening it shows the whole
// conversation via GET /api/threads/{id}); Seen and Flagged describe the
// thread: unread if any of its messages here is, flagged if any is.
type ThreadDTO struct {
	MessageDTO
	Count        int               `json:"count"`        // messages in the conversation (Trash/Junk only count when listing them)
	Unread       int               `json:"unread"`       // unread messages of the thread in this mailbox
	Participants []mailmsg.Address `json:"participants"` // senders, oldest first, each once
	MessageIDs   []int64           `json:"messageIds"`   // the thread's messages in this mailbox: what bulk actions apply to
}

// GET /api/threads?mailbox=<id|role>&cursor=<token>&limit=<1..200>
func (h *handlers) listThreads(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	mb, err := h.resolveMailbox(r, u.ID, r.URL.Query().Get("mailbox"))
	if err != nil {
		return err
	}
	limit, cursor, err := httpapi.PageParams(r, 50, 200)
	if err != nil {
		return err
	}
	var after *store.Cursor
	if cursor != "" {
		c, err := store.ParseCursor(cursor)
		if err != nil {
			return httpapi.ErrInvalidCursor
		}
		after = &c
	}
	items, err := h.threadPage(ctx, u.ID, mb, after, limit+1) // one extra row tells us whether a next page exists
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, httpapi.NewPage(items, limit, func(t *ThreadDTO) ThreadDTO { return *t },
		func(t *ThreadDTO) string { return store.Cursor{Date: t.Date.UnixMilli(), ID: t.ID}.String() }))
	return nil
}

// threadPage answers up to limit conversations of mb older than after.
func (h *handlers) threadPage(ctx context.Context, userID int64, mb *store.Mailbox, after *store.Cursor, limit int) ([]*ThreadDTO, error) {
	q := `SELECT thread_id, latest_id FROM webmail_thread_heads WHERE mailbox_id = ?`
	args := []any{mb.ID}
	if after != nil {
		q += ` AND (latest_date, latest_id) < (?, ?)`
		args = append(args, after.Date, after.ID)
	}
	rows, err := h.st.Reader().QueryContext(ctx, q+` ORDER BY latest_date DESC, latest_id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	type head struct{ thread, latest int64 }
	var heads []head
	for rows.Next() {
		var hd head
		if err := rows.Scan(&hd.thread, &hd.latest); err != nil {
			rows.Close()
			return nil, err
		}
		heads = append(heads, hd)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if len(heads) == 0 {
		return []*ThreadDTO{}, nil
	}

	out := make([]*ThreadDTO, 0, len(heads))
	byThread := map[int64]*ThreadDTO{}
	tids := make([]any, 0, len(heads)+1)
	tids = append(tids, userID)
	latest := make([]*store.Message, 0, len(heads))
	for _, hd := range heads {
		m, err := h.st.MessageByID(ctx, userID, hd.latest)
		if err != nil {
			continue // removed since the read above
		}
		t := &ThreadDTO{MessageDTO: NewMessageDTO(m), Participants: []mailmsg.Address{}, MessageIDs: []int64{}}
		t.Seen, t.Flagged, t.HasAttachments = true, false, false
		out = append(out, t)
		latest = append(latest, m)
		byThread[hd.thread] = t
		tids = append(tids, hd.thread)
	}
	if len(out) == 0 {
		return out, nil
	}
	marks, err := h.aliasMarks(ctx, userID, latest...)
	if err != nil {
		return nil, err
	}
	for _, t := range out {
		t.markAlias(marks)
	}
	if err := h.threadSnoozes(ctx, userID, mb, out); err != nil {
		return nil, err
	}

	// Every message of these threads, in any mailbox: the per-thread facts.
	hidden := mb.SpecialUse != store.SpecialTrash && mb.SpecialUse != store.SpecialJunk
	rows, err = h.st.Reader().QueryContext(ctx, `SELECT m.thread_id, m.id, m.mailbox_id, m.flags, m.from_name, m.from_addr,
			m.has_attachments, b.special_use
		FROM messages m JOIN mailboxes b ON b.id = m.mailbox_id
		WHERE m.user_id = ? AND m.thread_id IN (?`+strings.Repeat(", ?", len(tids)-2)+`)
		ORDER BY m.internal_date, m.id`, tids...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seenFrom := map[int64]map[string]bool{}
	for rows.Next() {
		var (
			thread, id, mailbox int64
			flags               store.Flags
			name, addr, special string
			att                 bool
		)
		if err := rows.Scan(&thread, &id, &mailbox, &flags, &name, &addr, &att, &special); err != nil {
			return nil, err
		}
		t := byThread[thread]
		if t == nil {
			continue
		}
		here := mailbox == mb.ID
		if !here && hidden && (special == store.SpecialTrash || special == store.SpecialJunk) {
			continue
		}
		t.Count++
		if here {
			if len(t.MessageIDs) < maxBulk {
				t.MessageIDs = append(t.MessageIDs, id)
			}
			if !flags.Has(store.FlagSeen) {
				t.Unread++
				t.Seen = false
			}
			if flags.Has(store.FlagFlagged) {
				t.Flagged = true
			}
			t.HasAttachments = t.HasAttachments || att
		}
		if addr == "" {
			continue
		}
		s := seenFrom[thread]
		if s == nil {
			s = map[string]bool{}
			seenFrom[thread] = s
		}
		if !s[addr] && len(t.Participants) < maxParticipants {
			s[addr] = true
			t.Participants = append(t.Participants, mailmsg.Address{Name: name, Email: addr})
		}
	}
	return out, rows.Err()
}

// threadSnoozes sets SnoozedUntil of conversations in the Snoozed folder:
// the earliest wake time of their messages there.
func (h *handlers) threadSnoozes(ctx context.Context, userID int64, mb *store.Mailbox, out []*ThreadDTO) error {
	if !isSnoozedBox(mb) {
		return nil
	}
	args := make([]any, 0, len(out)+2)
	args = append(args, userID, mb.ID)
	byThread := map[int64]*ThreadDTO{}
	for _, t := range out {
		args = append(args, t.ThreadID)
		byThread[t.ThreadID] = t
	}
	rows, err := h.st.Reader().QueryContext(ctx, `SELECT m.thread_id, min(s.wake_at) FROM webmail_snoozes s
		JOIN messages m ON m.id = s.message_id
		WHERE s.user_id = ? AND m.mailbox_id = ? AND m.thread_id IN (?`+strings.Repeat(", ?", len(out)-1)+`)
		GROUP BY m.thread_id`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var thread, at int64
		if err := rows.Scan(&thread, &at); err != nil {
			return err
		}
		if t := byThread[thread]; t != nil {
			u := time.UnixMilli(at).UTC()
			t.SnoozedUntil = &u
		}
	}
	return rows.Err()
}
