package logs

import (
	"context"
	"database/sql"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// sync mirrors new outbound queue activity and audit_log entries.
func (m *module) sync(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	if m.outboundReady(ctx) {
		m.maskHeldBackfill(ctx)
		m.syncOutboundNew(ctx)
		m.syncOutboundHeld(ctx)
		m.syncOutboundTracked(ctx)
	}
	m.syncAudit(ctx)
}

// outboundReady reports whether the outbound module's tables exist (they
// do whenever it is linked into the binary).
func (m *module) outboundReady(ctx context.Context) bool {
	if !m.hasOutbound {
		var n int
		_ = m.st.Reader().QueryRowContext(ctx,
			`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('outbound_messages', 'outbound_rcpts')`).Scan(&n)
		m.hasOutbound = n == 2
	}
	return m.hasOutbound
}

// startID is where a first sync begins: the first row of table younger
// than the retention period (older history is not imported).
func (m *module) startID(ctx context.Context, table, atCol string, days int) int64 {
	cut := time.Now().AddDate(0, 0, -days).UnixMilli()
	var first, last sql.NullInt64
	_ = m.st.Reader().QueryRowContext(ctx, `SELECT min(id) FROM `+table+` WHERE `+atCol+` >= ?`, cut).Scan(&first)
	if first.Valid {
		return first.Int64 - 1
	}
	_ = m.st.Reader().QueryRowContext(ctx, `SELECT max(id) FROM `+table).Scan(&last)
	return last.Int64
}

type outMsg struct {
	id, userID, size, createdAt   int64
	kind, mailFrom, msgID, source string
	forwardedFor, headerFrom      string
	hold                          string // outbound_messages.hold: 'scan' or 'held' while it waits for the spam scan or a moderator
	hidden                        bool   // outbound_messages.hidden: an alias sent it, or a DSN back to one
}

type outRcpt struct {
	id, msgID, lastAttemptAt int64
	rcpt, status             string
	attempts, lastCode       int
	lastStatus, lastErr, mta string
}

func (o *outMsg) kindName() string {
	if o.source == "dsn" {
		return "dsn"
	}
	return o.kind
}

func (o *outMsg) detail() map[string]any {
	d := map[string]any{}
	if o.source != "" {
		d["source"] = o.source
	}
	if o.forwardedFor != "" {
		d["forwardedFor"] = o.forwardedFor
	}
	if o.headerFrom != "" {
		d["headerFrom"] = o.headerFrom
	}
	return d
}

const outMsgCols = `m.id, m.user_id, m.size, m.created_at, m.kind, m.mail_from, m.msg_id, m.source, m.forwarded_for, m.header_from, m.hold, m.hidden`
const outRcptCols = `r.id, r.message_id, r.last_attempt_at, r.rcpt, r.status, r.attempts, r.last_code, r.last_status, r.last_error, r.remote_mta`

func scanMsg(sc interface{ Scan(...any) error }, o *outMsg) error {
	return sc.Scan(&o.id, &o.userID, &o.size, &o.createdAt, &o.kind, &o.mailFrom, &o.msgID, &o.source, &o.forwardedFor, &o.headerFrom, &o.hold, &o.hidden)
}

func scanRcpt(sc interface{ Scan(...any) error }, r *outRcpt) error {
	return sc.Scan(&r.id, &r.msgID, &r.lastAttemptAt, &r.rcpt, &r.status, &r.attempts, &r.lastCode, &r.lastStatus, &r.lastErr, &r.mta)
}

// mask keeps a hide-my-email alias apart from its owner (docs/ARCHITECTURE.md
// 5b): a message sent from one (envelope or header From), or a DSN back to
// one (the queue's hidden flag), is logged without the user id; a forward
// of mail an alias received is logged without the user id, the alias and
// the Message-ID, which would tie it to the inbound row of the alias.
func (o *outMsg) mask(e *entry, ac *aliasCheck) *entry {
	if submit.IsBookingSource(o.source) {
		// Booking visitors are people outside who typed their address on a
		// booking page: the log keeps their domain only.
		e.Rcpts = maskRcpts(e.Rcpts)
	}
	if o.hidden || ac.is(o.mailFrom) || ac.is(o.headerFrom) {
		e.UserID = 0
	}
	if ac.is(o.forwardedFor) {
		e.UserID = 0
		e.MsgID = ""
		delete(e.Detail, "forwardedFor")
	}
	return e
}

// attemptEntry is the log row for a recipient's latest attempt.
func attemptEntry(o *outMsg, r *outRcpt) *entry {
	st := "deferred"
	switch r.status {
	case "delivered":
		st = "delivered"
		if r.mta == "" {
			st = "local"
		}
	case "failed":
		st = "failed"
	}
	at := r.lastAttemptAt
	if at == 0 {
		at = o.createdAt
	}
	return &entry{At: time.UnixMilli(at), Direction: "out", Event: "attempt", Status: st, Kind: o.kindName(),
		Code: r.lastCode, Enhanced: r.lastStatus, Reason: r.lastErr, RemoteMTA: r.mta, QueueID: o.id, UserID: o.userID,
		Attempt: r.attempts, MailFrom: o.mailFrom, Rcpts: []string{r.rcpt}, MsgID: o.msgID, Size: o.size,
		Detail: o.detail()}
}

// localUsers resolves a locally delivered recipient to its users for the
// received counters.
func (m *module) localUsers(ctx context.Context, rcpt string) []int64 {
	route, err := m.a.Delivery.Resolve(ctx, rcpt)
	if err != nil || route == nil {
		return nil
	}
	return route.Users
}

// syncOutboundNew logs messages queued since the last sync: a "queued" row
// each, plus attempt rows for recipients already tried.
func (m *module) syncOutboundNew(ctx context.Context) {
	last, ok, err := m.state(ctx, "outbound_msg_id")
	if err != nil {
		return
	}
	if !ok {
		last = m.startID(ctx, "outbound_messages", "created_at", m.retention(ctx, settingRetention, defaultRetention))
	}
	for page := 0; page < 20 && ctx.Err() == nil; page++ {
		rows, err := m.st.Reader().QueryContext(ctx, `SELECT `+outMsgCols+` FROM outbound_messages m WHERE m.id > ? ORDER BY m.id LIMIT 200`, last)
		if err != nil {
			m.log.Warn("reading outbound queue failed", "err", err)
			return
		}
		var msgs []*outMsg
		byID := map[int64]*outMsg{}
		for rows.Next() {
			o := &outMsg{}
			if err := scanMsg(rows, o); err != nil {
				rows.Close()
				return
			}
			msgs = append(msgs, o)
			byID[o.id] = o
		}
		rows.Close()
		if len(msgs) == 0 {
			if !ok { // remember the starting point even when the queue is empty
				m.write(ctx, func(tx *store.Tx) error { return setState(ctx, tx, "outbound_msg_id", last) })
			}
			return
		}
		ids := make([]string, len(msgs))
		for i, o := range msgs {
			ids[i] = strconv.FormatInt(o.id, 10)
		}
		rrows, err := m.st.Reader().QueryContext(ctx, `SELECT `+outRcptCols+` FROM outbound_rcpts r WHERE r.message_id IN (`+
			strings.Join(ids, ",")+`) ORDER BY r.id`)
		if err != nil {
			return
		}
		rcpts := map[int64][]*outRcpt{}
		for rrows.Next() {
			r := &outRcpt{}
			if err := scanRcpt(rrows, r); err != nil {
				rrows.Close()
				return
			}
			rcpts[r.msgID] = append(rcpts[r.msgID], r)
		}
		rrows.Close()

		var entries []*entry
		var track []*outRcpt
		var held []int64
		sent, received := map[dayKey]int{}, map[dayKey]int{}
		ac := newAliasCheck(ctx, m.st)
		for _, o := range msgs {
			q := &entry{At: time.UnixMilli(o.createdAt), Direction: "out", Event: "queued", Status: "queued", Kind: o.kindName(),
				QueueID: o.id, UserID: o.userID, MailFrom: o.mailFrom, MsgID: o.msgID, Size: o.size,
				Detail: o.detail()}
			for _, r := range rcpts[o.id] {
				q.Rcpts = append(q.Rcpts, r.rcpt)
			}
			if o.hold != "" {
				// Waiting for the spam scan or a moderator: recipients by
				// domain only until it is released (syncOutboundHeld).
				q.Rcpts = maskRcpts(q.Rcpts)
				held = append(held, o.id)
			}
			entries = append(entries, o.mask(q, ac))
			// Alias mail is not counted for its owner (ARCHITECTURE 5b).
			if o.kind == "user" && o.userID > 0 && o.source != "dsn" && q.UserID > 0 {
				sent[dayKey{o.userID, day(q.At)}]++
			}
			for _, r := range rcpts[o.id] {
				if r.attempts > 0 {
					e := o.mask(attemptEntry(o, r), ac)
					entries = append(entries, e)
					if e.Status == "local" && !ac.is(r.rcpt) {
						for _, u := range m.localUsers(ctx, r.rcpt) {
							received[dayKey{u, day(e.At)}]++
						}
					}
				}
				if r.status == "queued" {
					track = append(track, r)
				}
			}
		}
		last = msgs[len(msgs)-1].id
		if !m.write(ctx, func(tx *store.Tx) error {
			for _, e := range entries {
				if err := insertEntry(ctx, tx, e); err != nil {
					return err
				}
			}
			for _, id := range held {
				if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO logs_outbound_held (queue_id) VALUES (?)`, id); err != nil {
					return err
				}
			}
			for _, r := range track {
				if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO logs_outbound_track (rcpt_id, attempts) VALUES (?, ?)`, r.id, r.attempts); err != nil {
					return err
				}
			}
			if err := addDaily(ctx, tx, received, sent); err != nil {
				return err
			}
			return setState(ctx, tx, "outbound_msg_id", last)
		}) {
			return
		}
		ok = true
		if len(msgs) < 200 {
			return
		}
	}
}

// Held outgoing mail (docs/TEAM.md, held mail): while a message waits for
// the spam scan or a moderator, moderators may see its recipients by domain
// only, and only after the sender allowed a review its addresses (audited,
// internal/outbound/heldconsent.go). The delivery log is open to moderators
// without that audit, so a queued row is mirrored with "…@domain"
// recipients while its message is on hold, and the queue id is remembered
// in logs_outbound_held. Masking at mirror time keeps the addresses out of
// the stored row and the address index, so neither the list, the detail
// nor the address search can find them. Once the hold is released
// (approved, or the scan let it through) the row gets its recipients back;
// a rejected, withdrawn or deleted message keeps the masked row. Attempt
// rows are only written after a release (held mail is never tried).

// maskRcpts shows recipients by domain only, as the queue detail does.
func maskRcpts(rcpts []string) []string {
	out := make([]string, len(rcpts))
	for i, r := range rcpts {
		out[i] = store.MaskRecipient(r)
	}
	return out
}

// setQueuedRcpts replaces the recipients of a queue message's "queued" rows
// and their address index.
func setQueuedRcpts(ctx context.Context, tx *store.Tx, queueID int64, rcpts []string) error {
	rows, err := tx.QueryContext(ctx, `SELECT id FROM logs_delivery WHERE queue_id = ? AND event = 'queued'`, queueID)
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	js, _ := json.Marshal(nonNil(rcpts))
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx, `UPDATE logs_delivery SET rcpts = ? WHERE id = ?`, string(js), id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM logs_delivery_addrs WHERE entry_id = ? AND role = 't'`, id); err != nil {
			return err
		}
		if err := insertAddrs(ctx, tx, id, "t", rcpts); err != nil {
			return err
		}
	}
	return nil
}

// queueRcpts lists a queue message's recipients.
func (m *module) queueRcpts(ctx context.Context, queueID int64) ([]string, error) {
	rows, err := m.st.Reader().QueryContext(ctx, `SELECT r.rcpt, coalesce(o.source, '') FROM outbound_rcpts r
		LEFT JOIN outbound_messages o ON o.id = r.message_id WHERE r.message_id = ? ORDER BY r.id`, queueID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var r, source string
		if err := rows.Scan(&r, &source); err != nil {
			return nil, err
		}
		if submit.IsBookingSource(source) {
			r = store.MaskRecipient(r)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// maskHeldBackfill masks, once, the queued rows that earlier versions
// mirrored with full recipients for messages still on hold.
func (m *module) maskHeldBackfill(ctx context.Context) {
	if _, ok, err := m.state(ctx, "held_masked"); err != nil || ok {
		return
	}
	rows, err := m.st.Reader().QueryContext(ctx, `SELECT id FROM outbound_messages WHERE hold <> '' ORDER BY id`)
	if err != nil {
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	set := map[int64][]string{}
	for _, id := range ids {
		rcpts, err := m.queueRcpts(ctx, id)
		if err != nil {
			return
		}
		set[id] = maskRcpts(rcpts)
	}
	m.write(ctx, func(tx *store.Tx) error {
		for id, rcpts := range set {
			if err := setQueuedRcpts(ctx, tx, id, rcpts); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO logs_outbound_held (queue_id) VALUES (?)`, id); err != nil {
				return err
			}
		}
		return setState(ctx, tx, "held_masked", 1)
	})
}

// syncOutboundHeld gives a released message's queued rows their recipients
// back and stops watching messages that are released, rejected or gone.
func (m *module) syncOutboundHeld(ctx context.Context) {
	rows, err := m.st.Reader().QueryContext(ctx, `SELECT h.queue_id, coalesce(m.hold, ''), m.id IS NULL,
		EXISTS (SELECT 1 FROM outbound_spam s WHERE s.message_id = h.queue_id AND (s.decision = 'rejected' OR s.verdict = 'reject'))
		FROM logs_outbound_held h LEFT JOIN outbound_messages m ON m.id = h.queue_id ORDER BY h.queue_id LIMIT 500`)
	if err != nil {
		return
	}
	var drop []int64
	release := map[int64][]string{}
	type hrow struct {
		id             int64
		hold           string
		gone, rejected bool
	}
	var list []hrow
	for rows.Next() {
		var r hrow
		if rows.Scan(&r.id, &r.hold, &r.gone, &r.rejected) == nil {
			list = append(list, r)
		}
	}
	rows.Close()
	for _, r := range list {
		switch {
		case r.hold != "" && !r.gone:
			continue // still waiting
		case r.gone, r.rejected:
			drop = append(drop, r.id) // never released: stays masked
		default:
			rcpts, err := m.queueRcpts(ctx, r.id)
			if err != nil {
				return
			}
			release[r.id] = rcpts
		}
	}
	if len(drop) == 0 && len(release) == 0 {
		return
	}
	m.write(ctx, func(tx *store.Tx) error {
		for id, rcpts := range release {
			if err := setQueuedRcpts(ctx, tx, id, rcpts); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM logs_outbound_held WHERE queue_id = ?`, id); err != nil {
				return err
			}
		}
		for _, id := range drop {
			if _, err := tx.ExecContext(ctx, `DELETE FROM logs_outbound_held WHERE queue_id = ?`, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// syncOutboundTracked logs new attempts of recipients that were still
// queued at the last sync, and stops tracking finished ones.
func (m *module) syncOutboundTracked(ctx context.Context) {
	rows, err := m.st.Reader().QueryContext(ctx, `SELECT rcpt_id, attempts FROM logs_outbound_track ORDER BY rcpt_id`)
	if err != nil {
		return
	}
	known := map[int64]int{}
	var ids []int64
	for rows.Next() {
		var id int64
		var n int
		if rows.Scan(&id, &n) == nil {
			known[id] = n
			ids = append(ids, id)
		}
	}
	rows.Close()
	for len(ids) > 0 && ctx.Err() == nil {
		chunk := ids[:min(len(ids), 400)]
		ids = ids[len(chunk):]
		list := make([]string, len(chunk))
		for i, id := range chunk {
			list[i] = strconv.FormatInt(id, 10)
		}
		rr, err := m.st.Reader().QueryContext(ctx, `SELECT `+outRcptCols+`, `+outMsgCols+`
			FROM outbound_rcpts r JOIN outbound_messages m ON m.id = r.message_id WHERE r.id IN (`+strings.Join(list, ",")+`)`)
		if err != nil {
			return
		}
		found := map[int64]bool{}
		var entries []*entry
		update := map[int64]int{}
		var done []int64
		received := map[dayKey]int{}
		ac := newAliasCheck(ctx, m.st)
		for rr.Next() {
			r, o := &outRcpt{}, &outMsg{}
			if err := rr.Scan(&r.id, &r.msgID, &r.lastAttemptAt, &r.rcpt, &r.status, &r.attempts, &r.lastCode, &r.lastStatus, &r.lastErr, &r.mta,
				&o.id, &o.userID, &o.size, &o.createdAt, &o.kind, &o.mailFrom, &o.msgID, &o.source, &o.forwardedFor, &o.headerFrom, &o.hold, &o.hidden); err != nil {
				rr.Close()
				return
			}
			found[r.id] = true
			if r.attempts > known[r.id] {
				e := o.mask(attemptEntry(o, r), ac)
				entries = append(entries, e)
				if e.Status == "local" && !ac.is(r.rcpt) {
					for _, u := range m.localUsers(ctx, r.rcpt) {
						received[dayKey{u, day(e.At)}]++
					}
				}
			}
			if r.status != "queued" {
				done = append(done, r.id)
			} else if r.attempts != known[r.id] {
				update[r.id] = r.attempts
			}
		}
		rr.Close()
		for _, id := range chunk {
			if !found[id] { // deleted from the queue meanwhile
				done = append(done, id)
			}
		}
		if len(entries) == 0 && len(update) == 0 && len(done) == 0 {
			continue
		}
		m.write(ctx, func(tx *store.Tx) error {
			for _, e := range entries {
				if err := insertEntry(ctx, tx, e); err != nil {
					return err
				}
			}
			for id, n := range update {
				if _, err := tx.ExecContext(ctx, `UPDATE logs_outbound_track SET attempts = ? WHERE rcpt_id = ?`, n, id); err != nil {
					return err
				}
			}
			for _, id := range done {
				if _, err := tx.ExecContext(ctx, `DELETE FROM logs_outbound_track WHERE rcpt_id = ?`, id); err != nil {
					return err
				}
			}
			return addDaily(ctx, tx, received, nil)
		})
	}
}

// ---------------------------------------------------------------- audit log

// syncAudit copies audit_log entries into the activity log: for the acting
// user, and for the account an administrator acted on (target = its email).
// Login entries are imported only from before this module ran; since then
// auth.EventLogin is the richer source.
func (m *module) syncAudit(ctx context.Context) {
	since, _, err := m.state(ctx, "since")
	if err != nil {
		return
	}
	last, ok, err := m.state(ctx, "audit_id")
	if err != nil {
		return
	}
	if !ok {
		last = m.startID(ctx, "audit_log", "at", m.retention(ctx, settingActivityRetention, defaultActivityRetention))
		m.write(ctx, func(tx *store.Tx) error { return setState(ctx, tx, "audit_id", last) })
	}
	for page := 0; page < 20 && ctx.Err() == nil; page++ {
		rows, err := m.st.Reader().QueryContext(ctx, `SELECT a.id, a.at, coalesce(a.user_id, 0), a.actor, a.action, a.target, a.detail,
			coalesce((SELECT u.id FROM users u WHERE u.email = lower(a.target) AND a.target LIKE '%@%'), 0)
			FROM audit_log a WHERE a.id > ? ORDER BY a.id LIMIT 500`, last)
		if err != nil {
			m.log.Warn("reading audit log failed", "err", err)
			return
		}
		type arow struct {
			id, at, userID, targetID      int64
			actor, action, target, detail string
		}
		var list []arow
		for rows.Next() {
			var r arow
			if err := rows.Scan(&r.id, &r.at, &r.userID, &r.actor, &r.action, &r.target, &r.detail, &r.targetID); err != nil {
				rows.Close()
				return
			}
			list = append(list, r)
		}
		rows.Close()
		if len(list) == 0 {
			return
		}
		last = list[len(list)-1].id
		if !m.write(ctx, func(tx *store.Tx) error {
			for _, r := range list {
				action := r.action
				switch action {
				case "auth.login", "auth.login_failed":
					if r.at >= since {
						continue
					}
					action = strings.TrimPrefix(action, "auth.")
				}
				if !json.Valid([]byte(r.detail)) {
					r.detail = "{}"
				}
				ins := func(userID, actorID int64) error {
					_, err := tx.ExecContext(ctx, `INSERT INTO logs_activity (user_id, actor_id, at, last_at, action, protocol, target, detail)
						VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, userID, actorID, r.at, r.at, action, r.actor, r.target, r.detail)
					return err
				}
				if r.userID > 0 {
					if err := ins(r.userID, 0); err != nil {
						return err
					}
				}
				if r.targetID > 0 && r.targetID != r.userID {
					actor := r.userID
					if actor == 0 {
						actor = -1 // the CLI or the system
					}
					if err := ins(r.targetID, actor); err != nil {
						return err
					}
				}
			}
			return setState(ctx, tx, "audit_id", last)
		}) {
			return
		}
		if len(list) < 500 {
			return
		}
	}
}
