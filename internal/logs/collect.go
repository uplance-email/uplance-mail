package logs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/accountnum"
	"uplancemail/internal/aliases"
	"uplancemail/internal/auth"
	"uplancemail/internal/events"
	"uplancemail/internal/logip"
	"uplancemail/internal/smtpin"
	"uplancemail/internal/store"
)

const (
	flushEvery  = time.Second
	syncEvery   = 5 * time.Second
	pruneEvery  = time.Hour
	maxBatch    = 500
	writeBudget = 10 * time.Second // per store transaction
)

// batch collects bus events between two flushes.
type batch struct {
	txs    []*smtpin.TransactionLog
	logins []*auth.LoginEvent
}

func (b *batch) len() int { return len(b.txs) + len(b.logins) }

// run is the module's single worker: it turns bus events into rows,
// mirrors the outbound queue and the audit log, and prunes old rows.
func (m *module) run(ctx context.Context) {
	defer m.sub.Close()
	m.bootstrap(ctx)
	flush := time.NewTicker(flushEvery)
	defer flush.Stop()
	syncT := time.NewTicker(syncEvery)
	defer syncT.Stop()
	pruneT := time.NewTicker(pruneEvery)
	defer pruneT.Stop()

	m.sync(ctx)
	m.prune(ctx)
	var b batch
	wantSync := false
	for {
		select {
		case <-ctx.Done():
			// Final flush of what is already buffered; the store closes after us.
			for done := false; !done; {
				select {
				case ev, ok := <-m.sub.C:
					if !ok {
						done = true
					} else {
						m.collect(&b, ev)
					}
				default:
					done = true
				}
			}
			fctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			m.flush(fctx, &b)
			cancel()
			return
		case ev, ok := <-m.sub.C:
			if !ok {
				return
			}
			if m.collect(&b, ev) {
				wantSync = true
			}
			if b.len() >= maxBatch {
				m.flush(ctx, &b)
			}
		case <-flush.C:
			if m.sub.Overflowed() {
				m.log.Warn("log events were dropped: the logger fell behind")
			}
			m.flush(ctx, &b)
			if wantSync {
				wantSync = false
				m.sync(ctx)
			}
		case <-syncT.C:
			m.sync(ctx)
		case <-pruneT.C:
			m.prune(ctx)
		}
	}
}

// collect adds a bus event to the batch. It reports whether the event
// signals outbound queue activity worth an early sync.
func (m *module) collect(b *batch, ev events.Event) bool {
	switch ev.Type {
	case smtpin.EventTransaction:
		if tl, ok := ev.Data.(*smtpin.TransactionLog); ok && tl != nil {
			b.txs = append(b.txs, tl)
		}
	case auth.EventLogin:
		if le, ok := ev.Data.(*auth.LoginEvent); ok && le != nil {
			b.logins = append(b.logins, le)
		}
	case "outbound.queued", "outbound.failed", "outbound.delayed":
		return true
	}
	return false
}

// bootstrap records when the module first ran: audit_log login entries
// older than that are imported, newer ones come from auth.EventLogin.
func (m *module) bootstrap(ctx context.Context) {
	if _, ok, err := m.state(ctx, "since"); err == nil && !ok {
		m.write(ctx, func(tx *store.Tx) error { return setState(ctx, tx, "since", time.Now().UnixMilli()) })
	}
}

// write runs fn in a store transaction with a time budget and logs failures.
func (m *module) write(ctx context.Context, fn func(tx *store.Tx) error) bool {
	wctx, cancel := context.WithTimeout(ctx, writeBudget)
	defer cancel()
	if err := m.st.Write(wctx, fn); err != nil {
		if !errors.Is(err, context.Canceled) {
			m.log.Warn("writing logs failed", "err", err)
		}
		return false
	}
	return true
}

func (m *module) state(ctx context.Context, key string) (int64, bool, error) {
	var v int64
	err := m.st.Reader().QueryRowContext(ctx, `SELECT value FROM logs_state WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return v, err == nil, err
}

func setState(ctx context.Context, tx *store.Tx, key string, v int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO logs_state (key, value) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, v)
	return err
}

// ---------------------------------------------------------------- flush

// entry is one logs_delivery row.
type entry struct {
	At                             time.Time
	Direction, Event, Status, Kind string
	Stage, Check, Enhanced, Reason string
	Code                           int
	SessionID, HELO, TLS           string // never the client's address
	MailFrom                       string
	Rcpts                          []string
	MsgID                          string
	Size                           int64
	RemoteMTA                      string
	QueueID, UserID                int64
	Attempt                        int
	Detail                         map[string]any
}

type mailboxInfo struct {
	name, specialUse string
}

// flush writes the batch in one transaction and empties it. Lookups that
// need the database run before, outside the writer lock.
func (m *module) flush(ctx context.Context, b *batch) {
	if b.len() == 0 {
		return
	}
	defer func() { *b = batch{} }()

	mboxes := map[int64]mailboxInfo{}
	for _, tl := range b.txs {
		for _, d := range tl.Delivered {
			if d.MailboxID > 0 {
				mboxes[d.MailboxID] = mailboxInfo{}
			}
		}
	}
	for id := range mboxes {
		var mi mailboxInfo
		if err := m.st.Reader().QueryRowContext(ctx, `SELECT name, special_use FROM mailboxes WHERE id = ?`, id).Scan(&mi.name, &mi.specialUse); err == nil {
			mboxes[id] = mi
		}
	}
	// Rate-limited attempts are refused before the account is looked up.
	for _, le := range b.logins {
		if le.UserID != 0 || le.Reason != "rate_limited" {
			continue
		}
		if strings.Contains(le.Login, "@") {
			_ = m.st.Reader().QueryRowContext(ctx, `SELECT id FROM users WHERE email = ?`, le.Login).Scan(&le.UserID)
		} else if n, ok := accountnum.Normalize(le.Login); ok {
			_ = m.st.Reader().QueryRowContext(ctx, `SELECT id FROM users WHERE account_number = ?`, n).Scan(&le.UserID)
		}
	}

	var entries []*entry
	received := map[dayKey]int{}
	ac := newAliasCheck(ctx, m.st)
	for _, tl := range b.txs {
		e := inboundEntry(tl, mboxes, ac)
		entries = append(entries, e)
		for _, uid := range m.receivedUsers(tl, ac) {
			received[dayKey{uid, day(tl.At)}]++
		}
	}
	m.write(ctx, func(tx *store.Tx) error {
		for _, e := range entries {
			if err := insertEntry(ctx, tx, e); err != nil {
				return err
			}
		}
		if err := addDaily(ctx, tx, received, nil); err != nil {
			return err
		}
		for _, le := range b.logins {
			// password_required is the first half of a normal switch to
			// sign-in v2 (the browser sends the auth key alone, then the
			// password with it): not a failed sign-in for the user to see.
			if le.UserID <= 0 || le.Reason == "password_required" {
				continue
			}
			if err := insertLogin(ctx, tx, le); err != nil {
				return err
			}
		}
		return nil
	})
}

// receivedUsers are the users whose received counter (logs_daily) a
// transaction raises. A copy filed through a hide-my-email alias is not
// counted (ARCHITECTURE 5b): the counter is shown to administrators. Since
// delivery keeps one copy per user and the alias wins it, the owner's
// copy of [alias, owner's address] is filed through the alias; it is
// counted when another, ordinary recipient of the transaction reaches the
// same user, so an envelope that lists a guessed owner moves that user's
// counter the same way whether or not the guess is right.
func (m *module) receivedUsers(tl *smtpin.TransactionLog, ac *aliasCheck) []int64 {
	var out []int64
	var open map[int64]bool // users reached by an ordinary recipient
	for _, d := range tl.Delivered {
		if d.Discarded || d.UserID <= 0 {
			continue
		}
		if !ac.is(d.Rcpt) {
			out = append(out, d.UserID)
			continue
		}
		if open == nil {
			open = map[int64]bool{}
			for _, r := range tl.Rcpts {
				if ac.is(r) {
					continue
				}
				for _, u := range m.localUsers(ac.ctx, r) {
					open[u] = true
				}
			}
		}
		if open[d.UserID] {
			out = append(out, d.UserID)
		}
	}
	return out
}

// inboundEntry turns an SMTP transaction into a delivery log row. The
// connecting address (tl.RemoteIP) is left out on purpose: no IP address is
// written to disk, and HELO names that are address literals are masked.
//
// A transaction with a hide-my-email recipient is logged with one entry per
// RCPT carrying the transaction's status only: no user id, no mailbox, no
// junk or discard mark and no over-quota list (ARCHITECTURE 5b). Delivery
// keeps one copy per user, so per-user entries would show whether the alias
// and another listed address belong to the same account.
func inboundEntry(tl *smtpin.TransactionLog, mboxes map[int64]mailboxInfo, ac *aliasCheck) *entry {
	e := &entry{At: tl.At, Direction: "in", Event: "smtp", Status: tl.Outcome, Stage: tl.Stage, Check: tl.Check,
		Code: tl.Code, Enhanced: tl.Enhanced, Reason: logip.Scrub(tl.Reason), SessionID: tl.SessionID,
		HELO: maskHELO(tl.HELO), TLS: tl.TLS, MailFrom: tl.MailFrom, Rcpts: tl.Rcpts, MsgID: tl.MessageID, Size: tl.Size,
		Detail: map[string]any{}}
	if tl.Spam || tl.SpamScore != 0 || len(tl.SpamReasons) > 0 {
		e.Detail["spam"] = map[string]any{"isSpam": tl.Spam, "score": tl.SpamScore, "reasons": nonNil(tl.SpamReasons)}
	}
	if tl.Outcome != "delivered" {
		return e
	}
	hidden := false
	for _, r := range tl.Rcpts {
		hidden = hidden || ac.is(r)
	}
	for _, d := range tl.Delivered {
		hidden = hidden || ac.is(d.Rcpt)
	}
	if hidden {
		deliveries := []map[string]any{}
		for _, r := range tl.Rcpts {
			deliveries = append(deliveries, map[string]any{"rcpt": r, "status": tl.Outcome})
		}
		e.Detail["deliveries"] = deliveries
		if len(tl.Forwarded) > 0 {
			e.Detail["forwarded"] = tl.Forwarded
		}
		return e
	}
	var deliveries []map[string]any
	junk, kept := false, 0
	for _, d := range tl.Delivered {
		x := map[string]any{"rcpt": d.Rcpt, "userId": d.UserID}
		if d.Discarded {
			x["discarded"] = true
		} else {
			kept++
			mi := mboxes[d.MailboxID]
			x["mailbox"] = mi.name
			if mi.specialUse == "junk" {
				x["junk"] = true
				junk = true
			}
		}
		deliveries = append(deliveries, x)
	}
	if len(deliveries) > 0 {
		e.Detail["deliveries"] = deliveries
	}
	if len(tl.Forwarded) > 0 {
		e.Detail["forwarded"] = tl.Forwarded
	}
	if len(tl.OverQuota) > 0 {
		e.Detail["overQuota"] = tl.OverQuota
	}
	switch {
	case junk:
		e.Status = "junk"
	case kept == 0 && len(tl.Forwarded) > 0:
		e.Status = "forwarded"
	case kept == 0:
		e.Status = "discarded"
	}
	return e
}

// maskHELO hides HELO arguments that are IP addresses ("[192.0.2.1]", bare
// addresses, IPv6): those would put the client's address into the log. Unlike
// logip.HELO it ignores the development switch: this goes to disk.
func maskHELO(h string) string {
	h = strings.TrimSpace(h)
	if h != "" && logip.IsAddressLiteral(h) {
		return logip.Masked
	}
	return h
}

// aliasCheck answers whether an address is a hide-my-email alias (issued:
// live or deleted, aliases.Issued), once per address and flush. A lookup
// error counts as an alias: the log then leaves the owner out.
type aliasCheck struct {
	ctx  context.Context
	st   *store.Store
	seen map[string]bool
}

func newAliasCheck(ctx context.Context, st *store.Store) *aliasCheck {
	return &aliasCheck{ctx: ctx, st: st, seen: map[string]bool{}}
}

func (c *aliasCheck) is(addr string) bool {
	addr = strings.ToLower(strings.TrimSpace(addr))
	if addr == "" {
		return false
	}
	v, ok := c.seen[addr]
	if !ok {
		issued, err := aliases.Issued(c.ctx, c.st, addr)
		v = issued || err != nil
		c.seen[addr] = v
	}
	return v
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func insertEntry(ctx context.Context, tx *store.Tx, e *entry) error {
	rcpts, _ := json.Marshal(nonNil(e.Rcpts))
	detail := []byte("{}")
	if len(e.Detail) > 0 {
		detail, _ = json.Marshal(e.Detail)
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO logs_delivery (at, direction, event, status, kind, stage, check_name, code, enhanced,
		reason, session_id, helo, tls, mail_from, rcpts, msg_id, size, remote_mta, queue_id, attempt, user_id, detail)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.At.UnixMilli(), e.Direction, e.Event, e.Status, e.Kind, e.Stage, trunc(e.Check, 64), e.Code, trunc(e.Enhanced, 16),
		trunc(e.Reason, 1000), e.SessionID, trunc(e.HELO, 255), e.TLS, trunc(e.MailFrom, 320), string(rcpts),
		trunc(e.MsgID, 300), e.Size, trunc(e.RemoteMTA, 255), e.QueueID, e.Attempt, e.UserID, string(detail))
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	if err := insertAddrs(ctx, tx, id, "f", []string{e.MailFrom}); err != nil {
		return err
	}
	return insertAddrs(ctx, tx, id, "t", e.Rcpts)
}

// insertAddrs indexes the addresses of a delivery log row (role 'f' or 't'),
// lowercased, for address and domain search.
func insertAddrs(ctx context.Context, tx *store.Tx, id int64, role string, addrs []string) error {
	seen := map[string]bool{}
	for _, addr := range addrs {
		addr = strings.ToLower(strings.TrimSpace(addr))
		at := strings.LastIndexByte(addr, '@')
		if at <= 0 || at == len(addr)-1 || len(addr) > 320 || seen[addr] {
			continue
		}
		seen[addr] = true
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO logs_delivery_addrs (entry_id, role, addr, domain) VALUES (?, ?, ?, ?)`,
			id, role, addr, addr[at+1:]); err != nil {
			return err
		}
	}
	return nil
}

// insertLogin records a login attempt: when, how (protocol, method), the
// browser or app (user agent) and the result, never the client's address.
// Everything except a successful web sign-in is aggregated per UTC day,
// protocol, client and result.
func insertLogin(ctx context.Context, tx *store.Tx, le *auth.LoginEvent) error {
	action := "login"
	if !le.Success {
		action = "login_failed"
	}
	d := map[string]any{}
	if le.Method != "" {
		d["method"] = le.Method
	}
	if le.Reason != "" {
		d["reason"] = le.Reason
	}
	detail, _ := json.Marshal(d)
	var agg any
	if !(le.Success && le.Protocol == "web") {
		agg = strings.Join([]string{day(le.At), action, le.Protocol, le.UserAgent, le.Method, le.Reason}, "|")
	}
	at := le.At.UnixMilli()
	_, err := tx.ExecContext(ctx, `INSERT INTO logs_activity (user_id, at, last_at, count, action, protocol, user_agent, detail, agg_key)
		VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?)
		ON CONFLICT (user_id, agg_key) WHERE agg_key IS NOT NULL
		DO UPDATE SET count = count + 1, last_at = max(last_at, excluded.last_at)`,
		le.UserID, at, at, action, le.Protocol, le.UserAgent, string(detail), agg)
	return err
}

type dayKey struct {
	user int64
	day  string
}

func addDaily(ctx context.Context, tx *store.Tx, received, sent map[dayKey]int) error {
	for k, n := range received {
		if _, err := tx.ExecContext(ctx, `INSERT INTO logs_daily (user_id, day, received) VALUES (?, ?, ?)
			ON CONFLICT (user_id, day) DO UPDATE SET received = received + excluded.received`, k.user, k.day, n); err != nil {
			return err
		}
	}
	for k, n := range sent {
		if _, err := tx.ExecContext(ctx, `INSERT INTO logs_daily (user_id, day, sent) VALUES (?, ?, ?)
			ON CONFLICT (user_id, day) DO UPDATE SET sent = sent + excluded.sent`, k.user, k.day, n); err != nil {
			return err
		}
	}
	return nil
}

func day(t time.Time) string { return t.UTC().Format(time.DateOnly) }

func trunc(s string, n int) string {
	if len(s) > n {
		// Never half a character: senders may be internationalized (RFC 6531).
		return strings.ToValidUTF8(s[:n], "")
	}
	return s
}

// ---------------------------------------------------------------- retention

// retention reads a days setting, clamped to 1..maxRetention.
func (m *module) retention(ctx context.Context, key string, def int) int {
	v, ok, err := m.st.GetSetting(ctx, key)
	if err != nil || !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 1 {
		return def
	}
	if key == settingRetention {
		return min(n, maxDeliveryRetention)
	}
	return min(n, maxRetention)
}

// prune deletes rows past their retention in small transactions, so the
// single store writer is never held for long.
func (m *module) prune(ctx context.Context) {
	const chunk = 2000
	cut := time.Now().AddDate(0, 0, -m.retention(ctx, settingRetention, defaultRetention)).UnixMilli()
	for ctx.Err() == nil {
		n := 0
		if !m.write(ctx, func(tx *store.Tx) error {
			rows, err := tx.QueryContext(ctx, `SELECT id FROM logs_delivery WHERE at < ? LIMIT ?`, cut, chunk)
			if err != nil {
				return err
			}
			var ids []string
			for rows.Next() {
				var id int64
				if err := rows.Scan(&id); err != nil {
					rows.Close()
					return err
				}
				ids = append(ids, strconv.FormatInt(id, 10))
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			n = len(ids)
			if n == 0 {
				return nil
			}
			list := strings.Join(ids, ",") // integers only
			if _, err := tx.ExecContext(ctx, `DELETE FROM logs_delivery_addrs WHERE entry_id IN (`+list+`)`); err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `DELETE FROM logs_delivery WHERE id IN (`+list+`)`)
			return err
		}) || n < chunk {
			break
		}
	}
	acut := time.Now().AddDate(0, 0, -m.retention(ctx, settingActivityRetention, defaultActivityRetention))
	for ctx.Err() == nil {
		var n int64
		if !m.write(ctx, func(tx *store.Tx) error {
			res, err := tx.ExecContext(ctx, `DELETE FROM logs_activity WHERE id IN (SELECT id FROM logs_activity WHERE last_at < ? LIMIT ?)`,
				acut.UnixMilli(), chunk)
			if err != nil {
				return err
			}
			n, _ = res.RowsAffected()
			return nil
		}) || n < chunk {
			break
		}
	}
	m.write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM logs_daily WHERE day < ?`, day(acut))
		return err
	})
}
