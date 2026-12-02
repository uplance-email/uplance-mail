package outbound

// Outbound spam block, part 2: acting on the verdict. KindUser mail that
// arrives through Submit (webmail, SMTP submission) is scanned before its
// transaction, so a rejection reaches the sender as a submission error
// (SMTP 554 5.7.1, HTTP 422). Mail queued through SubmitTx (forwards; the
// caller's transaction must not wait on the network) is queued with hold =
// 'scan' and scanned in the background before the runner may pick it up.
// Held mail waits for an admin (spamapi.go). Holds and rejects count as
// blocks; BlockLimit of them within BlockWindowHours suspend the user's
// sending (not the login) until an admin lifts it. Blocks of mail sent from
// one of the user's hide-my-email aliases count for that alias instead and
// block only its sending (aliasblock.go).

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"uplancemail/internal/auth"
	"uplancemail/internal/delivery"
	"uplancemail/internal/events"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/notices"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// Event types of the spam block, published to every moderator, admin and
// owner (moderatorIDs).
const (
	EventHeld      events.Type = "outbound.held"      // a message waits for review
	EventSuspended events.Type = "outbound.suspended" // a user's sending was suspended
)

// suspendedMessage stays short (SMTP replies, HTTP errors); the notice in
// the mailbox is the full statement of reasons (internal/notices).
const suspendedMessage = "Sending from this account is suspended after repeated spam blocks. The notice in your mailbox explains why and how to appeal."

// SpamError is a submission refused by the spam block. It unwraps to the
// HTTP error the API answers with (422 message_rejected, 403
// sending_suspended); the submission listeners answer 554 5.7.1.
type SpamError struct {
	Suspended    bool
	AliasBlocked bool   // the sending alias is blocked (aliasblock.go)
	Message      string // for the sender
}

func (e *SpamError) Error() string { return "outbound: " + e.Message }

func (e *SpamError) Unwrap() error {
	if e.AliasBlocked {
		return &httpapi.Error{Status: http.StatusForbidden, Code: "alias_send_blocked", Message: e.Message}
	}
	if e.Suspended {
		return &httpapi.Error{Status: http.StatusForbidden, Code: "sending_suspended", Message: e.Message}
	}
	return &httpapi.Error{Status: http.StatusUnprocessableEntity, Code: "message_rejected", Message: e.Message}
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// checkSuspended refuses users whose sending is suspended.
func checkSuspended(ctx context.Context, db queryRower, userID int64) error {
	var one int
	err := db.QueryRowContext(ctx, `SELECT 1 FROM outbound_spam_suspensions WHERE user_id = ? AND cleared_at = 0`, userID).Scan(&one)
	switch {
	case err == nil:
		return &SpamError{Suspended: true, Message: suspendedMessage}
	case errors.Is(err, sql.ErrNoRows):
		return nil
	}
	return err
}

// anyRemote reports whether some recipient leaves the server.
func (q *Queue) anyRemote(ctx context.Context, rcpts []string) bool {
	for _, r := range rcpts {
		_, err := q.dl.Resolve(ctx, r)
		if err == nil || errors.Is(err, delivery.ErrNoSuchUser) {
			continue
		}
		return true // not local, or unknown: scan
	}
	return false
}

// hashCounts returns the campaign lookups for userID: recipients of the same
// body from this user, and other users who sent it, within the last hour.
func (q *Queue) hashCounts(ctx context.Context, userID int64, now time.Time) func(string) (int, int) {
	return func(hash string) (int, int) {
		since := now.Add(-time.Hour).UnixMilli()
		var same, others int
		q.st.Reader().QueryRowContext(ctx, `SELECT COALESCE(SUM(rcpts), 0) FROM outbound_spam_hashes WHERE hash = ? AND user_id = ? AND created_at > ?`,
			hash, userID, since).Scan(&same)
		q.st.Reader().QueryRowContext(ctx, `SELECT count(DISTINCT user_id) FROM outbound_spam_hashes WHERE hash = ? AND user_id <> ? AND created_at > ?`,
			hash, userID, since).Scan(&others)
		return same, others
	}
}

// preScan scans a KindUser submission before Submit opens its transaction.
// It returns nil when the message is not scanned (feature off, local mail
// only, malformed submission: SubmitTx reports that).
func (q *Queue) preScan(ctx context.Context, sub submit.Submission) (res *scanResult, ran bool, err error) {
	if sub.Kind != submit.KindUser || sub.Message == nil || sub.UserID <= 0 {
		return nil, true, nil
	}
	if err := checkSuspended(ctx, q.st.Reader(), sub.UserID); err != nil {
		return nil, true, err
	}
	// Only senders the user may send as are scanned: a block recorded for
	// someone else's address (an alias) would count for its owner.
	senders := []string{envelopeAddr(sub.MailFrom)}
	if meta := sub.Message.Meta; meta != nil {
		for _, a := range meta.From {
			senders = append(senders, a.Email)
		}
		for _, a := range meta.Sender {
			senders = append(senders, a.Email)
		}
	}
	for _, a := range senders {
		if ok, err := q.st.CanSendAs(ctx, sub.UserID, a); err != nil || !ok {
			// SubmitTx refuses the sender. If the sender became sendable in
			// between (an alias switched back on), ran=false makes
			// SubmitTx hold the message for the background scan instead of
			// queueing it unscanned.
			return nil, false, nil
		}
	}
	alias, blocked, err := senderAlias(ctx, q.st.Reader(), sub.UserID, sub.MailFrom)
	if err != nil {
		return nil, true, err
	}
	if blocked {
		return nil, true, &SpamError{Suspended: true, AliasBlocked: true, Message: aliasBlockedMessage}
	}
	set := q.spam.settings(ctx)
	if !set.Enabled {
		return nil, true, nil
	}
	rcpts, err := normalizeRcpts(sub.Rcpts)
	if err != nil || len(rcpts) == 0 || !q.anyRemote(ctx, rcpts) {
		return nil, true, nil
	}
	u, err := q.st.UserByID(ctx, sub.UserID)
	if err != nil {
		return nil, false, nil // SubmitTx refuses the sender; otherwise the background scan runs
	}
	now := q.now()
	// The trusted flag relaxes the scan only for mail that will leave
	// through the account's pool (the same decision as submitTx); anything
	// else it sends is scored like everybody's mail.
	meta := sub.Message.Meta
	if meta == nil {
		meta = &mailmsg.Meta{}
	}
	pool := ""
	if billTo, err := billingUser(ctx, q.st.Reader(), sub.UserID); err == nil {
		pool, _ = q.choosePool(ctx, sub.UserID, billTo, envelopeAddr(sub.MailFrom), meta, sub.Message, len(rcpts))
	}
	res = q.spam.scan(ctx, set, scanInput{
		Kind: submit.KindUser, User: u, Meta: sub.Message.Meta, Rcpts: len(rcpts), Size: sub.Message.Size,
		Open:       func() (io.ReadCloser, error) { return sub.Message.Open() },
		HashCounts: q.hashCounts(ctx, sub.UserID, now), Now: now,
		Trusted: q.trustedPoolMail(ctx, sub.UserID, pool),
	})
	q.logVerdict(0, sub.UserID, string(sub.Kind), res)
	switch res.Verdict {
	case verdictTempFail:
		return nil, true, fmt.Errorf("%w: virus scanner unavailable", submit.ErrUnavailable)
	case verdictReject:
		meta := sub.Message.Meta
		subject := ""
		if meta != nil {
			subject = meta.Subject
		}
		err := q.st.Write(ctx, func(tx *store.Tx) error {
			if err := q.recordSpam(ctx, tx, 0, sub.UserID, submit.KindUser, sub.Source, verdictReject, res, sub.MailFrom, subject, len(rcpts),
				q.hiddenSubmission(ctx, sub, sub.MailFrom, rcpts), alias); err != nil {
				return err
			}
			if res.Hash != "" {
				if err := recordHash(ctx, tx, res.Hash, sub.UserID, len(rcpts), now); err != nil {
					return err
				}
			}
			return q.noteBlock(ctx, tx, set, sub.UserID, alias)
		})
		if err != nil {
			q.log.Warn("recording spam reject failed", "user", sub.UserID, "err", err)
		}
		return nil, true, &SpamError{Message: humanReason(res)}
	}
	return res, true, nil
}

func (q *Queue) logVerdict(queueID, userID int64, kind string, res *scanResult) {
	if res.Verdict == verdictAllow {
		q.log.Debug("outbound spam scan", "queue_id", queueID, "user", userID, "kind", kind, "score", res.Score, "elapsed", res.Elapsed)
		return
	}
	q.log.Warn("outbound spam verdict", "queue_id", queueID, "user", userID, "kind", kind, "verdict", res.Verdict,
		"score", res.Score, "reasons", reasonsJSON(trafficReasons(res.Reasons)), "virus", res.Virus, "elapsed", res.Elapsed)
}

// spamAfterInsert applies the scan to a freshly queued message inside the
// submission transaction. pre is the result of preScan; scanned tells
// whether Submit already ran it (then a nil pre means "not scanned").
func (q *Queue) spamAfterInsert(ctx context.Context, tx *store.Tx, id int64, sub submit.Submission, mailFrom, subject string,
	nrcpts int, pre *scanResult, scanned, hidden bool) error {
	if pre != nil {
		if pre.Hash != "" {
			if err := recordHash(ctx, tx, pre.Hash, sub.UserID, nrcpts, q.now()); err != nil {
				return err
			}
		}
		if pre.Verdict != verdictHold {
			return nil
		}
		set := q.spam.settings(ctx)
		if _, err := tx.ExecContext(ctx, `UPDATE outbound_messages SET hold = 'held' WHERE id = ?`, id); err != nil {
			return err
		}
		alias, _, err := senderAlias(ctx, tx, sub.UserID, mailFrom)
		if err != nil {
			return err
		}
		if err := q.recordSpam(ctx, tx, id, sub.UserID, sub.Kind, sub.Source, verdictHold, pre, mailFrom, subject, nrcpts, hidden, alias); err != nil {
			return err
		}
		return q.noteBlock(ctx, tx, set, sub.UserID, alias)
	}
	if scanned {
		return nil
	}
	switch {
	case sub.Kind == submit.KindUser, sub.Kind == submit.KindForward:
	case submit.OnBehalf(sub.Kind, sub.Source, sub.UserID): // booking mail: scanned like the user's own
	default:
		return nil
	}
	set := q.spam.settings(ctx)
	if !set.Enabled || (sub.Kind == submit.KindForward && !set.ScanForwards) {
		return nil
	}
	rcpts, _ := normalizeRcpts(sub.Rcpts)
	if !q.anyRemote(ctx, rcpts) {
		return nil
	}
	_, err := tx.ExecContext(ctx, `UPDATE outbound_messages SET hold = 'scan' WHERE id = ?`, id)
	return err
}

func recordHash(ctx context.Context, tx *store.Tx, hash string, userID int64, rcpts int, now time.Time) error {
	if userID <= 0 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO outbound_spam_hashes (hash, user_id, rcpts, created_at) VALUES (?, ?, ?, ?)`,
		hash, userID, rcpts, now.UnixMilli())
	return err
}

// recordSpam writes the outbound_spam row, the audit entry and (for holds)
// the admin notification. The subject is not stored: moderators decide on
// traffic data unless the sender allows a review, and that review reads the
// held message itself (heldconsent.go, docs/TEAM.md "Held mail"). A held
// user message also asks its sender (askConsent).
//
// hidden (Queue.hiddenSubmission) keeps the user out of what administrators
// see: the row is marked (the spam views show no user), and the audit entry
// and the admin notification name no user. alias (senderAlias) is the
// user's own alias the mail was sent from: the block counts for the alias
// (noteAliasBlock), never for the account (noteBlock leaves hidden rows out).
// The row keeps user_id internally; the views never pair it with the alias.
func (q *Queue) recordSpam(ctx context.Context, tx *store.Tx, queueID, userID int64, kind submit.Kind, source, verdict string,
	res *scanResult, mailFrom, subject string, rcpts int, hidden bool, alias string) error {
	hidden = hidden || alias != ""
	_ = subject // never stored (secrecy of telecommunications)
	ins, err := tx.ExecContext(ctx, `INSERT INTO outbound_spam (message_id, user_id, kind, source, verdict, score, reasons, virus, mail_from,
		subject, rcpts, created_at, hidden, alias) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?)`, queueID, userID, string(kind), truncate(source, 40), verdict,
		res.Score, reasonsJSON(res.Reasons), truncate(res.Virus, 200), truncate(mailFrom, 320), rcpts,
		q.now().UnixMilli(), hidden, alias)
	if err != nil {
		return err
	}
	if verdict == verdictHold && kind == submit.KindUser && userID > 0 && queueID > 0 {
		spamID, err := ins.LastInsertId()
		if err != nil {
			return err
		}
		if err := q.askConsent(ctx, tx, spamID, queueID, userID, alias, res, rcpts); err != nil {
			return err
		}
	}
	action := "outbound.spam_held"
	if verdict == verdictReject {
		action = "outbound.spam_rejected"
	}
	shownUser := userID
	if hidden {
		shownUser = 0
	}
	if err := tx.Audit(ctx, store.AuditEntry{UserID: shownUser, Actor: "system", Action: action, Target: fmt.Sprint(queueID),
		Detail: map[string]any{"score": res.Score, "reasons": trafficReasons(res.Reasons), "virus": res.Virus, "kind": string(kind), "source": source, "rcpts": rcpts}}); err != nil {
		return err
	}
	if verdict == verdictHold {
		mods, err := moderatorIDs(ctx, tx, shownUser)
		if err != nil {
			return err
		}
		for _, a := range mods {
			tx.Emit(events.Event{Type: EventHeld, UserID: a, Data: map[string]any{"queueId": queueID, "userId": shownUser, "score": res.Score, "rcpts": rcpts}})
		}
	}
	return nil
}

// moderatorIDs are the accounts whose role reviews held mail, blocks and
// bounce flags (store.PermModerate: moderator, admin, owner) and who may use
// it now (auth.StaffAccessSQL: not while two-factor authentication required
// for staff is missing): they get the moderation events live. The stored
// alerts stay the administrators' (internal/notify).
//
// about is the account the event is about (0 = none, or an alias that must
// stay unlinked): only staff who may act on it are told (store/staff.go
// ranks; the owner always), so a moderator never learns of an
// administrator's held mail, flag or suspension.
func moderatorIDs(ctx context.Context, tx *store.Tx, about int64) ([]int64, error) {
	const rank = `CASE %s WHEN 'owner' THEN 3 WHEN 'admin' THEN 2 WHEN 'moderator' THEN 1 WHEN 'support' THEN 1 ELSE 0 END`
	rows, err := tx.QueryContext(ctx, `SELECT u.id FROM users u WHERE u.staff_role IN ('moderator', 'admin', 'owner') AND `+auth.StaffAccessSQL+`
		AND (?1 = 0 OR u.staff_role = 'owner' OR (u.id <> ?1 AND `+fmt.Sprintf(rank, "u.staff_role")+` >
			COALESCE((SELECT `+fmt.Sprintf(rank, "a.staff_role")+` FROM users a WHERE a.id = ?1), 0)))`, about)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// noteBlock suspends userID's sending once the blocks (holds and rejects
// not approved by an admin, since the last unblock) within the window reach
// BlockLimit. Call it after the block's outbound_spam row is written. A
// block of mail from one of the user's aliases (alias, see recordSpam)
// counts for that alias only (noteAliasBlock), and hidden rows never count
// toward the account: a suspension stored, audited and alerted with the user
// id next to them would tie the alias to the account in the admin views.
func (q *Queue) noteBlock(ctx context.Context, tx *store.Tx, set *SpamSettings, userID int64, alias string) error {
	if alias != "" && userID > 0 {
		return q.noteAliasBlock(ctx, tx, set, userID, alias)
	}
	if set.BlockLimit <= 0 || userID <= 0 {
		return nil
	}
	now := q.now()
	since := now.Add(-time.Duration(set.BlockWindowHours) * time.Hour).UnixMilli()
	var cleared int64
	err := tx.QueryRowContext(ctx, `SELECT cleared_at FROM outbound_spam_suspensions WHERE user_id = ?`, userID).Scan(&cleared)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return err
	case cleared == 0:
		return nil // already suspended
	case cleared > since:
		since = cleared
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM outbound_spam WHERE user_id = ? AND kind = 'user' AND created_at > ?
		AND decision <> 'approved' AND hidden = 0 AND alias = ''`, userID, since).Scan(&n); err != nil {
		return err
	}
	if n < set.BlockLimit {
		return nil
	}
	reason := fmt.Sprintf("%d spam blocks within %dh", n, set.BlockWindowHours)
	if _, err := tx.ExecContext(ctx, `INSERT INTO outbound_spam_suspensions (user_id, reason, blocks, suspended_at, cleared_at, cleared_by)
		VALUES (?, ?, ?, ?, 0, 0) ON CONFLICT (user_id) DO UPDATE SET reason = excluded.reason, blocks = excluded.blocks,
		suspended_at = excluded.suspended_at, cleared_at = 0, cleared_by = 0`, userID, reason, n, now.UnixMilli()); err != nil {
		return err
	}
	if err := tx.Audit(ctx, store.AuditEntry{UserID: userID, Actor: "system", Action: "outbound.suspended", Target: fmt.Sprint(userID),
		Detail: map[string]any{"blocks": n, "windowHours": set.BlockWindowHours}}); err != nil {
		return err
	}
	// The statement of reasons (DSA Art. 17): in the app and the mailbox.
	if _, err := notices.Add(ctx, tx, notices.Notice{UserID: userID, Kind: notices.KindSendingSuspended, Ref: fmt.Sprintf("user:%d", userID),
		Facts: notices.Facts{Blocks: n, WindowHours: set.BlockWindowHours}}); err != nil {
		return err
	}
	mods, err := moderatorIDs(ctx, tx, userID)
	if err != nil {
		return err
	}
	for _, a := range mods {
		tx.Emit(events.Event{Type: EventSuspended, UserID: a, Data: map[string]any{"userId": userID, "reason": reason}})
	}
	q.log.Warn("user sending suspended after repeated spam blocks", "user", userID, "blocks", n)
	return nil
}

// ---------------------------------------------------------------- background scan

// scanPending starts background scans of messages queued with hold =
// 'scan' (at most 4 at a time). The runner skips them until they are done.
func (q *Queue) scanPending(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	rows, err := q.st.Reader().QueryContext(ctx, `SELECT id FROM outbound_messages WHERE hold = 'scan' ORDER BY id LIMIT 50`)
	if err != nil {
		if ctx.Err() == nil {
			q.log.Warn("spam scan query failed", "err", err)
		}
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
	for _, id := range ids {
		if _, busy := q.spam.pending.LoadOrStore(id, true); busy {
			continue
		}
		select {
		case q.spam.sem <- struct{}{}:
		default:
			q.spam.pending.Delete(id)
			return
		}
		if !q.run.track() {
			<-q.spam.sem
			q.spam.pending.Delete(id)
			return
		}
		go func(id int64) {
			defer q.run.wg.Done()
			defer func() { <-q.spam.sem; q.spam.pending.Delete(id); q.Wake() }()
			if err := q.scanQueued(ctx, id); err != nil && ctx.Err() == nil {
				q.log.Warn("background spam scan failed", "queue_id", id, "err", err)
			}
		}(id)
	}
}

// scanQueued scans one queued message and releases, holds or rejects it.
func (q *Queue) scanQueued(ctx context.Context, id int64) error {
	m, err := q.loadMessage(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	release := func() error {
		return q.st.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE outbound_messages SET hold = '' WHERE id = ? AND hold = 'scan'`, id)
			return err
		})
	}
	set := q.spam.settings(ctx)
	if m.BlobID == 0 || !set.Enabled || (m.Kind == submit.KindForward && !set.ScanForwards) {
		return release()
	}
	open := func() (io.ReadCloser, error) { return q.st.OpenBlob(ctx, m.BlobID) }
	var meta *mailmsg.Meta
	if f, err := open(); err == nil {
		meta = mailmsg.ParseMeta(f)
		f.Close()
	}
	var rcpts []string
	rows, err := q.st.Reader().QueryContext(ctx, `SELECT rcpt FROM outbound_rcpts WHERE message_id = ? AND status = 'queued' ORDER BY id`, id)
	if err != nil {
		return err
	}
	for rows.Next() {
		var r string
		if rows.Scan(&r) == nil {
			rcpts = append(rcpts, r)
		}
	}
	rows.Close()
	now := q.now()
	in := scanInput{Kind: m.Kind, Meta: meta, Rcpts: len(rcpts), Size: m.Size, Open: open, Now: now}
	onBehalf := submit.OnBehalf(m.Kind, m.Source, m.UserID)
	if (m.Kind == submit.KindUser || onBehalf) && m.UserID > 0 {
		in.User, _ = q.st.UserByID(ctx, m.UserID)
		in.HashCounts = q.hashCounts(ctx, m.UserID, now)
		in.Trusted = q.trustedPoolMail(ctx, m.UserID, m.Pool) // pool mail only
	}
	res := q.spam.scan(ctx, set, in)
	if res.Verdict == verdictTempFail {
		res.Verdict = verdictHold // nobody to answer "try later" to: an admin decides
		res.add(0, "virus=scan-error")
	}
	q.logVerdict(id, m.UserID, string(m.Kind), res)

	var dsn *store.Prepared
	if res.Verdict == verdictReject && m.Kind == submit.KindUser && m.MailFrom != "" && len(rcpts) > 0 {
		if dsn, err = q.rejectDSN(ctx, m, rcpts, humanReason(res)); err != nil {
			q.log.Error("building spam DSN failed", "queue_id", id, "err", err)
		}
		if dsn != nil {
			defer dsn.Close()
		}
	}
	isUser := m.Kind == submit.KindUser || onBehalf
	alias := q.queuedAlias(ctx, m)
	return q.st.Write(ctx, func(tx *store.Tx) error {
		var hold string
		if err := tx.QueryRowContext(ctx, `SELECT hold FROM outbound_messages WHERE id = ?`, id).Scan(&hold); err != nil || hold != "scan" {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		if isUser && res.Hash != "" {
			if err := recordHash(ctx, tx, res.Hash, m.UserID, len(rcpts), now); err != nil {
				return err
			}
		}
		switch res.Verdict {
		case verdictAllow:
			_, err := tx.ExecContext(ctx, `UPDATE outbound_messages SET hold = '' WHERE id = ?`, id)
			return err
		case verdictHold:
			if _, err := tx.ExecContext(ctx, `UPDATE outbound_messages SET hold = 'held' WHERE id = ?`, id); err != nil {
				return err
			}
			if err := q.recordSpam(ctx, tx, id, m.UserID, m.Kind, m.Source, verdictHold, res, m.MailFrom, m.Subject, len(rcpts), m.Hidden, alias); err != nil {
				return err
			}
		default:
			if err := q.recordSpam(ctx, tx, id, m.UserID, m.Kind, m.Source, verdictReject, res, m.MailFrom, m.Subject, len(rcpts), m.Hidden, alias); err != nil {
				return err
			}
			if err := q.failQueued(ctx, tx, id, "Rejected as spam: "+humanReason(res), dsn); err != nil {
				return err
			}
		}
		if isUser {
			return q.noteBlock(ctx, tx, set, m.UserID, alias)
		}
		return nil
	})
}

// rejectDSN builds the bounce for recipients of a message refused by the
// spam block or an admin.
func (q *Queue) rejectDSN(ctx context.Context, m *qmessage, rcpts []string, diag string) (*store.Prepared, error) {
	set := make([]dsnRcpt, len(rcpts))
	for i, r := range rcpts {
		set[i] = dsnRcpt{Rcpt: r, Action: "failed", Status: "5.7.1", Diag: diag, LastAttempt: q.now()}
	}
	return q.buildDSN(ctx, m, set)
}

// failQueued fails every still queued recipient of a message without
// delivering it (spam reject), releases the hold and queues dsn (if any) to
// the sender. No bounce-rate accounting: nothing was attempted.
func (q *Queue) failQueued(ctx context.Context, tx *store.Tx, id int64, diag string, dsn *store.Prepared) error {
	now := q.now().UnixMilli()
	res, err := tx.ExecContext(ctx, `UPDATE outbound_rcpts SET status = 'failed', last_code = 554, last_status = '5.7.1', last_error = ?,
		done_at = ? WHERE message_id = ? AND status = 'queued'`, truncate(diag, 500), now, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if err := maskBookingRcpts(ctx, tx, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE outbound_messages SET hold = '' WHERE id = ?`, id); err != nil {
		return err
	}
	if n > 0 {
		if err := bumpDaily(ctx, tx, q.now(), "failed", int(n)); err != nil {
			return err
		}
		if err := q.finish(ctx, tx, id, int(n)); err != nil {
			return err
		}
	}
	var m struct {
		userID   int64
		mailFrom string
	}
	if err := tx.QueryRowContext(ctx, `SELECT user_id, mail_from FROM outbound_messages WHERE id = ?`, id).Scan(&m.userID, &m.mailFrom); err != nil {
		return err
	}
	if dsn == nil || m.mailFrom == "" {
		return nil
	}
	_, err = q.SubmitTx(ctx, tx, submit.Submission{Kind: submit.KindSystem, UserID: m.userID, MailFrom: "",
		Rcpts: []string{m.mailFrom}, Message: dsn, Source: "dsn"})
	var re *submit.RecipientError
	if errors.As(err, &re) {
		q.log.Warn("spam DSN not sent: bad return path", "queue_id", id, "to", m.mailFrom)
		return nil
	} else if err != nil {
		return fmt.Errorf("queue DSN: %w", err)
	}
	return bumpDaily(ctx, tx, q.now(), "dsn", 1)
}

// spamMaintain prunes fingerprints and old decided entries.
func (q *Queue) spamMaintain(ctx context.Context, tx *store.Tx) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM outbound_spam_hashes WHERE created_at < ?`, q.now().Add(-48*time.Hour).UnixMilli()); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM outbound_spam WHERE created_at < ? AND (decision <> '' OR message_id = 0
		OR NOT EXISTS (SELECT 1 FROM outbound_messages m WHERE m.id = outbound_spam.message_id AND m.hold = 'held'))`,
		q.now().Add(-q.opts.Retention).UnixMilli())
	return err
}

// clearSpamSubject drops the subject of a queue message's spam entries once
// the message no longer waits for a decision (delivered, rejected, deleted
// or approved).
func clearSpamSubject(ctx context.Context, tx *store.Tx, queueID int64) error {
	_, err := tx.ExecContext(ctx, `UPDATE outbound_spam SET subject = '' WHERE message_id = ? AND subject <> ''`, queueID)
	return err
}
