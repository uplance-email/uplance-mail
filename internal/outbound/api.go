package outbound

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

func (q *Queue) routes(api *httpapi.Server) {
	q.api = api
	// The queue, its numbers and the bounce flags are moderation work
	// (store/staff.go).
	api.Staff(store.PermModerate, "GET /api/admin/outbound/queue", q.handleList)
	api.Staff(store.PermModerate, "GET /api/admin/outbound/queue/{id}", q.handleDetail)
	api.Staff(store.PermModerate, "POST /api/admin/outbound/queue/{id}/retry", q.handleRetry)
	api.Staff(store.PermModerate, "DELETE /api/admin/outbound/queue/{id}", q.handleDelete)
	api.Staff(store.PermModerate, "GET /api/admin/outbound/stats", q.handleStats)
	api.Staff(store.PermModerate, "GET /api/admin/outbound/tls", q.handleTLSResults)
	api.Staff(store.PermModerate, "GET /api/admin/outbound/flags", q.handleFlags)
	api.Staff(store.PermModerate, "DELETE /api/admin/outbound/flags/{userId}", q.handleClearFlag)
	api.User("GET /api/outbound/failures", q.handleUserFailures)
	q.spamRoutes(api)
	q.poolRoutes(api)
	q.unsubRoutes(api)
}

// Whose mail a staff member sees and decides on (store/staff.go): the mail
// of the accounts below their rank and of no account (system mail); the
// owner sees all of it. Mail from a hide-my-email alias names no account in
// the admin views (docs/ARCHITECTURE.md 5b), so its owner's rank must not
// show either: it stays visible to every moderator, and only one's own is
// left out and refused, which tells the actor nothing they do not know.

// mailScope is the SQL condition for lists of rows with a user column uid
// and a hidden flag column hidden.
func mailScope(ctx context.Context, uid, hidden string) (string, []any) {
	me := httpapi.UserFrom(ctx)
	if me.Can(store.PermOwner) {
		return "1 = 1", nil
	}
	below, args := httpapi.ActOnScope(ctx, uid)
	return fmt.Sprintf("(%[1]s = 0 OR (%[2]s = 1 AND %[1]s <> ?) OR (%[2]s = 0 AND %[3]s))", uid, hidden, below),
		append([]any{me.ID}, args...)
}

// actOnMail checks that the signed-in staff member may see and decide on
// mail of account uid (0 = none) marked hidden or not (mailScope).
func (q *Queue) actOnMail(ctx context.Context, uid int64, hidden bool) error {
	me := httpapi.UserFrom(ctx)
	switch {
	case uid == 0 || me.Can(store.PermOwner):
		return nil
	case hidden:
		if uid == me.ID {
			return httpapi.ErrRank
		}
		return nil
	}
	// Out of scope answers like a row that does not exist: probing ids must
	// not tell whether someone above had mail queued.
	if err := q.api.ActOnIfExists(ctx, uid); errors.Is(err, httpapi.ErrRank) {
		return httpapi.ErrNotFound
	} else if err != nil {
		return err
	}
	return nil
}

// actOnMessage is actOnMail for queue entry id; 404 if there is none.
func (q *Queue) actOnMessage(ctx context.Context, id int64) error {
	var uid int64
	var hidden bool
	err := q.st.Reader().QueryRowContext(ctx, `SELECT user_id, hidden FROM outbound_messages WHERE id = ?`, id).Scan(&uid, &hidden)
	if err == sql.ErrNoRows {
		return httpapi.ErrNotFound
	} else if err != nil {
		return err
	}
	return q.actOnMail(ctx, uid, hidden)
}

// MessageDTO is a queue entry in lists.
type MessageDTO struct {
	ID         int64  `json:"id"`
	Kind       string `json:"kind"`
	UserID     int64  `json:"userId"`
	MailFrom   string `json:"mailFrom"`
	HeaderFrom string `json:"headerFrom"`
	MessageID  string `json:"messageId"`
	Size       int64  `json:"size"`
	Source     string `json:"source"`
	Status     string `json:"status"` // queued, held, scanning, delivered, failed, partial
	Hold       string `json:"-"`
	Hidden     bool   `json:"-"` // outbound_messages.hidden (Queue.hiddenSubmission)
	Rcpts      int    `json:"rcpts"`
	// RcptDomains is "gmail.com (2), example.org": recipients by domain and
	// count only (telecommunications secrecy: no subject, no addresses).
	RcptDomains string  `json:"rcptDomains"`
	Pending     int     `json:"pending"`
	Failed      int     `json:"failed"`
	NextRetry   *string `json:"nextAttemptAt"`
	LastError   string  `json:"lastError"`
	CreatedAt   string  `json:"createdAt"`
	DoneAt      *string `json:"doneAt"`
}

// RcptDTO is one recipient of a queue entry.
type RcptDTO struct {
	ID            int64   `json:"id"`
	Rcpt          string  `json:"rcpt"`
	Domain        string  `json:"domain"`
	Status        string  `json:"status"`
	Attempts      int     `json:"attempts"`
	NextAttemptAt *string `json:"nextAttemptAt"`
	LastAttemptAt *string `json:"lastAttemptAt"`
	LastCode      int     `json:"lastCode"`
	LastStatus    string  `json:"lastStatus"`
	LastError     string  `json:"lastError"`
	RemoteMTA     string  `json:"remoteMta"`
	DoneAt        *string `json:"doneAt"`
}

// clipReply cuts a remote server's reply text to 200 characters.
func clipReply(s string) string {
	if r := []rune(s); len(r) > 200 {
		return string(r[:200])
	}
	return s
}

func rfc3339(ms int64) *string {
	if ms <= 0 {
		return nil
	}
	s := time.UnixMilli(ms).UTC().Format(time.RFC3339)
	return &s
}

const listCols = `m.id, m.kind, m.user_id, m.mail_from, m.header_from, m.msg_id, m.size, m.source, m.pending, m.created_at, m.done_at,
	(SELECT count(*) FROM outbound_rcpts r WHERE r.message_id = m.id),
	(SELECT count(*) FROM outbound_rcpts r WHERE r.message_id = m.id AND r.status = 'failed'),
	(SELECT min(next_attempt_at) FROM outbound_rcpts r WHERE r.message_id = m.id AND r.status = 'queued'),
	COALESCE((SELECT last_error FROM outbound_rcpts r WHERE r.message_id = m.id AND r.status <> 'delivered' AND r.last_error <> ''
		ORDER BY r.last_attempt_at DESC LIMIT 1), ''), m.hold, m.hidden,
	COALESCE((SELECT group_concat(CASE WHEN c > 1 THEN domain || ' (' || c || ')' ELSE domain END, ', ')
		FROM (SELECT domain, count(*) AS c FROM outbound_rcpts r WHERE r.message_id = m.id GROUP BY domain ORDER BY c DESC, domain)), '')`

func scanListRow(row interface{ Scan(...any) error }) (*MessageDTO, error) {
	var d MessageDTO
	var created, done int64
	var next sql.NullInt64
	if err := row.Scan(&d.ID, &d.Kind, &d.UserID, &d.MailFrom, &d.HeaderFrom, &d.MessageID, &d.Size, &d.Source, &d.Pending,
		&created, &done, &d.Rcpts, &d.Failed, &next, &d.LastError, &d.Hold, &d.Hidden, &d.RcptDomains); err != nil {
		return nil, err
	}
	// Mail from (or a DSN to) a hide-my-email alias names no user: the
	// admin views must not tie the alias to its owner (ARCHITECTURE 5b).
	if d.Hidden {
		d.UserID = 0
	}
	d.CreatedAt, d.DoneAt = time.UnixMilli(created).UTC().Format(time.RFC3339), rfc3339(done)
	if next.Valid {
		d.NextRetry = rfc3339(next.Int64)
	}
	switch {
	case d.Pending > 0 && d.Hold == "held":
		d.Status = "held"
	case d.Pending > 0 && d.Hold == "scan":
		d.Status = "scanning"
	case d.Pending > 0:
		d.Status = "queued"
	case d.Failed == 0:
		d.Status = "delivered"
	case d.Failed == d.Rcpts:
		d.Status = "failed"
	default:
		d.Status = "partial"
	}
	d.LastError = clipReply(d.LastError)
	return &d, nil
}

// GET /api/admin/outbound/queue?status=queued|done|failed&domain=&sender=&userId=&limit=&cursor=
// (userId leaves out hidden entries: mail from or to a hide-my-email alias;
// only the mail the viewer may decide on is listed, mailScope)
func (q *Queue) handleList(w http.ResponseWriter, r *http.Request) error {
	limit, cursor, err := httpapi.PageParams(r, 50, 200)
	if err != nil {
		return err
	}
	scope, args := mailScope(r.Context(), "m.user_id", "m.hidden")
	where := []string{scope}
	if cursor != "" {
		id, err := strconv.ParseInt(cursor, 10, 64)
		if err != nil || id <= 0 {
			return httpapi.ErrInvalidCursor
		}
		where, args = append(where, "m.id < ?"), append(args, id)
	}
	qs := r.URL.Query()
	switch qs.Get("status") {
	case "":
	case "queued":
		where = append(where, "m.pending > 0")
	case "held":
		where = append(where, "m.pending > 0 AND m.hold = 'held'")
	case "done":
		where = append(where, "m.pending = 0")
	case "failed":
		where = append(where, "EXISTS (SELECT 1 FROM outbound_rcpts r WHERE r.message_id = m.id AND r.status = 'failed')")
	case "deferred":
		where = append(where, "EXISTS (SELECT 1 FROM outbound_rcpts r WHERE r.message_id = m.id AND r.status = 'queued' AND r.attempts > 0)")
	default:
		return httpapi.Invalid(map[string]string{"status": "must be queued, held, deferred, done or failed"})
	}
	if d := strings.ToLower(strings.TrimSpace(qs.Get("domain"))); d != "" {
		where, args = append(where, "EXISTS (SELECT 1 FROM outbound_rcpts r WHERE r.message_id = m.id AND r.domain = ?)"), append(args, d)
	}
	if s := strings.ToLower(strings.TrimSpace(qs.Get("sender"))); s != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(s) + "%"
		where = append(where, `(lower(m.mail_from) LIKE ? ESCAPE '\' OR lower(m.header_from) LIKE ? ESCAPE '\')`)
		args = append(args, like, like)
	}
	if u := qs.Get("userId"); u != "" {
		id, err := strconv.ParseInt(u, 10, 64)
		if err != nil {
			return httpapi.Invalid(map[string]string{"userId": "must be a number"})
		}
		where, args = append(where, "m.user_id = ? AND m.hidden = 0"), append(args, id)
	}
	args = append(args, limit+1)
	rows, err := q.st.Reader().QueryContext(r.Context(), `SELECT `+listCols+` FROM outbound_messages m WHERE `+
		strings.Join(where, " AND ")+` ORDER BY m.id DESC LIMIT ?`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var list []*MessageDTO
	for rows.Next() {
		d, err := scanListRow(rows)
		if err != nil {
			return err
		}
		list = append(list, d)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, httpapi.NewPage(list, limit, func(d *MessageDTO) *MessageDTO { return d },
		func(d *MessageDTO) string { return strconv.FormatInt(d.ID, 10) }))
	return nil
}

func (q *Queue) rcptsOf(ctx context.Context, msgID int64) ([]RcptDTO, error) {
	rows, err := q.st.Reader().QueryContext(ctx, `SELECT id, rcpt, domain, status, attempts, next_attempt_at, last_attempt_at, last_code,
		last_status, last_error, remote_mta, done_at FROM outbound_rcpts WHERE message_id = ? ORDER BY id`, msgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RcptDTO{}
	for rows.Next() {
		var d RcptDTO
		var next, last, done int64
		if err := rows.Scan(&d.ID, &d.Rcpt, &d.Domain, &d.Status, &d.Attempts, &next, &last, &d.LastCode, &d.LastStatus, &d.LastError,
			&d.RemoteMTA, &done); err != nil {
			return nil, err
		}
		if d.Status == "queued" {
			d.NextAttemptAt = rfc3339(next)
		}
		d.LastAttemptAt, d.DoneAt = rfc3339(last), rfc3339(done)
		out = append(out, d)
	}
	return out, rows.Err()
}

// GET /api/admin/outbound/queue/{id}
func (q *Queue) handleDetail(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	if err := q.actOnMessage(r.Context(), id); err != nil {
		return err
	}
	d, err := scanListRow(q.st.Reader().QueryRowContext(r.Context(), `SELECT `+listCols+` FROM outbound_messages m WHERE m.id = ?`, id))
	if err == sql.ErrNoRows {
		return httpapi.ErrNotFound
	} else if err != nil {
		return err
	}
	rcpts, err := q.rcptsOf(r.Context(), id)
	if err != nil {
		return err
	}
	// Recipients by domain only (traffic data, not content), as in the
	// held-mail review; the reply text is cut to 200 characters.
	for i := range rcpts {
		rcpts[i].Rcpt = store.MaskRecipient(rcpts[i].Rcpt)
		rcpts[i].LastError = clipReply(rcpts[i].LastError)
	}
	var forwardedFor string
	q.st.Reader().QueryRowContext(r.Context(), `SELECT forwarded_for FROM outbound_messages WHERE id = ?`, id).Scan(&forwardedFor)
	if d.Hidden && forwardedFor != "" {
		// A forward of mail an alias received: neither the alias nor the
		// Message-ID (which matches the alias's inbound log row) is shown,
		// as in the delivery log.
		forwardedFor, d.MessageID = "", ""
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"message": d, "recipients": rcpts, "forwardedFor": forwardedFor})
	return nil
}

// POST /api/admin/outbound/queue/{id}/retry
func (q *Queue) handleRetry(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	if err := q.actOnMessage(r.Context(), id); err != nil {
		return err
	}
	admin := httpapi.UserFrom(r.Context())
	var n int64
	err = q.st.Write(r.Context(), func(tx *store.Tx) error {
		res, err := tx.ExecContext(r.Context(), `UPDATE outbound_rcpts SET next_attempt_at = ? WHERE message_id = ? AND status = 'queued'`,
			q.now().UnixMilli(), id)
		if err != nil {
			return err
		}
		if n, _ = res.RowsAffected(); n == 0 {
			return httpapi.Conflict("nothing_pending", "This message has no pending recipients")
		}
		return tx.Audit(r.Context(), store.AuditEntry{UserID: admin.ID, Actor: "web", Action: "outbound.retry", Target: fmt.Sprint(id)})
	})
	if err != nil {
		return err
	}
	q.Wake()
	httpapi.NoContent(w)
	return nil
}

// DELETE /api/admin/outbound/queue/{id}: drops the entry without a bounce.
func (q *Queue) handleDelete(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	if err := q.actOnMessage(r.Context(), id); err != nil {
		return err
	}
	admin := httpapi.UserFrom(r.Context())
	err = q.st.Write(r.Context(), func(tx *store.Tx) error {
		var blob sql.NullInt64
		if err := tx.QueryRowContext(r.Context(), `SELECT blob_id FROM outbound_messages WHERE id = ?`, id).Scan(&blob); err == sql.ErrNoRows {
			return httpapi.ErrNotFound
		} else if err != nil {
			return err
		}
		if blob.Valid {
			if err := tx.ReleaseBlob(r.Context(), blob.Int64); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(r.Context(), `DELETE FROM outbound_messages WHERE id = ?`, id); err != nil {
			return err
		}
		if err := clearSpamSubject(r.Context(), tx, id); err != nil {
			return err
		}
		return tx.Audit(r.Context(), store.AuditEntry{UserID: admin.ID, Actor: "web", Action: "outbound.delete", Target: fmt.Sprint(id)})
	})
	if err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}

// DayStats are the counters of one UTC day.
type DayStats struct {
	Day       string `json:"day"`
	Submitted int64  `json:"submitted"`
	Delivered int64  `json:"delivered"`
	Local     int64  `json:"local"`
	Deferred  int64  `json:"deferred"`
	Failed    int64  `json:"failed"`
	DSN       int64  `json:"dsn"`
}

// GET /api/admin/outbound/stats?days=14
func (q *Queue) handleStats(w http.ResponseWriter, r *http.Request) error {
	days := 14
	if v := r.URL.Query().Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 400 {
			return httpapi.Invalid(map[string]string{"days": "must be between 1 and 400"})
		}
		days = n
	}
	now := q.now().UTC()
	from := now.AddDate(0, 0, -(days - 1)).Format("2006-01-02")
	rows, err := q.st.Reader().QueryContext(r.Context(), `SELECT day, metric, n FROM outbound_daily WHERE day >= ?`, from)
	if err != nil {
		return err
	}
	defer rows.Close()
	byDay := map[string]*DayStats{}
	out := make([]*DayStats, 0, days)
	for i := days - 1; i >= 0; i-- {
		d := &DayStats{Day: now.AddDate(0, 0, -i).Format("2006-01-02")}
		byDay[d.Day] = d
		out = append(out, d)
	}
	for rows.Next() {
		var day, metric string
		var n int64
		if err := rows.Scan(&day, &metric, &n); err != nil {
			return err
		}
		d := byDay[day]
		if d == nil {
			continue
		}
		switch metric {
		case "submitted":
			d.Submitted = n
		case "delivered":
			d.Delivered = n
		case "local":
			d.Local = n
		case "deferred":
			d.Deferred = n
		case "failed":
			d.Failed = n
		case "dsn":
			d.DSN = n
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	var queued int64
	q.st.Reader().QueryRowContext(r.Context(), `SELECT count(*) FROM outbound_rcpts WHERE status = 'queued'`).Scan(&queued)
	httpapi.JSON(w, http.StatusOK, map[string]any{"days": out, "queuedRecipients": queued})
	return nil
}

// FlagDTO is a user flagged by the bounce heuristics.
type FlagDTO struct {
	UserID    int64   `json:"userId"`
	Email     string  `json:"email"`
	Reason    string  `json:"reason"`
	Bounces   int     `json:"bounces"`
	Sent      int     `json:"sent"`
	FlaggedAt string  `json:"flaggedAt"`
	ClearedAt *string `json:"clearedAt"`
}

// GET /api/admin/outbound/flags?all=1
func (q *Queue) handleFlags(w http.ResponseWriter, r *http.Request) error {
	cond := "f.cleared_at = 0"
	if r.URL.Query().Get("all") == "1" {
		cond = "1 = 1"
	}
	// Only accounts the viewer may act on (store/staff.go ranks): a
	// moderator does not see an administrator's flag.
	scope, args := httpapi.ActOnScope(r.Context(), "f.user_id")
	rows, err := q.st.Reader().QueryContext(r.Context(), `SELECT f.user_id, COALESCE(u.email, ''), f.reason, f.bounces, f.sent, f.flagged_at,
		f.cleared_at FROM outbound_flags f LEFT JOIN users u ON u.id = f.user_id WHERE `+cond+` AND `+scope+` ORDER BY f.flagged_at DESC LIMIT 500`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []FlagDTO{}
	for rows.Next() {
		var f FlagDTO
		var at, cleared int64
		if err := rows.Scan(&f.UserID, &f.Email, &f.Reason, &f.Bounces, &f.Sent, &at, &cleared); err != nil {
			return err
		}
		f.FlaggedAt, f.ClearedAt = time.UnixMilli(at).UTC().Format(time.RFC3339), rfc3339(cleared)
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": out, "holdFlagged": q.opts.HoldFlagged})
	return nil
}

// DELETE /api/admin/outbound/flags/{userId}
func (q *Queue) handleClearFlag(w http.ResponseWriter, r *http.Request) error {
	uid, err := httpapi.PathInt64(r, "userId")
	if err != nil {
		return err
	}
	// Not one's own flag, nor a colleague's of the same or a higher rank.
	if err := q.api.ActOnIfExists(r.Context(), uid); err != nil {
		return err
	}
	admin := httpapi.UserFrom(r.Context())
	err = q.st.Write(r.Context(), func(tx *store.Tx) error {
		res, err := tx.ExecContext(r.Context(), `UPDATE outbound_flags SET cleared_at = ? WHERE user_id = ? AND cleared_at = 0`, q.now().UnixMilli(), uid)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return httpapi.ErrNotFound
		}
		return tx.Audit(r.Context(), store.AuditEntry{UserID: admin.ID, Actor: "web", Action: "outbound.unflag", Target: fmt.Sprint(uid)})
	})
	if err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}

// FailureDTO is a recipient of the user's own mail that bounced or is
// being retried.
type FailureDTO struct {
	QueueID       int64   `json:"queueId"`
	Subject       string  `json:"subject"`
	MessageID     string  `json:"messageId"`
	Rcpt          string  `json:"rcpt"`
	Status        string  `json:"status"` // failed or deferred
	Error         string  `json:"error"`
	Attempts      int     `json:"attempts"`
	NextAttemptAt *string `json:"nextAttemptAt"`
	At            string  `json:"at"`
}

// GET /api/outbound/failures: the signed-in user's bounced or deferred
// recipients of the last 7 days, newest first.
func (q *Queue) handleUserFailures(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	since := q.now().Add(-7 * 24 * time.Hour).UnixMilli()
	rows, err := q.st.Reader().QueryContext(r.Context(), `SELECT m.id, m.subject, m.msg_id, r.rcpt, r.status, r.last_error, r.attempts,
		r.next_attempt_at, r.last_attempt_at FROM outbound_rcpts r JOIN outbound_messages m ON m.id = r.message_id
		WHERE m.user_id = ? AND m.kind = 'user' AND m.created_at > ? AND (r.status = 'failed' OR (r.status = 'queued' AND r.attempts > 0))
		ORDER BY r.last_attempt_at DESC LIMIT 100`, u.ID, since)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []FailureDTO{}
	for rows.Next() {
		var f FailureDTO
		var next, last int64
		if err := rows.Scan(&f.QueueID, &f.Subject, &f.MessageID, &f.Rcpt, &f.Status, &f.Error, &f.Attempts, &next, &last); err != nil {
			return err
		}
		if f.Status == "queued" {
			f.Status, f.NextAttemptAt = "deferred", rfc3339(next)
		}
		f.At = time.UnixMilli(last).UTC().Format(time.RFC3339)
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": out})
	return nil
}
