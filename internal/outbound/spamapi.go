package outbound

// Admin API of the outbound spam block (/api/admin/outbound/spam/*).

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/emersion/go-message/charset"
	"github.com/emersion/go-message/textproto"

	"uplancemail/internal/httpapi"
	"uplancemail/internal/inbound"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/notices"
	"uplancemail/internal/store"
)

func (q *Queue) spamRoutes(api *httpapi.Server) {
	// Reviewing held mail and lifting suspensions is moderation work
	// (store/staff.go); the settings stay with the administrators.
	api.Staff(store.PermModerate, "GET /api/admin/outbound/spam/held", q.handleHeldList)
	api.Staff(store.PermModerate, "GET /api/admin/outbound/spam/held/{id}", q.handleHeldDetail)
	api.Staff(store.PermModerate, "POST /api/admin/outbound/spam/held/{id}/approve", q.handleHeldApprove)
	api.Staff(store.PermModerate, "POST /api/admin/outbound/spam/held/{id}/reject", q.handleHeldReject)
	api.Staff(store.PermModerate, "GET /api/admin/outbound/spam/log", q.handleSpamLog)
	api.Admin("GET /api/admin/outbound/spam/settings", q.handleSpamSettings)
	api.Admin("PUT /api/admin/outbound/spam/settings", q.handleSpamSettingsSave)
	api.Staff(store.PermModerate, "GET /api/admin/outbound/spam/suspensions", q.handleSuspensions)
	api.Staff(store.PermModerate, "DELETE /api/admin/outbound/spam/suspensions/{userId}", q.handleUnsuspend)
	q.heldRoutes(api)
}

// SpamEntryDTO is one held or refused message.
type SpamEntryDTO struct {
	ID       int64           `json:"id"`      // outbound_spam id
	QueueID  int64           `json:"queueId"` // 0 = refused at submission (never queued)
	UserID   int64           `json:"userId"`
	Email    string          `json:"email"`
	Kind     string          `json:"kind"` // user, forward
	Source   string          `json:"source"`
	Verdict  string          `json:"verdict"` // hold, reject
	Score    float64         `json:"score"`
	Reasons  []inbound.Score `json:"reasons"`
	Virus    string          `json:"virus"`
	MailFrom string          `json:"mailFrom"`
	// Subject is always "": a held message's content is shown only with
	// its sender's consent (heldconsent.go), never in lists.
	Subject   string  `json:"subject"`
	Rcpts     int     `json:"rcpts"`
	CreatedAt string  `json:"createdAt"`
	Decision  string  `json:"decision"` // "", approved, rejected
	DecidedBy int64   `json:"decidedBy"`
	DecidedAt *string `json:"decidedAt"`
	// The sender's choice (heldconsent.go): "", asked, granted, withdrawn,
	// and until when they may answer.
	Consent      string  `json:"consent"`
	ConsentUntil *string `json:"consentUntil"`
}

const spamCols = `s.id, s.message_id, s.user_id, COALESCE(u.email, ''), s.kind, s.source, s.verdict, s.score, s.reasons, s.virus, s.mail_from,
	'', s.rcpts, s.created_at, s.decision, s.decided_by, s.decided_at, s.hidden, s.consent, s.consent_until`

func scanSpamRow(row interface{ Scan(...any) error }) (*SpamEntryDTO, error) {
	var d SpamEntryDTO
	var reasons string
	var created, decided, until int64
	var hidden bool
	if err := row.Scan(&d.ID, &d.QueueID, &d.UserID, &d.Email, &d.Kind, &d.Source, &d.Verdict, &d.Score, &reasons, &d.Virus, &d.MailFrom,
		&d.Subject, &d.Rcpts, &created, &d.Decision, &d.DecidedBy, &decided, &hidden, &d.Consent, &until); err != nil {
		return nil, err
	}
	if hidden { // sent from a hide-my-email alias: no owner (ARCHITECTURE 5b)
		d.UserID, d.Email = 0, ""
	}
	if json.Unmarshal([]byte(reasons), &d.Reasons) != nil || d.Reasons == nil {
		d.Reasons = []inbound.Score{}
	}
	d.Reasons = trafficReasons(d.Reasons) // the full ones only with consent (HeldContentDTO)
	d.CreatedAt, d.DecidedAt = time.UnixMilli(created).UTC().Format(time.RFC3339), rfc3339(decided)
	d.ConsentUntil = rfc3339(until)
	return &d, nil
}

// spamPage answers a page of outbound_spam rows (newest first, cursor = id).
func (q *Queue) spamPage(w http.ResponseWriter, r *http.Request, from string, where []string, args []any) error {
	limit, cursor, err := httpapi.PageParams(r, 50, 200)
	if err != nil {
		return err
	}
	if cursor != "" {
		id, err := strconv.ParseInt(cursor, 10, 64)
		if err != nil || id <= 0 {
			return httpapi.ErrInvalidCursor
		}
		where, args = append(where, "s.id < ?"), append(args, id)
	}
	args = append(args, limit+1)
	rows, err := q.st.Reader().QueryContext(r.Context(), `SELECT `+spamCols+` FROM `+from+` LEFT JOIN users u ON u.id = s.user_id WHERE `+
		strings.Join(where, " AND ")+` ORDER BY s.id DESC LIMIT ?`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var list []*SpamEntryDTO
	for rows.Next() {
		d, err := scanSpamRow(rows)
		if err != nil {
			return err
		}
		list = append(list, d)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, httpapi.NewPage(list, limit, func(d *SpamEntryDTO) *SpamEntryDTO { return d },
		func(d *SpamEntryDTO) string { return strconv.FormatInt(d.ID, 10) }))
	return nil
}

// GET /api/admin/outbound/spam/held: messages waiting for review.
// Only the mail the viewer may decide on is listed (mailScope).
func (q *Queue) handleHeldList(w http.ResponseWriter, r *http.Request) error {
	scope, args := mailScope(r.Context(), "s.user_id", "s.hidden")
	return q.spamPage(w, r, `outbound_spam s JOIN outbound_messages m ON m.id = s.message_id`,
		[]string{"m.hold = 'held'", "s.verdict = 'hold'", "s.decision = ''", scope}, args)
}

// GET /api/admin/outbound/spam/log?verdict=hold|reject&decision=&userId=: every block.
// Like the held list, only the viewer's scope (mailScope).
func (q *Queue) handleSpamLog(w http.ResponseWriter, r *http.Request) error {
	scope, args := mailScope(r.Context(), "s.user_id", "s.hidden")
	where := []string{scope}
	qs := r.URL.Query()
	switch v := qs.Get("verdict"); v {
	case "":
	case verdictHold, verdictReject:
		where, args = append(where, "s.verdict = ?"), append(args, v)
	default:
		return httpapi.Invalid(map[string]string{"verdict": "must be hold or reject"})
	}
	if u := qs.Get("userId"); u != "" {
		id, err := strconv.ParseInt(u, 10, 64)
		if err != nil {
			return httpapi.Invalid(map[string]string{"userId": "must be a number"})
		}
		where, args = append(where, "s.user_id = ? AND s.hidden = 0"), append(args, id)
	}
	return q.spamPage(w, r, `outbound_spam s`, where, args)
}

// HeaderDTO is one header field of a held message (decoded for display).
type HeaderDTO struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// AttachmentDTO is one attachment of a held message.
type AttachmentDTO struct {
	Filename    string `json:"filename"`
	ContentType string `json:"contentType"`
	Size        int64  `json:"size"`
}

// HeldDetailDTO is what a moderator sees of a held message by default: its
// traffic data and the automated result (docs/TEAM.md "Held mail"). The
// content is behind /content and the sender's consent.
type HeldDetailDTO struct {
	Entry   *SpamEntryDTO   `json:"entry"`
	Status  string          `json:"status"` // held, or what became of it
	Size    int64           `json:"size"`
	Domains []RcptDomainDTO `json:"domains"`
	// ContentAllowed: the sender allowed a review (GET …/content works
	// while the message is held). AwaitingSender: the sender may still
	// answer, so it cannot be rejected yet.
	ContentAllowed bool `json:"contentAllowed"`
	AwaitingSender bool `json:"awaitingSender"`
}

// RcptDomainDTO is the recipients of a held message at one domain.
type RcptDomainDTO struct {
	Domain string `json:"domain"`
	Count  int    `json:"count"`
}

// previewOut is the parsed content of a stored message (preview).
type previewOut struct {
	Headers       []HeaderDTO
	Text          string
	TextTruncated bool
	Attachments   []AttachmentDTO
}

const previewChars = 4000

var hdrDecoder = &mime.WordDecoder{CharsetReader: charset.Reader}

// GET /api/admin/outbound/spam/held/{id} (id = queue id): traffic data only.
func (q *Queue) handleHeldDetail(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	if err := q.actOnMessage(ctx, id); err != nil {
		return err
	}
	entry, err := scanSpamRow(q.st.Reader().QueryRowContext(ctx, `SELECT `+spamCols+` FROM outbound_spam s LEFT JOIN users u ON u.id = s.user_id
		WHERE s.message_id = ? ORDER BY s.id DESC LIMIT 1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return httpapi.ErrNotFound
	} else if err != nil {
		return err
	}
	msg, err := scanListRow(q.st.Reader().QueryRowContext(ctx, `SELECT `+listCols+` FROM outbound_messages m WHERE m.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return httpapi.ErrNotFound
	} else if err != nil {
		return err
	}
	out := HeldDetailDTO{Entry: entry, Status: msg.Status, Size: msg.Size, Domains: []RcptDomainDTO{}}
	rows, err := q.st.Reader().QueryContext(ctx, `SELECT domain, count(*) FROM outbound_rcpts WHERE message_id = ? GROUP BY domain ORDER BY domain`, id)
	if err != nil {
		return err
	}
	for rows.Next() {
		var d RcptDomainDTO
		if err := rows.Scan(&d.Domain, &d.Count); err != nil {
			rows.Close()
			return err
		}
		out.Domains = append(out.Domains, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if s, err := openHeld(ctx, q.st.Reader(), id); err == nil {
		out.ContentAllowed = s.consent == consentGranted && s.queueHold
		out.AwaitingSender = s.queueHold && s.awaitingSender(q.now())
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

// preview fills headers, text excerpt and attachments from the stored message.
func (q *Queue) preview(ctx context.Context, blobID int64, out *previewOut) {
	f, err := q.st.OpenBlob(ctx, blobID)
	if err != nil {
		return
	}
	h, err := textproto.ReadHeader(bufio.NewReader(io.LimitReader(f, 256<<10)))
	f.Close()
	if err == nil {
		fields := h.Fields()
		for fields.Next() && len(out.Headers) < 100 {
			v := fields.Value()
			if d, err := hdrDecoder.DecodeHeader(v); err == nil {
				v = d
			}
			out.Headers = append(out.Headers, HeaderDTO{Name: fields.Key(), Value: truncate(strings.ToValidUTF8(v, "�"), 2000)})
		}
	}
	f, err = q.st.OpenBlob(ctx, blobID)
	if err != nil {
		return
	}
	body, err := mailmsg.ParseBody(f)
	f.Close()
	if err != nil || body == nil {
		return
	}
	text := body.Text
	if strings.TrimSpace(text) == "" {
		text = mailmsg.HTMLToText(body.HTML)
	}
	text = strings.TrimSpace(text)
	if utf8.RuneCountInString(text) > previewChars {
		text = string([]rune(text)[:previewChars])
		out.TextTruncated = true
	}
	out.Text = text
	for _, a := range body.Attachments {
		out.Attachments = append(out.Attachments, AttachmentDTO{Filename: a.Filename, ContentType: a.ContentType, Size: a.Size})
	}
}

// heldEntry checks that queue message id is held and returns its spam row id.
func heldEntry(ctx context.Context, tx *store.Tx, id int64) (int64, error) {
	var hold string
	if err := tx.QueryRowContext(ctx, `SELECT hold FROM outbound_messages WHERE id = ?`, id).Scan(&hold); errors.Is(err, sql.ErrNoRows) {
		return 0, httpapi.ErrNotFound
	} else if err != nil {
		return 0, err
	}
	if hold != "held" {
		return 0, httpapi.Conflict("not_held", "This message is not waiting for review")
	}
	var spamID int64
	err := tx.QueryRowContext(ctx, `SELECT id FROM outbound_spam WHERE message_id = ? AND decision = '' ORDER BY id DESC LIMIT 1`, id).Scan(&spamID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	return spamID, nil
}

// POST /api/admin/outbound/spam/held/{id}/approve: release for delivery.
// The age used for retry expiry starts again now.
func (q *Queue) handleHeldApprove(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	if err := q.actOnMessage(ctx, id); err != nil {
		return err
	}
	admin := httpapi.UserFrom(ctx)
	now := q.now().UnixMilli()
	err = q.st.Write(ctx, func(tx *store.Tx) error {
		spamID, err := heldEntry(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE outbound_messages SET hold = '', created_at = ? WHERE id = ?`, now, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE outbound_rcpts SET next_attempt_at = ? WHERE message_id = ? AND status = 'queued'`, now, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE outbound_spam SET decision = 'approved', subject = '', decided_by = ?, decided_at = ? WHERE id = ?`,
			admin.ID, now, spamID); err != nil {
			return err
		}
		return tx.Audit(ctx, store.AuditEntry{UserID: admin.ID, Actor: "web", Action: "outbound.spam_approve", Target: fmt.Sprint(id)})
	})
	if err != nil {
		return err
	}
	q.Wake()
	httpapi.NoContent(w)
	return nil
}

// RejectBody is the body of a reject; DSN defaults to the rejectDsn setting.
// Note is the moderator's own words for the statement of reasons.
type RejectBody struct {
	DSN  *bool  `json:"dsn"`
	Note string `json:"note"`
}

// POST /api/admin/outbound/spam/held/{id}/reject: never delivered; a DSN
// tells the sender (user mail only: forwards would be backscatter) and so
// does a statement of reasons (heldconsent.go). While the sender may still
// allow a review or withdraw the message it cannot be rejected (409
// awaiting_sender).
func (q *Queue) handleHeldReject(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	if err := q.actOnMessage(ctx, id); err != nil {
		return err
	}
	var b RejectBody
	if r.ContentLength != 0 {
		if err := httpapi.Decode(w, r, &b); err != nil {
			return err
		}
	}
	if len(b.Note) > 1000 {
		return httpapi.Invalid(map[string]string{"note": "At most 1000 characters."})
	}
	if s, err := openHeld(ctx, q.st.Reader(), id); err == nil && s.awaitingSender(q.now()) {
		return &httpapi.Error{Status: http.StatusConflict, Code: "awaiting_sender",
			Message: "The sender may still allow a review or withdraw the message until " + time.UnixMilli(s.consentUntil).UTC().Format(time.RFC3339) + "."}
	}
	sendDSN := q.spam.settings(ctx).RejectDSN
	if b.DSN != nil {
		sendDSN = *b.DSN
	}
	m, err := q.loadMessage(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return httpapi.ErrNotFound
	} else if err != nil {
		return err
	}
	const diag = "Message rejected by a moderator as spam. The notice in your mailbox explains why and how to appeal."
	var dsn *store.Prepared
	if sendDSN && m.Kind == "user" && m.MailFrom != "" && m.BlobID != 0 {
		rcpts, err := q.queuedRcpts(ctx, id)
		if err != nil {
			return err
		}
		if len(rcpts) > 0 {
			if dsn, err = q.rejectDSN(ctx, m, rcpts, diag); err != nil {
				return err
			}
			defer dsn.Close()
		}
	}
	admin := httpapi.UserFrom(ctx)
	err = q.st.Write(ctx, func(tx *store.Tx) error {
		spamID, err := heldEntry(ctx, tx, id)
		if err != nil {
			return err
		}
		s, err := openHeld(ctx, tx, id)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if s != nil && s.awaitingSender(q.now()) {
			return httpapi.Conflict("awaiting_sender", "The sender may still allow a review or withdraw the message.")
		}
		if s != nil {
			if err := q.rejectNotice(ctx, tx, id, s, b.Note, 0); err != nil {
				return err
			}
		}
		if err := q.failQueued(ctx, tx, id, diag, dsn); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE outbound_spam SET decision = 'rejected', subject = '', decided_by = ?, decided_at = ? WHERE id = ?`,
			admin.ID, q.now().UnixMilli(), spamID); err != nil {
			return err
		}
		return tx.Audit(ctx, store.AuditEntry{UserID: admin.ID, Actor: "web", Action: "outbound.spam_reject", Target: fmt.Sprint(id),
			Detail: map[string]any{"dsn": dsn != nil}})
	})
	if err != nil {
		return err
	}
	q.Wake()
	httpapi.NoContent(w)
	return nil
}

func (q *Queue) queuedRcpts(ctx context.Context, id int64) ([]string, error) {
	rows, err := q.st.Reader().QueryContext(ctx, `SELECT rcpt FROM outbound_rcpts WHERE message_id = ? AND status = 'queued' ORDER BY id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// GET /api/admin/outbound/spam/settings
func (q *Queue) handleSpamSettings(w http.ResponseWriter, r *http.Request) error {
	httpapi.JSON(w, http.StatusOK, q.spam.settings(r.Context()))
	return nil
}

// PUT /api/admin/outbound/spam/settings: the whole object; missing fields
// keep their current values.
func (q *Queue) handleSpamSettingsSave(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	cur := *q.spam.settings(ctx)
	cur.DomainLists = append([]inbound.DomainList(nil), cur.DomainLists...)
	next := cur
	next.DomainLists = nil
	if err := httpapi.Decode(w, r, &next); err != nil {
		return err
	}
	if next.DomainLists == nil {
		next.DomainLists = cur.DomainLists
	}
	if errs := next.normalize(); errs != nil {
		return httpapi.Invalid(errs)
	}
	raw, err := json.Marshal(&next)
	if err != nil {
		return err
	}
	admin := httpapi.UserFrom(ctx)
	if err := q.st.SetSetting(ctx, spamSettingsKey, string(raw)); err != nil {
		return err
	}
	if err := q.st.Audit(ctx, store.AuditEntry{UserID: admin.ID, Actor: "web", Action: "outbound.spam_settings", Target: spamSettingsKey,
		Detail: map[string]any{"enabled": next.Enabled, "holdScore": next.HoldScore, "rejectScore": next.RejectScore}}); err != nil {
		q.log.Warn("audit failed", "err", err)
	}
	q.spam.setSettings(&next)
	httpapi.JSON(w, http.StatusOK, &next)
	return nil
}

// SuspensionDTO is a user whose sending was suspended by the spam block.
type SuspensionDTO struct {
	UserID      int64   `json:"userId"`
	Email       string  `json:"email"`
	Reason      string  `json:"reason"`
	Blocks      int     `json:"blocks"`
	SuspendedAt string  `json:"suspendedAt"`
	ClearedAt   *string `json:"clearedAt"`
	ClearedBy   int64   `json:"clearedBy"`
}

// GET /api/admin/outbound/spam/suspensions?all=1
func (q *Queue) handleSuspensions(w http.ResponseWriter, r *http.Request) error {
	cond := "s.cleared_at = 0"
	if r.URL.Query().Get("all") == "1" {
		cond = "1 = 1"
	}
	// Only accounts the viewer may act on (store/staff.go ranks).
	scope, args := httpapi.ActOnScope(r.Context(), "s.user_id")
	rows, err := q.st.Reader().QueryContext(r.Context(), `SELECT s.user_id, COALESCE(u.email, ''), s.reason, s.blocks, s.suspended_at, s.cleared_at,
		s.cleared_by FROM outbound_spam_suspensions s LEFT JOIN users u ON u.id = s.user_id WHERE `+cond+` AND `+scope+` ORDER BY s.suspended_at DESC LIMIT 500`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []SuspensionDTO{}
	for rows.Next() {
		var d SuspensionDTO
		var at, cleared int64
		if err := rows.Scan(&d.UserID, &d.Email, &d.Reason, &d.Blocks, &at, &cleared, &d.ClearedBy); err != nil {
			return err
		}
		d.SuspendedAt, d.ClearedAt = time.UnixMilli(at).UTC().Format(time.RFC3339), rfc3339(cleared)
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": out})
	return nil
}

// DELETE /api/admin/outbound/spam/suspensions/{userId}: the user may send
// again; blocks before this moment no longer count.
func (q *Queue) handleUnsuspend(w http.ResponseWriter, r *http.Request) error {
	uid, err := httpapi.PathInt64(r, "userId")
	if err != nil {
		return err
	}
	ctx := r.Context()
	// Not one's own suspension, nor a colleague's of the same or a higher rank.
	if err := q.api.ActOnIfExists(ctx, uid); err != nil {
		return err
	}
	admin := httpapi.UserFrom(ctx)
	err = q.st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE outbound_spam_suspensions SET cleared_at = ?, cleared_by = ? WHERE user_id = ? AND cleared_at = 0`,
			q.now().UnixMilli(), admin.ID, uid)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return httpapi.ErrNotFound
		}
		if err := restoredNotice(ctx, tx, uid, notices.RestoredSending); err != nil {
			return err
		}
		return tx.Audit(ctx, store.AuditEntry{UserID: admin.ID, Actor: "web", Action: "outbound.unsuspend", Target: fmt.Sprint(uid)})
	})
	if err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}

// restoredNotice tells an account that still exists that a restriction was
// lifted (internal/notices KindRestored).
func restoredNotice(ctx context.Context, tx *store.Tx, userID int64, what string) error {
	var one int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM users WHERE id = ?`, userID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = notices.Add(ctx, tx, notices.Notice{UserID: userID, Kind: notices.KindRestored, Ref: fmt.Sprintf("user:%d", userID),
		Facts: notices.Facts{Restored: what}})
	return err
}
