package outbound

// Held mail and the secrecy of telecommunications (§ 3 TDDDG, § 206 StGB;
// docs/TEAM.md "Held mail"). Moderators decide on held mail with its
// traffic data and the automated result only: the sender account, the
// envelope sender, the number and domains of the recipients, the size, the
// time, the score and its reasons. The content (subject, recipients'
// addresses, a short excerpt, attachment names) is shown only when the
// sender allowed a review of that one message, and every look at it is
// audited (outbound.held_content_view).
//
// When a message is held the sender is told (internal/notices: in the app
// and in the mailbox) and may, until ConsentHours have passed:
//   - allow the review (POST /api/outbound/held/{id}/consent), or
//   - withdraw the message (POST /api/outbound/held/{id}/withdraw): it is
//     deleted unsent and a copy goes into the sender's drafts.
// Until then a moderator may approve it but not reject it (409
// awaiting_sender); afterwards they decide without the content. A rejection
// sends the sender a statement of reasons (DSA Art. 17).
//
//	GET  /api/outbound/held                        user: own held messages
//	POST /api/outbound/held/{id}/consent           user
//	POST /api/outbound/held/{id}/withdraw          user: {draftSaved}
//	GET  /api/admin/outbound/spam/held/{id}/content  moderate: only with consent, audited

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"uplancemail/internal/events"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/inbound"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/notices"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// defaultConsentHours is SpamSettings.ConsentHours unless set.
const defaultConsentHours = 72

// heldExcerptChars bounds the text a moderator sees with consent: enough to
// tell spam from mail, no more.
const heldExcerptChars = 1000

// Consent states of a held message (outbound_spam.consent).
const (
	consentAsked     = "asked"
	consentGranted   = "granted"
	consentWithdrawn = "withdrawn"
)

func (q *Queue) heldRoutes(api *httpapi.Server) {
	api.User("GET /api/outbound/held", q.handleMyHeld)
	api.User("POST /api/outbound/held/{id}/consent", q.handleMyHeldConsent)
	api.User("POST /api/outbound/held/{id}/withdraw", q.handleMyHeldWithdraw)
	api.Staff(store.PermModerate, "GET /api/admin/outbound/spam/held/{id}/content", q.handleHeldContent)
}

func consentWindow(set *SpamSettings) time.Duration {
	h := set.ConsentHours
	if h <= 0 {
		h = defaultConsentHours
	}
	return time.Duration(h) * time.Hour
}

// reasonKeys names what the scan found the way the notices do
// (notices.Reason*): categories, never the matched words or links.
func reasonKeys(virus string, rs []inbound.Score) []string {
	var out []string
	seen := map[string]bool{}
	add := func(k string) {
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	if virus != "" {
		add(notices.ReasonMalware)
	}
	for _, r := range rs {
		switch p := r.Reason; {
		case p == "virus=scan-error":
			add(notices.ReasonScanError)
		case r.Points <= 0:
		case strings.HasPrefix(p, "uribl="):
			add(notices.ReasonBlocklist)
		case strings.HasPrefix(p, "phish="), p == "url=text-mismatch", p == "url=userinfo", p == "url=ip-address":
			add(notices.ReasonPhishing)
		case p == "from=brand-impersonation":
			add(notices.ReasonImpersonation)
		case p == "account=new-links":
			// A new account with links, few recipients: not mass mail.
			add(notices.ReasonNewAccount)
		case strings.HasPrefix(p, "bulk="), strings.HasPrefix(p, "account="):
			add(notices.ReasonBulk)
		case strings.HasPrefix(p, "attach="):
			add(notices.ReasonAttachment)
		case strings.HasPrefix(p, "virus="):
			add(notices.ReasonMalware)
		}
	}
	return out
}

func storedReasonKeys(virus, reasons string) []string {
	var rs []inbound.Score
	_ = json.Unmarshal([]byte(reasons), &rs)
	return reasonKeys(virus, rs)
}

type rowsQueryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// rcptDomains are the recipient domains of a queue message.
func rcptDomains(ctx context.Context, db rowsQueryer, queueID int64) ([]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT DISTINCT domain FROM outbound_rcpts WHERE message_id = ? ORDER BY domain`, queueID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// askConsent opens the sender's choice for a freshly held user message
// (spam row spamID) and tells them. Mail from an alias is told to the alias,
// so the notice's queue row never names the account next to it.
func (q *Queue) askConsent(ctx context.Context, tx *store.Tx, spamID, queueID, userID int64, alias string, res *scanResult, rcpts int) error {
	now := q.now()
	until := now.Add(consentWindow(q.spam.settings(ctx)))
	if _, err := tx.ExecContext(ctx, `UPDATE outbound_spam SET consent = ?, consent_until = ? WHERE id = ?`,
		consentAsked, until.UnixMilli(), spamID); err != nil {
		return err
	}
	domains, err := rcptDomains(ctx, tx, queueID)
	if err != nil {
		return err
	}
	_, err = notices.Add(ctx, tx, notices.Notice{UserID: userID, Kind: notices.KindHeld, Ref: fmt.Sprintf("queue:%d", queueID),
		MailTo: alias, Facts: notices.Facts{At: now, Rcpts: rcpts, Domains: domains, Reasons: reasonKeys(res.Virus, res.Reasons), Deadline: until}})
	return err
}

// heldState is the open spam entry of a held message.
type heldState struct {
	spamID, userID        int64
	kind, consent, alias  string
	reasons, virus        string
	hidden                bool
	created, consentUntil int64
	rcpts                 int
	consentAt             int64
	queueHold             bool
}

// openHeld reads the newest undecided spam entry of queue message id.
func openHeld(ctx context.Context, db queryRower, id int64) (*heldState, error) {
	var s heldState
	var hold string
	err := db.QueryRowContext(ctx, `SELECT s.id, s.user_id, s.kind, s.consent, s.alias, s.reasons, s.virus, s.hidden, s.created_at,
		s.consent_until, s.consent_at, s.rcpts, m.hold FROM outbound_spam s JOIN outbound_messages m ON m.id = s.message_id
		WHERE s.message_id = ? AND s.verdict = 'hold' AND s.decision = '' ORDER BY s.id DESC LIMIT 1`, id).
		Scan(&s.spamID, &s.userID, &s.kind, &s.consent, &s.alias, &s.reasons, &s.virus, &s.hidden, &s.created,
			&s.consentUntil, &s.consentAt, &s.rcpts, &hold)
	if err != nil {
		return nil, err
	}
	s.queueHold = hold == "held"
	return &s, nil
}

// awaitingSender reports whether the sender may still answer: a moderator
// must not reject before (approving is always fine: it is what the sender
// wants).
func (s *heldState) awaitingSender(now time.Time) bool {
	return s.kind == string(submit.KindUser) && s.userID > 0 && s.consent == consentAsked && now.UnixMilli() < s.consentUntil
}

// ---------------------------------------------------------------- the sender

// MyHeldDTO is one of the user's own held messages (web: features/notices).
type MyHeldDTO struct {
	QueueID      int64    `json:"queueId"`
	Subject      string   `json:"subject"` // the sender's own, from the queue row; never stored elsewhere
	Rcpts        []string `json:"rcpts"`
	Size         int64    `json:"size"`
	CreatedAt    string   `json:"createdAt"`
	Reasons      []string `json:"reasons"` // notices.Reason*
	Consent      string   `json:"consent"` // "", asked, granted
	ConsentUntil *string  `json:"consentUntil"`
}

// GET /api/outbound/held: the user's messages that wait for a moderator.
func (q *Queue) handleMyHeld(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	rows, err := q.st.Reader().QueryContext(ctx, `SELECT s.message_id, m.subject, m.size, s.created_at, s.reasons, s.virus, s.consent,
		s.consent_until FROM outbound_spam s JOIN outbound_messages m ON m.id = s.message_id
		WHERE s.user_id = ? AND s.kind = 'user' AND s.verdict = 'hold' AND s.decision = '' AND m.hold = 'held'
		ORDER BY s.id DESC LIMIT 100`, u.ID)
	if err != nil {
		return err
	}
	out := []MyHeldDTO{}
	for rows.Next() {
		var d MyHeldDTO
		var created, until int64
		var reasons, virus string
		if err := rows.Scan(&d.QueueID, &d.Subject, &d.Size, &created, &reasons, &virus, &d.Consent, &until); err != nil {
			rows.Close()
			return err
		}
		d.CreatedAt, d.ConsentUntil, d.Reasons = time.UnixMilli(created).UTC().Format(time.RFC3339), rfc3339(until), storedReasonKeys(virus, reasons)
		if d.Reasons == nil {
			d.Reasons = []string{}
		}
		out = append(out, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for i := range out {
		if out[i].Rcpts, err = q.queuedRcpts(ctx, out[i].QueueID); err != nil {
			return err
		}
		if out[i].Rcpts == nil {
			out[i].Rcpts = []string{}
		}
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": out})
	return nil
}

// ownHeld checks that queue message id is the signed-in user's held
// message waiting for a decision.
func ownHeld(ctx context.Context, tx *store.Tx, id, userID int64) (*heldState, error) {
	s, err := openHeld(ctx, tx, id)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (s.userID != userID || s.kind != string(submit.KindUser))) {
		return nil, httpapi.ErrNotFound
	} else if err != nil {
		return nil, err
	}
	if !s.queueHold {
		return nil, httpapi.Conflict("not_held", "This message is not waiting for review")
	}
	return s, nil
}

// shownUser is the account an audit entry or event about s may name: none
// for mail from a hide-my-email alias (docs/ARCHITECTURE.md 5b).
func (s *heldState) shownUser() int64 {
	if s.hidden || s.alias != "" {
		return 0
	}
	return s.userID
}

// POST /api/outbound/held/{id}/consent: moderators may look at this one
// message's content.
func (q *Queue) handleMyHeldConsent(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	err = q.st.Write(ctx, func(tx *store.Tx) error {
		s, err := ownHeld(ctx, tx, id, u.ID)
		if err != nil {
			return err
		}
		if s.consent == consentGranted {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE outbound_spam SET consent = ?, consent_at = ? WHERE id = ?`,
			consentGranted, q.now().UnixMilli(), s.spamID); err != nil {
			return err
		}
		if err := tx.Audit(ctx, store.AuditEntry{UserID: s.shownUser(), Actor: "web", Action: "outbound.held_consent", Target: fmt.Sprint(id)}); err != nil {
			return err
		}
		mods, err := moderatorIDs(ctx, tx, s.shownUser())
		if err != nil {
			return err
		}
		for _, a := range mods {
			tx.Emit(events.Event{Type: EventHeld, UserID: a, Data: map[string]any{"queueId": id, "consent": consentGranted}})
		}
		return nil
	})
	if err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}

// POST /api/outbound/held/{id}/withdraw: the message is deleted unsent; a
// copy goes into the sender's drafts when it can (room, a drafts folder).
func (q *Queue) handleMyHeldWithdraw(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	if s, err := openHeld(ctx, q.st.Reader(), id); errors.Is(err, sql.ErrNoRows) || (err == nil && s.userID != u.ID) {
		return httpapi.ErrNotFound
	} else if err != nil {
		return err
	}
	// Sealed for a keyed user before the transaction, like any draft.
	draft, drafts := q.draftCopy(ctx, u.ID, id)
	if draft != nil {
		defer draft.Close()
	}
	saved := false
	err = q.st.Write(ctx, func(tx *store.Tx) error {
		s, err := ownHeld(ctx, tx, id, u.ID)
		if err != nil {
			return err
		}
		saved = false
		if draft != nil {
			_, err := tx.AppendMessage(ctx, store.AppendParams{MailboxID: drafts, Message: draft, Flags: store.FlagDraft | store.FlagSeen})
			switch {
			case err == nil:
				saved = true
			case errors.Is(err, store.ErrQuotaExceeded):
				// No room: withdrawn without the copy, the answer says so.
			default:
				return err
			}
		}
		var blob sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT blob_id FROM outbound_messages WHERE id = ?`, id).Scan(&blob); err != nil {
			return err
		}
		if blob.Valid {
			if err := tx.ReleaseBlob(ctx, blob.Int64); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM outbound_messages WHERE id = ?`, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE outbound_spam SET consent = ?, consent_at = ?, subject = '' WHERE id = ?`,
			consentWithdrawn, q.now().UnixMilli(), s.spamID); err != nil {
			return err
		}
		if err := tx.Audit(ctx, store.AuditEntry{UserID: s.shownUser(), Actor: "web", Action: "outbound.held_withdraw", Target: fmt.Sprint(id),
			Detail: map[string]any{"draft": saved}}); err != nil {
			return err
		}
		mods, err := moderatorIDs(ctx, tx, s.shownUser())
		if err != nil {
			return err
		}
		for _, a := range mods {
			tx.Emit(events.Event{Type: EventHeld, UserID: a, Data: map[string]any{"queueId": id, "consent": consentWithdrawn}})
		}
		return nil
	})
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"draftSaved": saved})
	return nil
}

// draftCopy prepares the queued message as a draft of userID (sealed for a
// keyed account) and returns it with the drafts folder's id, or nil when
// there is none to make. Recipients the header does not name (Bcc) are put
// back as a Bcc field, as the web app's drafts keep them.
func (q *Queue) draftCopy(ctx context.Context, userID, id int64) (*store.Prepared, int64) {
	drafts, err := q.st.MailboxBySpecialUse(ctx, userID, store.SpecialDrafts)
	if err != nil {
		return nil, 0
	}
	var blob sql.NullInt64
	if err := q.st.Reader().QueryRowContext(ctx, `SELECT blob_id FROM outbound_messages WHERE id = ?`, id).Scan(&blob); err != nil || !blob.Valid {
		return nil, 0
	}
	f, err := q.st.OpenBlob(ctx, blob.Int64)
	if err != nil {
		return nil, 0
	}
	raw, err := io.ReadAll(io.LimitReader(f, 64<<20))
	f.Close()
	if err != nil {
		return nil, 0
	}
	meta := mailmsg.ParseMeta(bytes.NewReader(raw))
	named := map[string]bool{}
	if meta != nil {
		for _, a := range append(append([]mailmsg.Address(nil), meta.To...), meta.Cc...) {
			named[strings.ToLower(a.Email)] = true
		}
	}
	rcpts, _ := q.queuedRcpts(ctx, id)
	var bcc []string
	for _, rc := range rcpts {
		if !named[strings.ToLower(rc)] {
			bcc = append(bcc, "<"+rc+">")
		}
	}
	var b bytes.Buffer
	if len(bcc) > 0 {
		b.WriteString("Bcc: " + strings.Join(bcc, ", ") + "\r\n")
	}
	b.Write(raw)
	p, err := q.st.PrepareMessage(ctx, &b)
	if err != nil {
		return nil, 0
	}
	sp, err := q.st.SealFor(ctx, p, userID)
	if err != nil {
		p.Close()
		return nil, 0
	}
	if sp != p {
		p.Close()
	}
	return sp, drafts.ID
}

// ---------------------------------------------------------------- moderators

// HeldContentDTO is what a moderator may see of a held message once its
// sender allowed it.
type HeldContentDTO struct {
	Headers       []HeaderDTO     `json:"headers"` // From, Sender, Reply-To, To, Cc, Subject, Date only
	Text          string          `json:"text"`    // the first heldExcerptChars characters (HTML converted)
	TextTruncated bool            `json:"textTruncated"`
	Attachments   []AttachmentDTO `json:"attachments"`
	Recipients    []RcptDTO       `json:"recipients"`
	// Reasons is the scan breakdown in full, with what it took from the
	// message (the linked domain of a block-list hit).
	Reasons []inbound.Score `json:"reasons"`
}

// contentHeaders are the header fields a review shows.
var contentHeaders = map[string]bool{"from": true, "sender": true, "reply-to": true, "to": true, "cc": true, "subject": true, "date": true}

// GET /api/admin/outbound/spam/held/{id}/content: only with the sender's
// consent, while the message is held; every call is audited before
// anything is shown.
func (q *Queue) handleHeldContent(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	if err := q.actOnMessage(ctx, id); err != nil {
		return err
	}
	s, err := openHeld(ctx, q.st.Reader(), id)
	if errors.Is(err, sql.ErrNoRows) {
		return httpapi.ErrNotFound
	} else if err != nil {
		return err
	}
	if s.consent != consentGranted {
		return httpapi.Forbidden("consent_required", "The sender has not allowed a review of this message's content.")
	}
	if !s.queueHold {
		return httpapi.Conflict("not_held", "This message is not waiting for review")
	}
	var blob sql.NullInt64
	if err := q.st.Reader().QueryRowContext(ctx, `SELECT blob_id FROM outbound_messages WHERE id = ?`, id).Scan(&blob); err != nil {
		return err
	}
	admin := httpapi.UserFrom(ctx)
	// Logged first: a look that cannot be logged does not happen.
	if err := q.st.Audit(ctx, store.AuditEntry{UserID: admin.ID, Actor: "web", Action: "outbound.held_content_view", Target: fmt.Sprint(id)}); err != nil {
		return err
	}
	out := HeldContentDTO{Headers: []HeaderDTO{}, Attachments: []AttachmentDTO{}, Reasons: []inbound.Score{}}
	_ = json.Unmarshal([]byte(s.reasons), &out.Reasons)
	if out.Recipients, err = q.rcptsOf(ctx, id); err != nil {
		return err
	}
	if blob.Valid {
		var full previewOut
		q.preview(ctx, blob.Int64, &full)
		for _, h := range full.Headers {
			if contentHeaders[strings.ToLower(h.Name)] {
				out.Headers = append(out.Headers, h)
			}
		}
		out.Text, out.TextTruncated = full.Text, full.TextTruncated
		if full.Attachments != nil {
			out.Attachments = full.Attachments
		}
		if utf8.RuneCountInString(out.Text) > heldExcerptChars {
			out.Text, out.TextTruncated = string([]rune(out.Text)[:heldExcerptChars]), true
		}
	}
	// Lists, never null: the admin page reads their length.
	if out.Recipients == nil {
		out.Recipients = []RcptDTO{}
	}
	if out.Reasons == nil {
		out.Reasons = []inbound.Score{}
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

// rejectNotice sends the sender of a rejected held message the statement
// of reasons. expiredDays > 0: nobody released it within that many days
// (heldexpiry.go), no moderator decided.
func (q *Queue) rejectNotice(ctx context.Context, tx *store.Tx, id int64, s *heldState, note string, expiredDays int) error {
	if s.kind != string(submit.KindUser) || s.userID <= 0 {
		return nil
	}
	domains, err := rcptDomains(ctx, tx, id)
	if err != nil {
		return err
	}
	// "With your consent a moderator looked at the content" only when one
	// did: the consent alone does not mean the content was opened.
	seen := false
	if s.consent == consentGranted && expiredDays == 0 {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action = 'outbound.held_content_view' AND target = ?`,
			fmt.Sprint(id)).Scan(&n); err != nil {
			return err
		}
		seen = n > 0
	}
	_, err = notices.Add(ctx, tx, notices.Notice{UserID: s.userID, Kind: notices.KindHeldRejected, Ref: fmt.Sprintf("queue:%d", id),
		MailTo: s.alias, Facts: notices.Facts{At: time.UnixMilli(s.created), Rcpts: s.rcpts, Domains: domains,
			Reasons: storedReasonKeys(s.virus, s.reasons), Consented: seen, Note: note, ExpiredDays: expiredDays}})
	return err
}
