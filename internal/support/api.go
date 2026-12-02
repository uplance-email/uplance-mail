package support

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"uplancemail/internal/auth"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/keyring"
	"uplancemail/internal/store"
)

// Limits of the API.
const (
	MaxMessage     = 20000 // runes of a user's message
	MaxStaffText   = 50000 // runes of a reply or note
	MaxSnippets    = 200
	MaxFAQ         = 100
	maxTags        = 10
	maxTagLen      = 30
	maxAddresses   = 10
	maxSnippetBody = 10000
	maxFAQBody     = 20000
)

// In-memory limits per user (never stored).
var (
	limitNew   = auth.Limit{Max: 5, Window: time.Hour}
	limitReply = auth.Limit{Max: 30, Window: time.Hour}
	limitPub   = auth.Limit{Max: 60, Window: time.Minute}
)

var errNoAddress = httpapi.Conflict("no_support_address", "No support address is set up")

func (s *service) routes() {
	api := s.a.API
	api.Public("GET /api/support/public", s.getPublic)
	api.Public("POST /api/support/report", s.postReport)
	api.User("GET /api/support/me", s.getMe)
	api.User("GET /api/support/tickets", s.listMine)
	api.User("POST /api/support/tickets", s.createMine)
	api.User("GET /api/support/tickets/{id}", s.getMine)
	api.User("POST /api/support/tickets/{id}/messages", s.replyMine)

	// The desk, its snippets and the help articles: everyone with
	// store.PermSupport. Where the desk lives (addresses, sender name) is
	// the administrators'.
	desk := func(pattern string, h httpapi.HandlerFunc) { api.Staff(store.PermSupport, pattern, h) }
	desk("GET /api/admin/support/tickets", s.listTickets)
	desk("GET /api/admin/support/tickets/{id}", s.getTicket)
	desk("PATCH /api/admin/support/tickets/{id}", s.patchTicket)
	desk("POST /api/admin/support/tickets/{id}/reply", s.replyTicket)
	desk("POST /api/admin/support/tickets/{id}/notes", s.noteTicket)
	desk("POST /api/admin/support/tickets/{id}/decision", s.decideReport)
	desk("GET /api/admin/support/attachments/{id}", s.download)
	desk("GET /api/admin/support/team", s.getTeam)
	desk("GET /api/admin/support/snippets", s.listSnippets)
	desk("POST /api/admin/support/snippets", s.saveSnippet)
	desk("PUT /api/admin/support/snippets/{id}", s.saveSnippet)
	desk("DELETE /api/admin/support/snippets/{id}", s.deleteSnippet)
	desk("GET /api/admin/support/faq", s.listFAQAdmin)
	desk("POST /api/admin/support/faq", s.saveFAQ)
	desk("PUT /api/admin/support/faq/{id}", s.saveFAQ)
	desk("DELETE /api/admin/support/faq/{id}", s.deleteFAQ)
	api.Admin("GET /api/admin/support/settings", s.getSettings)
	api.Admin("PUT /api/admin/support/settings", s.putSettings)
}

// ---------------------------------------------------------------- DTOs

// Person is a member of the team or a local account.
type Person struct {
	ID    int64  `json:"id"`
	Email string `json:"email"`
	Name  string `json:"name"`
}

// TicketDTO is a ticket in the team's list.
type TicketDTO struct {
	ID             int64     `json:"id"`
	Subject        string    `json:"subject"`
	Status         string    `json:"status"`
	Category       string    `json:"category"`
	Priority       int       `json:"priority"`       // PriorityHigh: a notice of illegal content
	RequesterEmail string    `json:"requesterEmail"` // "" for an anonymous notice
	RequesterName  string    `json:"requesterName"`
	ReplyTo        string    `json:"replyTo,omitempty"` // replies go here instead (a verified sender's Reply-To)
	Assignee       *Person   `json:"assignee"`
	Tags           []string  `json:"tags"`
	Unread         bool      `json:"unread"`
	Source         string    `json:"source"`
	SupportAddress string    `json:"supportAddress"`
	CreatedAt      time.Time `json:"createdAt"`
	UpdatedAt      time.Time `json:"updatedAt"`

	UserID int64  `json:"-"`
	token  string // never leaves the server
	lang   string // "de", "en" or "" (decision mails follow it)
}

// AttachmentDTO describes one stored file.
type AttachmentDTO struct {
	ID          int64  `json:"id"`
	Filename    string `json:"filename"`
	ContentType string `json:"contentType"`
	Size        int64  `json:"size"`
}

// MessageDTO is one entry of the conversation (team view).
type MessageDTO struct {
	ID        int64   `json:"id"`
	Kind      string  `json:"kind"`
	Author    *Person `json:"author"`
	FromEmail string  `json:"fromEmail"`
	FromName  string  `json:"fromName"`
	Text      string  `json:"text"`
	HTML      string  `json:"html"`
	// Verified is false for customer mail whose From could not be
	// authenticated (no DMARC pass): the sender may be forged.
	Verified    bool            `json:"verified"`
	CreatedAt   time.Time       `json:"createdAt"`
	Attachments []AttachmentDTO `json:"attachments"`
}

// CustomerDTO is the "Kunde" card: who asked, nothing of their mailbox.
type CustomerDTO struct {
	Email   string  `json:"email"`
	Name    string  `json:"name"`
	User    *Person `json:"user"`    // the local account with this address, if any
	Tickets int     `json:"tickets"` // all tickets of this address
}

// TicketDetail is GET /api/admin/support/tickets/{id}.
type TicketDetail struct {
	Ticket   TicketDTO    `json:"ticket"`
	Messages []MessageDTO `json:"messages"`
	Customer CustomerDTO  `json:"customer"`
}

// MyTicketDTO is a ticket in the requester's list.
type MyTicketDTO struct {
	ID        int64     `json:"id"`
	Subject   string    `json:"subject"`
	Status    string    `json:"status"`
	Category  string    `json:"category"`
	Unread    bool      `json:"unread"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// MyMessageDTO is one entry the requester sees (no notes, no team names).
type MyMessageDTO struct {
	ID        int64     `json:"id"`
	Kind      string    `json:"kind"` // customer | staff
	Text      string    `json:"text"`
	CreatedAt time.Time `json:"createdAt"`
}

// MyTicketDetail is GET /api/support/tickets/{id}.
type MyTicketDetail struct {
	Ticket   MyTicketDTO    `json:"ticket"`
	Messages []MyMessageDTO `json:"messages"`
}

// FAQDTO is one help article.
type FAQDTO struct {
	ID        int64     `json:"id"`
	Position  int       `json:"position"`
	TitleDe   string    `json:"titleDe"`
	BodyDe    string    `json:"bodyDe"`
	TitleEn   string    `json:"titleEn"`
	BodyEn    string    `json:"bodyEn"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// SnippetDTO is one canned response.
type SnippetDTO struct {
	ID        int64     `json:"id"`
	Title     string    `json:"title"`
	Body      string    `json:"body"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// ---------------------------------------------------------------- public and user

func (s *service) getPublic(w http.ResponseWriter, r *http.Request) error {
	if _, ok := s.a.Auth.Take("supportpublic:"+auth.ClientKey(s.a.API.ClientIP(r)), limitPub); !ok {
		return &auth.RateLimitedError{RetryAfter: limitPub.Window}
	}
	faq, err := s.faq(r.Context())
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"faq": faq, "address": s.publicAddress(r.Context())})
	return nil
}

func (s *service) getMe(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	httpapi.JSON(w, http.StatusOK, map[string]any{"staff": isStaff(u), "address": s.publicAddress(r.Context()),
		"categories": Categories})
	return nil
}

func (s *service) listMine(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	rows, err := s.st.Reader().QueryContext(r.Context(), `SELECT id, subject, status, category, user_unread, created_at, updated_at
		FROM support_tickets WHERE user_id = ? AND status <> 'spam' ORDER BY updated_at DESC, id DESC LIMIT 200`, u.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []MyTicketDTO{}
	for rows.Next() {
		var t MyTicketDTO
		var c, up int64
		if err := rows.Scan(&t.ID, &t.Subject, &t.Status, &t.Category, &t.Unread, &c, &up); err != nil {
			return err
		}
		t.CreatedAt, t.UpdatedAt = ms(c), ms(up)
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": out})
	return nil
}

type createReq struct {
	Subject  string `json:"subject"`
	Message  string `json:"message"`
	Category string `json:"category"`
}

func (s *service) createMine(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	var req createReq
	if err := httpapi.Decode(w, r, &req); err != nil {
		return err
	}
	subject := oneLine(req.Subject)
	msg := strings.TrimSpace(strings.ReplaceAll(req.Message, "\r\n", "\n"))
	fields := map[string]string{}
	if subject == "" {
		fields["subject"] = "required"
	} else if utf8.RuneCountInString(subject) > maxSubject {
		fields["subject"] = "too_long"
	}
	if msg == "" {
		fields["message"] = "required"
	} else if utf8.RuneCountInString(msg) > MaxMessage {
		fields["message"] = "too_long"
	}
	if req.Category != "" && !slices.Contains(Categories, req.Category) {
		fields["category"] = "invalid"
	}
	if len(fields) > 0 {
		return httpapi.Invalid(fields)
	}
	from := s.publicAddress(ctx)
	if from == "" {
		return errNoAddress
	}
	undo, ok := s.a.Auth.Take(fmt.Sprintf("support:new:%d", u.ID), limitNew)
	if !ok {
		return &auth.RateLimitedError{RetryAfter: limitNew.Window}
	}
	prio := PriorityNormal
	if req.Category == CategoryIllegal {
		prio = PriorityHigh // a user's notice of illegal content is worked first, as one from the form
	}
	var id int64
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		now := tx.Now()
		var err error
		id, err = insertTicket(ctx, tx, ticketRow{subject: subject, status: StatusOpen, category: req.Category,
			requesterEmail: strings.ToLower(u.Email), requesterName: u.DisplayName, userID: u.ID, supportAddress: from, source: "app", now: now, priority: prio})
		if err != nil {
			return err
		}
		_, err = insertMessage(ctx, tx, id, KindCustomer, u.ID, strings.ToLower(u.Email), u.DisplayName, msg, "", "", true, now)
		return err
	})
	if err != nil {
		undo()
		return err
	}
	s.notify.send(notice{kind: noticeNew, ticket: id, subject: subject, category: req.Category})
	return s.writeMine(w, r, u, id, http.StatusCreated)
}

// mine loads a ticket of u; 404 for anybody else's.
func (s *service) mine(ctx context.Context, u *store.User, id int64) (*TicketDTO, error) {
	t, err := s.ticket(ctx, id)
	if err != nil {
		return nil, err
	}
	if t.UserID != u.ID || t.Status == StatusSpam {
		return nil, httpapi.ErrNotFound
	}
	return t, nil
}

func (s *service) getMine(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	u := httpapi.UserFrom(r.Context())
	if _, err := s.mine(r.Context(), u, id); err != nil {
		return err
	}
	if err := s.st.Write(r.Context(), func(tx *store.Tx) error {
		_, err := tx.ExecContext(r.Context(), `UPDATE support_tickets SET user_unread = 0 WHERE id = ? AND user_unread = 1`, id)
		return err
	}); err != nil {
		return err
	}
	return s.writeMine(w, r, u, id, http.StatusOK)
}

func (s *service) writeMine(w http.ResponseWriter, r *http.Request, u *store.User, id int64, status int) error {
	ctx := r.Context()
	t, err := s.mine(ctx, u, id)
	if err != nil {
		return err
	}
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT id, kind, body_text, created_at FROM support_messages
		WHERE ticket_id = ? AND kind IN ('customer', 'staff') ORDER BY id`, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	d := MyTicketDetail{Ticket: MyTicketDTO{ID: t.ID, Subject: t.Subject, Status: t.Status, Category: t.Category,
		Unread: false, CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt}, Messages: []MyMessageDTO{}}
	for rows.Next() {
		var m MyMessageDTO
		var at int64
		if err := rows.Scan(&m.ID, &m.Kind, &m.Text, &at); err != nil {
			return err
		}
		m.CreatedAt = ms(at)
		d.Messages = append(d.Messages, m)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, status, d)
	return nil
}

func (s *service) replyMine(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	u := httpapi.UserFrom(ctx)
	t, err := s.mine(ctx, u, id)
	if err != nil {
		return err
	}
	var req struct {
		Message string `json:"message"`
	}
	if err := httpapi.Decode(w, r, &req); err != nil {
		return err
	}
	msg := strings.TrimSpace(strings.ReplaceAll(req.Message, "\r\n", "\n"))
	if msg == "" {
		return httpapi.Invalid(map[string]string{"message": "required"})
	}
	if utf8.RuneCountInString(msg) > MaxMessage {
		return httpapi.Invalid(map[string]string{"message": "too_long"})
	}
	undo, ok := s.a.Auth.Take(fmt.Sprintf("support:reply:%d", u.ID), limitReply)
	if !ok {
		return &auth.RateLimitedError{RetryAfter: limitReply.Window}
	}
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		now := tx.Now()
		if _, err := insertMessage(ctx, tx, id, KindCustomer, u.ID, strings.ToLower(u.Email), u.DisplayName, msg, "", "", true, now); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE support_tickets SET status = 'open', staff_unread = 1, updated_at = ? WHERE id = ?`, now, id)
		return err
	})
	if err != nil {
		undo()
		return err
	}
	s.notify.send(notice{kind: noticeReply, ticket: id, subject: t.Subject, category: t.Category})
	return s.writeMine(w, r, u, id, http.StatusOK)
}

// ---------------------------------------------------------------- team

const ticketCols = `t.id, t.subject, t.status, t.category, t.requester_email, t.requester_name, COALESCE(t.assignee_id, 0),
	COALESCE(a.email, ''), COALESCE(a.display_name, ''), t.tags, t.staff_unread, t.source, t.support_address, t.created_at,
	t.updated_at, COALESCE(t.user_id, 0), t.token, t.reply_to, t.priority, t.lang`

const ticketFrom = ` FROM support_tickets t LEFT JOIN users a ON a.id = t.assignee_id`

type scanner interface{ Scan(dest ...any) error }

func scanTicket(r scanner) (*TicketDTO, error) {
	var t TicketDTO
	var aid int64
	var aemail, aname, tags string
	var c, up int64
	if err := r.Scan(&t.ID, &t.Subject, &t.Status, &t.Category, &t.RequesterEmail, &t.RequesterName, &aid, &aemail, &aname,
		&tags, &t.Unread, &t.Source, &t.SupportAddress, &c, &up, &t.UserID, &t.token, &t.ReplyTo,
		&t.Priority, &t.lang); err != nil {
		return nil, err
	}
	if aid > 0 {
		t.Assignee = &Person{ID: aid, Email: aemail, Name: aname}
	}
	t.Tags = []string{}
	_ = json.Unmarshal([]byte(tags), &t.Tags)
	if t.Tags == nil {
		t.Tags = []string{}
	}
	t.CreatedAt, t.UpdatedAt = ms(c), ms(up)
	return &t, nil
}

func (s *service) ticket(ctx context.Context, id int64) (*TicketDTO, error) {
	t, err := scanTicket(s.st.Reader().QueryRowContext(ctx, `SELECT `+ticketCols+ticketFrom+` WHERE t.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, httpapi.ErrNotFound
	}
	return t, err
}

// listTickets: ?filter=open (default) | waiting | solved | spam | mine | all, ?q=
// (subject, address, message text, "#123"), newest change first. The open
// list puts high priority (notices of illegal content) first; its cursor is
// then "priority.updated.id" so pages stay in that order.
func (s *service) listTickets(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	limit, cursor, err := httpapi.PageParams(r, 50, 200)
	if err != nil {
		return err
	}
	where := []string{}
	args := []any{}
	byPrio := false
	switch f := r.URL.Query().Get("filter"); f {
	case "", StatusOpen:
		where = append(where, "t.status = 'open'")
		byPrio = true
	case StatusWaiting, StatusSolved, StatusSpam:
		where = append(where, "t.status = ?")
		args = append(args, f)
	case "mine":
		where = append(where, "t.assignee_id = ? AND t.status IN ('open', 'waiting')")
		args = append(args, u.ID)
	case "unread":
		where = append(where, "t.staff_unread = 1 AND t.status <> 'spam'")
	case "all":
		where = append(where, "t.status <> 'spam'")
	default:
		return httpapi.BadRequest("invalid_filter", "Unknown filter")
	}
	if q := strings.TrimSpace(r.URL.Query().Get("q")); q != "" {
		if len(q) > 200 {
			q = q[:200]
		}
		if n, err := strconv.ParseInt(strings.TrimPrefix(q, "#"), 10, 64); err == nil {
			where = append(where, "t.id = ?")
			args = append(args, n)
		} else {
			like := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(strings.ToLower(q)) + "%"
			where = append(where, `(lower(t.subject) LIKE ? ESCAPE '\' OR t.requester_email LIKE ? ESCAPE '\' OR lower(t.requester_name) LIKE ? ESCAPE '\'
				OR EXISTS (SELECT 1 FROM support_messages m WHERE m.ticket_id = t.id AND lower(m.body_text) LIKE ? ESCAPE '\'))`)
			args = append(args, like, like, like, like)
		}
	}
	if cursor != "" {
		parts := strings.Split(cursor, ".")
		if byPrio != (len(parts) == 3) || len(parts) < 2 || len(parts) > 3 {
			return httpapi.ErrInvalidCursor
		}
		n := make([]int64, len(parts))
		for i, p := range parts {
			v, err := strconv.ParseInt(p, 10, 64)
			if err != nil {
				return httpapi.ErrInvalidCursor
			}
			n[i] = v
		}
		after := "(t.updated_at < ? OR (t.updated_at = ? AND t.id < ?))"
		if byPrio {
			where = append(where, "(t.priority < ? OR (t.priority = ? AND "+after+"))")
			args = append(args, n[0], n[0], n[1], n[1], n[2])
		} else {
			where = append(where, after)
			args = append(args, n[0], n[0], n[1])
		}
	}
	order := ` ORDER BY t.updated_at DESC, t.id DESC LIMIT ?`
	if byPrio {
		order = ` ORDER BY t.priority DESC, t.updated_at DESC, t.id DESC LIMIT ?`
	}
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT `+ticketCols+ticketFrom+` WHERE `+strings.Join(where, " AND ")+
		order, append(args, limit+1)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var list []*TicketDTO
	for rows.Next() {
		t, err := scanTicket(rows)
		if err != nil {
			return err
		}
		list = append(list, t)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	counts, err := s.counts(ctx, u.ID)
	if err != nil {
		return err
	}
	page := httpapi.NewPage(list, limit, func(t *TicketDTO) TicketDTO { return *t },
		func(t *TicketDTO) string {
			if byPrio {
				return fmt.Sprintf("%d.%d.%d", t.Priority, t.UpdatedAt.UnixMilli(), t.ID)
			}
			return fmt.Sprintf("%d.%d", t.UpdatedAt.UnixMilli(), t.ID)
		})
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": page.Items, "nextCursor": page.NextCursor, "counts": counts})
	return nil
}

// counts are the numbers beside the filters.
func (s *service) counts(ctx context.Context, me int64) (map[string]int, error) {
	out := map[string]int{"open": 0, "waiting": 0, "solved": 0, "spam": 0, "mine": 0, "unread": 0}
	var open, waiting, solved, spam, mine, unread sql.NullInt64
	err := s.st.Reader().QueryRowContext(ctx, `SELECT
		SUM(status = 'open'), SUM(status = 'waiting'), SUM(status = 'solved'), SUM(status = 'spam'),
		SUM(assignee_id = ? AND status IN ('open', 'waiting')), SUM(staff_unread = 1 AND status <> 'spam')
		FROM support_tickets`, me).Scan(&open, &waiting, &solved, &spam, &mine, &unread)
	if err != nil {
		return nil, err
	}
	out["open"], out["waiting"], out["solved"], out["spam"] = int(open.Int64), int(waiting.Int64), int(solved.Int64), int(spam.Int64)
	out["mine"], out["unread"] = int(mine.Int64), int(unread.Int64)
	return out, nil
}

func (s *service) getTicket(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	if _, err := s.ticket(ctx, id); err != nil {
		return err
	}
	if r.URL.Query().Get("peek") != "1" {
		if err := s.st.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE support_tickets SET staff_unread = 0 WHERE id = ? AND staff_unread = 1`, id)
			return err
		}); err != nil {
			return err
		}
	}
	return s.writeTicket(w, r, id)
}

func (s *service) writeTicket(w http.ResponseWriter, r *http.Request, id int64) error {
	ctx := r.Context()
	t, err := s.ticket(ctx, id)
	if err != nil {
		return err
	}
	d := TicketDetail{Ticket: *t, Messages: []MessageDTO{}}
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT m.id, m.kind, COALESCE(m.author_id, 0), COALESCE(a.email, ''), COALESCE(a.display_name, ''),
		m.from_email, m.from_name, m.body_text, m.body_html, m.verified, m.created_at
		FROM support_messages m LEFT JOIN users a ON a.id = m.author_id WHERE m.ticket_id = ? ORDER BY m.id`, id)
	if err != nil {
		return err
	}
	idx := map[int64]int{}
	for rows.Next() {
		var m MessageDTO
		var aid, at int64
		var aemail, aname string
		if err := rows.Scan(&m.ID, &m.Kind, &aid, &aemail, &aname, &m.FromEmail, &m.FromName, &m.Text, &m.HTML, &m.Verified, &at); err != nil {
			rows.Close()
			return err
		}
		if aid > 0 && m.Kind != KindCustomer {
			m.Author = &Person{ID: aid, Email: aemail, Name: aname}
		}
		m.CreatedAt = ms(at)
		m.Attachments = []AttachmentDTO{}
		idx[m.ID] = len(d.Messages)
		d.Messages = append(d.Messages, m)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	arows, err := s.st.Reader().QueryContext(ctx, `SELECT f.id, f.message_id, f.filename, f.content_type, f.size FROM support_attachments f
		JOIN support_messages m ON m.id = f.message_id WHERE m.ticket_id = ? ORDER BY f.id`, id)
	if err != nil {
		return err
	}
	for arows.Next() {
		var a AttachmentDTO
		var mid int64
		if err := arows.Scan(&a.ID, &mid, &a.Filename, &a.ContentType, &a.Size); err != nil {
			arows.Close()
			return err
		}
		if i, ok := idx[mid]; ok {
			d.Messages[i].Attachments = append(d.Messages[i].Attachments, a)
		}
	}
	arows.Close()
	d.Customer = CustomerDTO{Email: t.RequesterEmail, Name: t.RequesterName}
	if t.RequesterEmail == "" {
		// An anonymous notice (report.go): no address to look up, and the
		// other anonymous notices are not "this customer's" tickets.
		d.Customer.Tickets = 1
		httpapi.JSON(w, http.StatusOK, d)
		return nil
	}
	if u, err := s.st.UserByEmail(ctx, t.RequesterEmail); err == nil {
		d.Customer.User = &Person{ID: u.ID, Email: u.Email, Name: u.DisplayName}
	} else if t.UserID > 0 {
		if u, err := s.st.UserByID(ctx, t.UserID); err == nil {
			d.Customer.User = &Person{ID: u.ID, Email: u.Email, Name: u.DisplayName}
		}
	}
	if err := s.st.Reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM support_tickets WHERE requester_email = ?`, t.RequesterEmail).
		Scan(&d.Customer.Tickets); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, d)
	return nil
}

type patchReq struct {
	Status     *string   `json:"status"`
	AssigneeID *int64    `json:"assigneeId"` // 0 = nobody
	Tags       *[]string `json:"tags"`
	Unread     *bool     `json:"unread"`
}

func (s *service) patchTicket(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	me := httpapi.UserFrom(ctx)
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	if _, err := s.ticket(ctx, id); err != nil {
		return err
	}
	var req patchReq
	if err := httpapi.Decode(w, r, &req); err != nil {
		return err
	}
	set := []string{}
	args := []any{}
	detail := map[string]any{}
	if req.Status != nil {
		switch *req.Status {
		case StatusOpen, StatusWaiting, StatusSolved, StatusSpam:
		default:
			return httpapi.Invalid(map[string]string{"status": "invalid"})
		}
		set, args = append(set, "status = ?"), append(args, *req.Status)
		detail["status"] = *req.Status
	}
	if req.AssigneeID != nil {
		if *req.AssigneeID == 0 {
			set = append(set, "assignee_id = NULL")
		} else {
			// The stored role: whether the assignee works the desk, not
			// whether their own session is let in right now.
			u, err := s.st.UserByID(ctx, *req.AssigneeID)
			if err != nil || !isStaff(u) {
				return httpapi.Invalid(map[string]string{"assigneeId": "not_staff"})
			}
			set, args = append(set, "assignee_id = ?"), append(args, u.ID)
		}
		detail["assignee"] = *req.AssigneeID
	}
	if req.Tags != nil {
		tags, ok := cleanTags(*req.Tags)
		if !ok {
			return httpapi.Invalid(map[string]string{"tags": "invalid"})
		}
		b, _ := json.Marshal(tags)
		set, args = append(set, "tags = ?"), append(args, string(b))
	}
	if req.Unread != nil {
		set, args = append(set, "staff_unread = ?"), append(args, *req.Unread)
	}
	if len(set) > 0 {
		err := s.st.Write(ctx, func(tx *store.Tx) error {
			if req.Status != nil || req.AssigneeID != nil {
				set = append(set, "updated_at = ?")
				args = append(args, tx.Now())
			}
			if _, err := tx.ExecContext(ctx, `UPDATE support_tickets SET `+strings.Join(set, ", ")+` WHERE id = ?`, append(args, id)...); err != nil {
				return err
			}
			if len(detail) > 0 {
				return tx.Audit(ctx, store.AuditEntry{UserID: me.ID, Actor: "web", Action: "support.update", Target: fmt.Sprintf("ticket %d", id), Detail: detail})
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return s.writeTicket(w, r, id)
}

func cleanTags(in []string) ([]string, bool) {
	out := []string{}
	for _, t := range in {
		t = strings.ToLower(oneLine(t))
		if t == "" || slices.Contains(out, t) {
			continue
		}
		if utf8.RuneCountInString(t) > maxTagLen || strings.ContainsAny(t, "<>\"") {
			return nil, false
		}
		out = append(out, t)
	}
	return out, len(out) <= maxTags
}

type textReq struct {
	Message string `json:"message"`
	Status  string `json:"status"`
}

func (s *service) readText(w http.ResponseWriter, r *http.Request) (string, string, error) {
	var req textReq
	if err := httpapi.Decode(w, r, &req); err != nil {
		return "", "", err
	}
	msg := strings.TrimSpace(strings.ReplaceAll(req.Message, "\r\n", "\n"))
	if msg == "" {
		return "", "", httpapi.Invalid(map[string]string{"message": "required"})
	}
	if utf8.RuneCountInString(msg) > MaxStaffText {
		return "", "", httpapi.Invalid(map[string]string{"message": "too_long"})
	}
	switch req.Status {
	case "", StatusOpen, StatusWaiting, StatusSolved:
	default:
		return "", "", httpapi.Invalid(map[string]string{"status": "invalid"})
	}
	return msg, req.Status, nil
}

func (s *service) replyTicket(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	msg, status, err := s.readText(w, r)
	if err != nil {
		return err
	}
	if err := s.sendReply(r.Context(), httpapi.UserFrom(r.Context()), id, msg, status); err != nil {
		return err
	}
	return s.writeTicket(w, r, id)
}

func (s *service) noteTicket(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	if _, err := s.ticket(ctx, id); err != nil {
		return err
	}
	msg, _, err := s.readText(w, r)
	if err != nil {
		return err
	}
	me := httpapi.UserFrom(ctx)
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		_, err := insertMessage(ctx, tx, id, KindNote, me.ID, "", "", msg, "", "", true, tx.Now())
		return err
	})
	if err != nil {
		return err
	}
	return s.writeTicket(w, r, id)
}

func (s *service) download(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var name, ct string
	var data []byte
	err = s.st.Reader().QueryRowContext(r.Context(), `SELECT filename, content_type, data FROM support_attachments WHERE id = ?`, id).
		Scan(&name, &ct, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return httpapi.ErrNotFound
	} else if err != nil {
		return err
	}
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	h.Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
	return nil
}

// getTeam lists who may be assigned: the roles with store.PermSupport.
func (s *service) getTeam(w http.ResponseWriter, r *http.Request) error {
	rows, err := s.st.Reader().QueryContext(r.Context(), `SELECT id, email, display_name FROM users
		WHERE staff_role IN ('support', 'admin', 'owner') ORDER BY email LIMIT 500`)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []Person{}
	for rows.Next() {
		var p Person
		if err := rows.Scan(&p.ID, &p.Email, &p.Name); err != nil {
			return err
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": out, "me": httpapi.UserFrom(r.Context()).ID})
	return nil
}

// ---------------------------------------------------------------- snippets

func (s *service) listSnippets(w http.ResponseWriter, r *http.Request) error {
	rows, err := s.st.Reader().QueryContext(r.Context(), `SELECT id, title, body, updated_at FROM support_snippets ORDER BY lower(title), id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []SnippetDTO{}
	for rows.Next() {
		var sn SnippetDTO
		var at int64
		if err := rows.Scan(&sn.ID, &sn.Title, &sn.Body, &at); err != nil {
			return err
		}
		sn.UpdatedAt = ms(at)
		out = append(out, sn)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": out})
	return nil
}

func (s *service) saveSnippet(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var id int64
	if r.PathValue("id") != "" {
		var err error
		if id, err = httpapi.PathInt64(r, "id"); err != nil {
			return err
		}
	}
	var req SnippetDTO
	if err := httpapi.Decode(w, r, &req); err != nil {
		return err
	}
	title := oneLine(req.Title)
	body := strings.TrimSpace(strings.ReplaceAll(req.Body, "\r\n", "\n"))
	fields := map[string]string{}
	if title == "" || utf8.RuneCountInString(title) > 100 {
		fields["title"] = "invalid"
	}
	if body == "" || utf8.RuneCountInString(body) > maxSnippetBody {
		fields["body"] = "invalid"
	}
	if len(fields) > 0 {
		return httpapi.Invalid(fields)
	}
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		if id == 0 {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM support_snippets`).Scan(&n); err != nil {
				return err
			}
			if n >= MaxSnippets {
				return httpapi.Conflict("too_many", "Too many snippets")
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO support_snippets (title, body, updated_at) VALUES (?, ?, ?)`, title, body, tx.Now())
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE support_snippets SET title = ?, body = ?, updated_at = ? WHERE id = ?`, title, body, tx.Now(), id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return httpapi.ErrNotFound
		}
		return nil
	})
	if err != nil {
		return err
	}
	return s.listSnippets(w, r)
}

func (s *service) deleteSnippet(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	if err := s.st.Write(r.Context(), func(tx *store.Tx) error {
		_, err := tx.ExecContext(r.Context(), `DELETE FROM support_snippets WHERE id = ?`, id)
		return err
	}); err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}

// ---------------------------------------------------------------- FAQ

func (s *service) faq(ctx context.Context) ([]FAQDTO, error) {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT id, position, title_de, body_de, title_en, body_en, updated_at
		FROM support_faq ORDER BY position, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FAQDTO{}
	for rows.Next() {
		var f FAQDTO
		var at int64
		if err := rows.Scan(&f.ID, &f.Position, &f.TitleDe, &f.BodyDe, &f.TitleEn, &f.BodyEn, &at); err != nil {
			return nil, err
		}
		f.UpdatedAt = ms(at)
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *service) listFAQAdmin(w http.ResponseWriter, r *http.Request) error {
	faq, err := s.faq(r.Context())
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": faq})
	return nil
}

func (s *service) saveFAQ(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	me := httpapi.UserFrom(ctx)
	var id int64
	if r.PathValue("id") != "" {
		var err error
		if id, err = httpapi.PathInt64(r, "id"); err != nil {
			return err
		}
	}
	var req FAQDTO
	if err := httpapi.Decode(w, r, &req); err != nil {
		return err
	}
	f := FAQDTO{Position: req.Position, TitleDe: oneLine(req.TitleDe), TitleEn: oneLine(req.TitleEn),
		BodyDe: cleanBody(req.BodyDe), BodyEn: cleanBody(req.BodyEn)}
	fields := map[string]string{}
	if f.TitleDe == "" || utf8.RuneCountInString(f.TitleDe) > 200 {
		fields["titleDe"] = "invalid"
	}
	if f.BodyDe == "" || utf8.RuneCountInString(f.BodyDe) > maxFAQBody {
		fields["bodyDe"] = "invalid"
	}
	if utf8.RuneCountInString(f.TitleEn) > 200 {
		fields["titleEn"] = "invalid"
	}
	if utf8.RuneCountInString(f.BodyEn) > maxFAQBody || (f.TitleEn == "") != (f.BodyEn == "") {
		fields["bodyEn"] = "invalid"
	}
	if f.Position < 0 || f.Position > 10000 {
		fields["position"] = "invalid"
	}
	if len(fields) > 0 {
		return httpapi.Invalid(fields)
	}
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		if id == 0 {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM support_faq`).Scan(&n); err != nil {
				return err
			}
			if n >= MaxFAQ {
				return httpapi.Conflict("too_many", "Too many articles")
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO support_faq (position, title_de, body_de, title_en, body_en, updated_at) VALUES (?, ?, ?, ?, ?, ?)`,
				f.Position, f.TitleDe, f.BodyDe, f.TitleEn, f.BodyEn, tx.Now()); err != nil {
				return err
			}
		} else {
			res, err := tx.ExecContext(ctx, `UPDATE support_faq SET position = ?, title_de = ?, body_de = ?, title_en = ?, body_en = ?, updated_at = ? WHERE id = ?`,
				f.Position, f.TitleDe, f.BodyDe, f.TitleEn, f.BodyEn, tx.Now(), id)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return httpapi.ErrNotFound
			}
		}
		return tx.Audit(ctx, store.AuditEntry{UserID: me.ID, Actor: "web", Action: "support.faq", Target: f.TitleDe})
	})
	if err != nil {
		return err
	}
	return s.listFAQAdmin(w, r)
}

// cleanBody keeps paragraphs: no control characters but newlines, at most
// one blank line in a row, no trailing spaces.
func cleanBody(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	blank := false
	for _, l := range lines {
		l = strings.TrimRight(strings.Map(func(r rune) rune {
			if r == '\t' {
				return ' '
			}
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, l), " ")
		if l == "" {
			if blank {
				continue
			}
			blank = true
		} else {
			blank = false
		}
		out = append(out, l)
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}

func (s *service) deleteFAQ(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	if err := s.st.Write(r.Context(), func(tx *store.Tx) error {
		_, err := tx.ExecContext(r.Context(), `DELETE FROM support_faq WHERE id = ?`, id)
		return err
	}); err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}

// ---------------------------------------------------------------- settings

// SettingsDTO is GET/PUT /api/admin/support/settings.
type SettingsDTO struct {
	Addresses  []string `json:"addresses"`  // as saved (or the defaults)
	Configured bool     `json:"configured"` // false = the defaults apply
	Effective  []string `json:"effective"`  // those whose domain exists here
	FromName   string   `json:"fromName"`   // display name of replies (support.from_name)
	Discord    bool     `json:"discord"`    // webhook configured (env)
	Telegram   bool     `json:"telegram"`   // bot configured (env)
	// Who works the desk is the team role support (store/staff.go,
	// /admin/team), no longer a list here.
}

func (s *service) settings(ctx context.Context) *SettingsDTO {
	addrs, ok := s.configured(ctx)
	if !ok {
		addrs = append([]string(nil), keyring.SupportDefaultAddresses...)
	}
	return &SettingsDTO{Addresses: addrs, Configured: ok, Effective: s.addresses(ctx), FromName: s.fromName(ctx),
		Discord: s.notify.discord != "", Telegram: s.notify.tgToken != "" && s.notify.tgChat != ""}
}

func (s *service) getSettings(w http.ResponseWriter, r *http.Request) error {
	httpapi.JSON(w, http.StatusOK, s.settings(r.Context()))
	return nil
}

func (s *service) putSettings(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var req struct {
		Addresses *[]string `json:"addresses"` // absent = unchanged
		FromName  *string   `json:"fromName"`  // absent = unchanged, "" = the default
	}
	if err := httpapi.Decode(w, r, &req); err != nil {
		return err
	}
	detail := map[string]any{}
	var out []string
	if req.Addresses != nil {
		out = []string{}
		for _, a := range *req.Addresses {
			a = strings.TrimSpace(a)
			if a == "" {
				continue
			}
			local, domain, err := store.SplitAddress(a)
			if err != nil || strings.ContainsAny(local, "+ <>\"") || len(a) > 254 {
				return httpapi.Invalid(map[string]string{"addresses": "invalid"})
			}
			if a = local + "@" + domain; !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
		if len(out) > maxAddresses {
			return httpapi.Invalid(map[string]string{"addresses": "too_many"})
		}
		detail["addresses"] = out
	}
	var name string
	if req.FromName != nil {
		name = strings.TrimSpace(*req.FromName)
		if name != oneLine(name) || utf8.RuneCountInString(name) > maxFromName {
			return httpapi.Invalid(map[string]string{"fromName": "invalid"})
		}
		detail["fromName"] = name
	}
	if req.Addresses != nil {
		b, _ := json.Marshal(out)
		if err := s.st.SetSetting(ctx, SettingAddresses, string(b)); err != nil {
			return err
		}
		s.forgetAddresses()
	}
	if req.FromName != nil {
		if err := s.st.SetSetting(ctx, SettingFromName, name); err != nil {
			return err
		}
	}
	_ = s.st.Audit(ctx, store.AuditEntry{UserID: httpapi.UserFrom(ctx).ID, Actor: "web", Action: "support.settings",
		Detail: detail})
	return s.getSettings(w, r)
}

func ms(v int64) time.Time { return time.UnixMilli(v).UTC() }
