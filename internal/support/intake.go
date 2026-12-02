package support

import (
	"bufio"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/microcosm-cc/bluemonday"

	"uplancemail/internal/auth"
	"uplancemail/internal/delivery"
	"uplancemail/internal/events"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
)

// Limits of what is kept from one incoming message.
const (
	MaxText            = 200 << 10 // bytes of plain text
	MaxHTML            = 500 << 10 // bytes of sanitized HTML
	MaxAttachment      = 10 << 20  // bytes per file; larger files are dropped (named in a system line)
	MaxAttachmentTotal = 20 << 20  // bytes of files per message
	MaxAttachments     = 10
	maxSubject         = 200 // runes
	maxName            = 120
)

// Flood limits for mail that opens a new ticket (in memory, never stored;
// a reply that threads into a ticket is not limited). Over a limit the
// message is deferred (SMTP 451), so a real sender's server retries later.
var (
	limitMailSender = auth.Limit{Max: 10, Window: time.Hour} // per sender address
	limitMailIP     = auth.Limit{Max: 30, Window: time.Hour} // per client IP (IPv6: /64)
)

// DefaultAttachmentQuotaMB is the default total size of all files kept by
// the support desk (UPLANCEMAIL_SUPPORT_ATTACHMENT_QUOTA_MB). Over it, new
// files are dropped with a note on the ticket; the text is still kept.
const DefaultAttachmentQuotaMB = 2048

// EventTicket is published to the requester's account when the team answers
// (the help page reloads). Data: {"ticketId": id}.
const EventTicket events.Type = "support.ticket"

// Claims implements delivery.Intake: the support addresses, also with a
// +tag (support+<id>-<token>@ is the Reply-To of our replies).
func (s *service) Claims(ctx context.Context, rcpt string) (bool, error) {
	_, _, ok := s.isSupportAddress(ctx, rcpt)
	return ok, nil
}

// incoming is one parsed message, ready to be written.
type incoming struct {
	rcpt        string // the support address it came in on (base, no tag)
	tags        []string
	fromEmail   string
	fromName    string
	replyTo     string // the Reply-To, kept only when the From is verified ("" = reply to fromEmail)
	subject     string
	text        string
	html        string
	messageID   string
	refs        []string
	files       []file
	dropped     []string // attachments over the limits
	junk        bool
	auto        bool // null sender, Auto-Submitted or bulk: never opens a ticket
	verified    bool // the From is authenticated (DMARC pass: aligned SPF or DKIM; local mail passes too)
	userID      int64
	fromSupport bool // sent from one of our support addresses (a loop)
}

type file struct {
	name, contentType string
	data              []byte
}

// Take implements delivery.Intake.
func (s *service) Take(ctx context.Context, in delivery.IntakeInput) (func(context.Context, *store.Tx) error, func(), error) {
	m, err := s.parse(ctx, in)
	if err != nil {
		return nil, nil, err
	}
	if err := s.limitNewTicket(ctx, m, in); err != nil {
		return nil, nil, err
	}
	var ev *notice
	write := func(ctx context.Context, tx *store.Tx) error {
		ev = nil
		n, err := s.file(ctx, tx, m)
		ev = n
		return err
	}
	done := func() {
		if ev != nil {
			s.notify.send(*ev)
		}
	}
	return write, done, nil
}

func (s *service) parse(ctx context.Context, in delivery.IntakeInput) (*incoming, error) {
	m := &incoming{junk: in.Junk}
	for _, r := range in.Rcpts {
		base, tag, ok := s.isSupportAddress(ctx, r)
		if !ok {
			continue
		}
		if m.rcpt == "" {
			m.rcpt = base
		}
		if tag != "" {
			m.tags = append(m.tags, tag)
		}
	}
	if m.rcpt == "" && len(in.Rcpts) > 0 {
		m.rcpt = strings.ToLower(in.Rcpts[0])
	}
	meta := in.Message.Meta
	if meta == nil {
		meta = &mailmsg.Meta{}
	}
	// The requester is the From (what DMARC authenticates), never the
	// Reply-To: that names only where answers go, and only for a verified
	// sender (below), so an unauthenticated mail cannot file a ticket in
	// someone else's name or steer replies elsewhere.
	from := meta.From
	if len(from) > 0 {
		m.fromEmail, m.fromName = strings.ToLower(strings.TrimSpace(from[0].Email)), clip(oneLine(from[0].Name), maxName)
	}
	if m.fromEmail == "" {
		m.fromEmail = strings.ToLower(in.MailFrom)
	}
	if _, _, ok := s.isSupportAddress(ctx, m.fromEmail); ok {
		m.fromSupport = true
	}
	m.subject = clip(oneLine(meta.Subject), maxSubject)
	m.messageID = clip(meta.MessageID, 300)
	m.refs = meta.References
	if len(m.refs) > 50 {
		m.refs = m.refs[len(m.refs)-50:]
	}
	m.verified = in.Auth.DMARC == "pass" && len(meta.From) > 0 && strings.EqualFold(meta.From[0].Email, m.fromEmail)
	if m.verified {
		if u, err := s.st.UserByEmail(ctx, m.fromEmail); err == nil {
			m.userID = u.ID
		}
		if len(meta.ReplyTo) > 0 {
			rt := strings.ToLower(strings.TrimSpace(meta.ReplyTo[0].Email))
			if _, _, err := store.SplitAddress(rt); err == nil && rt != m.fromEmail && len(rt) <= 254 {
				if _, _, support := s.isSupportAddress(ctx, rt); !support {
					m.replyTo = rt
				}
			}
		}
	}

	f, err := in.Message.Open()
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if h, err := mail.ReadMessage(bufio.NewReader(f)); err == nil {
		as := strings.ToLower(strings.TrimSpace(h.Header.Get("Auto-Submitted")))
		prec := strings.ToLower(strings.TrimSpace(h.Header.Get("Precedence")))
		m.auto = (as != "" && as != "no") || prec == "bulk" || prec == "junk" || prec == "list"
	}
	if in.MailFrom == "" {
		m.auto = true
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	body, err := mailmsg.ParseBody(f)
	if err != nil {
		body = &mailmsg.Body{}
	}
	m.text = body.Text
	if strings.TrimSpace(m.text) == "" && body.HTML != "" {
		m.text = mailmsg.HTMLToText(body.HTML)
	}
	m.text = clipBytes(strings.ReplaceAll(m.text, "\r\n", "\n"), MaxText)
	if body.HTML != "" {
		m.html = clipBytes(sanitize(body.HTML), MaxHTML)
	}

	total := 0
	for _, p := range body.Attachments {
		name := clip(oneLine(p.Filename), 200)
		if name == "" {
			name = "attachment"
		}
		if len(m.files) >= MaxAttachments || p.Size > MaxAttachment || total+int(p.Size) > MaxAttachmentTotal {
			m.dropped = append(m.dropped, name)
			continue
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		var data []byte
		err := mailmsg.ReadPart(f, p.ID, func(_ mailmsg.Part, r io.Reader) error {
			var err error
			data, err = io.ReadAll(io.LimitReader(r, MaxAttachment+1))
			return err
		})
		if err != nil || len(data) > MaxAttachment || total+len(data) > MaxAttachmentTotal {
			m.dropped = append(m.dropped, name)
			continue
		}
		total += len(data)
		ct := strings.ToLower(p.ContentType)
		if ct == "" || len(ct) > 100 {
			ct = "application/octet-stream"
		}
		m.files = append(m.files, file{name: name, contentType: ct, data: data})
	}
	return m, nil
}

// limitNewTicket counts a message that will open a new ticket against the
// per-sender and per-IP limits; it returns delivery.ErrRateLimited (the
// message is deferred) over either. Threading is looked up on a read
// snapshot here: a race with a concurrent write only shifts one count.
func (s *service) limitNewTicket(ctx context.Context, m *incoming, in delivery.IntakeInput) error {
	if m.fromSupport || m.auto {
		return nil // never opens a ticket
	}
	if t, err := s.thread(ctx, s.st.Reader(), m); err != nil || (t != nil && !m.junk) {
		return err
	}
	var undo []func()
	take := func(bucket string, l auth.Limit) bool {
		u, ok := s.a.Auth.Take(bucket, l)
		if ok {
			undo = append(undo, u)
		}
		return ok
	}
	ok := take("support:mailfrom:"+m.fromEmail, limitMailSender)
	if ok && in.RemoteIP.IsValid() {
		ok = take("support:mailip:"+auth.ClientKey(in.RemoteIP.String()), limitMailIP)
	}
	if !ok {
		for _, u := range undo {
			u()
		}
		s.log.Info("support: new ticket deferred (sender over the limit)")
		return delivery.ErrRateLimited
	}
	return nil
}

// file writes one incoming message: into its ticket or a new one. It returns
// what to notify (nil = nothing).
func (s *service) file(ctx context.Context, tx *store.Tx, m *incoming) (*notice, error) {
	if m.fromSupport {
		s.log.Info("support: mail from a support address ignored (loop)")
		return nil, nil
	}
	t, err := s.thread(ctx, tx, m)
	if err != nil {
		return nil, err
	}
	if t != nil && m.junk {
		t = nil // spam never joins (or reopens) a ticket: it opens a spam ticket, or is dropped
	}
	now := tx.Now()
	if t != nil && m.messageID != "" {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM support_messages WHERE ticket_id = ? AND message_id = ?`,
			t.id, m.messageID).Scan(&n); err != nil {
			return nil, err
		}
		if n > 0 {
			return nil, nil // the same mail again (sent to two support addresses)
		}
	}
	kind := KindCustomer
	if m.auto {
		kind = KindSystem
	}
	var ev *notice
	if t == nil {
		if m.auto {
			s.log.Info("support: automatic mail without a ticket dropped")
			return nil, nil
		}
		status := StatusOpen
		if m.junk {
			status = StatusSpam
		}
		subject := m.subject
		if subject == "" {
			subject = "(no subject)"
		}
		id, err := insertTicket(ctx, tx, ticketRow{subject: subject, status: status, requesterEmail: m.fromEmail,
			requesterName: m.fromName, replyTo: m.replyTo, userID: m.userID, supportAddress: m.rcpt, source: "mail", now: now})
		if err != nil {
			return nil, err
		}
		t = &threadTicket{id: id, status: status, subject: subject}
		if !m.junk {
			ev = &notice{kind: noticeNew, ticket: id, subject: subject}
		}
	} else {
		set := `staff_unread = 1, updated_at = ?`
		args := []any{now}
		if kind == KindCustomer && !m.junk && t.status != StatusSpam && t.status != StatusOpen {
			set += `, status = 'open'`
		}
		if kind == KindCustomer && m.verified && t.requesterEmail == m.fromEmail {
			// The requester's newest verified mail decides where answers go.
			set += `, reply_to = ?`
			args = append(args, m.replyTo)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE support_tickets SET `+set+` WHERE id = ?`, append(args, t.id)...); err != nil {
			return nil, err
		}
		if kind == KindCustomer && !m.junk && t.status != StatusSpam {
			ev = &notice{kind: noticeReply, ticket: t.id, subject: t.subject, category: t.category}
		}
	}
	files, overQuota, err := s.withinQuota(ctx, tx, m.files)
	if err != nil {
		return nil, err
	}
	text := m.text
	if len(m.dropped) > 0 {
		text += "\n\n[" + strings.Join(m.dropped, ", ") + ": not kept (too large or too many files)]"
	}
	if len(overQuota) > 0 {
		text += "\n\n[" + strings.Join(overQuota, ", ") + ": not kept (the support desk's attachment storage is full)]"
	}
	mid, err := insertMessage(ctx, tx, t.id, kind, 0, m.fromEmail, m.fromName, text, m.html, m.messageID, m.verified, now)
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		if _, err := tx.ExecContext(ctx, `INSERT INTO support_attachments (message_id, filename, content_type, size, data) VALUES (?, ?, ?, ?, ?)`,
			mid, f.name, f.contentType, len(f.data), f.data); err != nil {
			return nil, err
		}
	}
	return ev, nil
}

// withinQuota returns the files that still fit into the desk's attachment
// quota and the names of those that do not.
func (s *service) withinQuota(ctx context.Context, tx *store.Tx, files []file) ([]file, []string, error) {
	if len(files) == 0 {
		return nil, nil, nil
	}
	var used int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(size), 0) FROM support_attachments`).Scan(&used); err != nil {
		return nil, nil, err
	}
	var keep []file
	var over []string
	for _, f := range files {
		if used+int64(len(f.data)) > s.attachmentQuota {
			over = append(over, f.name)
			continue
		}
		used += int64(len(f.data))
		keep = append(keep, f)
	}
	if len(over) > 0 {
		s.log.Warn("support: attachment quota reached, files dropped", "files", len(over), "quotaBytes", s.attachmentQuota)
	}
	return keep, over, nil
}

type threadTicket struct {
	id                        int64
	status, subject, category string
	requesterEmail, ticketTok string
}

var (
	ourMsgID   = regexp.MustCompile(`^support\.(\d{1,12})\.([a-z0-9]{8,40})\.`)
	tagToken   = regexp.MustCompile(`^(\d{1,12})-([a-z0-9]{8,40})$`)
	subjectNum = regexp.MustCompile(`\[#(\d{1,12})\]`)
)

// querier is a transaction or the read pool.
type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// thread finds the ticket an incoming message belongs to (package doc). The
// Message-ID and +tag paths need the ticket's random token, so they hold
// for any sender; the subject tag "[#id]" is public (it is in every reply
// the requester forwards), so it only counts when the From is verified:
// otherwise the message opens a new ticket that shows the sender as not
// verified, and the existing ticket is neither changed nor reopened.
func (s *service) thread(ctx context.Context, tx querier, m *incoming) (*threadTicket, error) {
	byToken := func(id int64, token string) (*threadTicket, error) {
		t, err := loadThread(ctx, tx, id)
		if err != nil || t == nil {
			return nil, err
		}
		if t.ticketTok != token {
			return nil, nil
		}
		return t, nil
	}
	for i := len(m.refs) - 1; i >= 0; i-- {
		if g := ourMsgID.FindStringSubmatch(strings.ToLower(m.refs[i])); g != nil {
			id, _ := strconv.ParseInt(g[1], 10, 64)
			if t, err := byToken(id, g[2]); err != nil || t != nil {
				return t, err
			}
		}
	}
	for _, tag := range m.tags {
		if g := tagToken.FindStringSubmatch(tag); g != nil {
			id, _ := strconv.ParseInt(g[1], 10, 64)
			if t, err := byToken(id, g[2]); err != nil || t != nil {
				return t, err
			}
		}
	}
	if g := subjectNum.FindStringSubmatch(m.subject); g != nil && !m.auto && m.verified {
		id, _ := strconv.ParseInt(g[1], 10, 64)
		t, err := loadThread(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		if t != nil && t.requesterEmail == m.fromEmail {
			return t, nil
		}
	}
	return nil, nil
}

func loadThread(ctx context.Context, tx querier, id int64) (*threadTicket, error) {
	t := &threadTicket{id: id}
	err := tx.QueryRowContext(ctx, `SELECT status, subject, category, requester_email, token FROM support_tickets WHERE id = ?`, id).
		Scan(&t.status, &t.subject, &t.category, &t.requesterEmail, &t.ticketTok)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return t, err
}

// ---------------------------------------------------------------- rows

type ticketRow struct {
	subject, status, category, requesterEmail, requesterName, replyTo, supportAddress, source string
	userID                                                                                    int64
	now                                                                                       int64
	priority                                                                                  int    // PriorityHigh for notices of illegal content
	lang                                                                                      string // "de", "en" or "" (decision mails follow it)
}

func insertTicket(ctx context.Context, tx *store.Tx, r ticketRow) (int64, error) {
	res, err := tx.ExecContext(ctx, `INSERT INTO support_tickets (token, subject, status, category, requester_email, requester_name,
		reply_to, user_id, support_address, source, staff_unread, user_unread, created_at, updated_at, priority, lang)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?, ?, ?)`,
		newToken(), r.subject, r.status, r.category, r.requesterEmail, r.requesterName, r.replyTo, nullID(r.userID), r.supportAddress,
		r.source, r.now, r.now, r.priority, r.lang)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// insertMessage writes one conversation entry. verified is false for mail
// whose From could not be authenticated (shown to the team as such).
func insertMessage(ctx context.Context, tx *store.Tx, ticket int64, kind string, author int64, email, name, text, html, msgID string, verified bool, now int64) (int64, error) {
	res, err := tx.ExecContext(ctx, `INSERT INTO support_messages (ticket_id, kind, author_id, from_email, from_name, body_text, body_html, message_id, verified, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, ticket, kind, nullID(author), email, name, text, html, msgID, verified, now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func nullID(id int64) any {
	if id <= 0 {
		return nil
	}
	return id
}

const tokenAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

// newToken is 16 random characters (about 82 bits).
func newToken() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	for i := range b {
		b[i] = tokenAlphabet[int(b[i])%len(tokenAlphabet)]
	}
	return string(b[:])
}

// ---------------------------------------------------------------- text

func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// clip cuts s to n runes.
func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n])
}

// clipBytes cuts s to at most n bytes on a rune boundary.
func clipBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

var (
	policyOnce sync.Once
	policy     *bluemonday.Policy
)

// sanitize cleans customer HTML. The allow-list follows
// internal/webmail/sanitize.go, without images (the team reads support mail
// without loading anything remote) and without inline CSS.
func sanitize(raw string) string {
	policyOnce.Do(func() {
		p := bluemonday.UGCPolicy()
		p.AllowElements("center", "font", "span", "div", "section", "small", "big", "u", "s", "strike")
		p.AllowAttrs("align", "colspan", "rowspan", "dir").OnElements("table", "tr", "td", "th", "div", "p")
		p.AllowAttrs("dir", "lang").Globally()
		p.AllowURLSchemes("http", "https", "mailto")
		p.RequireNoFollowOnLinks(true)
		p.RequireNoReferrerOnLinks(true)
		p.AddTargetBlankToFullyQualifiedLinks(true)
		p.AllowRelativeURLs(false)
		p.SkipElementsContent("style", "script", "title", "head")
		policy = p
	})
	out := policy.Sanitize(raw)
	return imgTag.ReplaceAllString(out, "")
}

var imgTag = regexp.MustCompile(`(?i)<img\b[^>]*>`)

// ticketSubjectTag is the subject marker of replies.
func ticketSubjectTag(id int64) string { return fmt.Sprintf("[#%d]", id) }
