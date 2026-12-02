package support

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"strings"
	"time"

	"uplancemail/internal/events"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// replyMail is one team answer as mail.
type replyMail struct {
	ticket    int64
	token     string
	from      string // the support address (base)
	fromName  string // display name of from (setting support.from_name)
	to        string
	subject   string
	body      string
	inReplyTo string   // the newest customer Message-ID, "" if none
	refs      []string // earlier Message-IDs of the ticket, oldest first
	date      time.Time
	host      string // for the Message-ID
}

// taggedAddress is support+<id>-<token>@domain: Reply-To and envelope sender
// of replies, so answers and bounces find their ticket.
func taggedAddress(base string, id int64, token string) string {
	at := strings.LastIndexByte(base, '@')
	if at <= 0 {
		return base
	}
	return fmt.Sprintf("%s+%d-%s%s", base[:at], id, token, base[at:])
}

// replySubject is "Re: <subject> [#id]" without doubling either part.
func replySubject(subject string, id int64) string {
	s := strings.TrimSpace(subject)
	tag := ticketSubjectTag(id)
	if !strings.Contains(s, tag) {
		s = strings.TrimSpace(s + " " + tag)
	}
	if l := strings.ToLower(s); !strings.HasPrefix(l, "re:") && !strings.HasPrefix(l, "aw:") {
		s = "Re: " + s
	}
	return s
}

// build renders the message and returns it with its Message-ID (no brackets).
func (m *replyMail) build() ([]byte, string) {
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	host := m.host
	if host == "" {
		host = "localhost"
	}
	msgID := fmt.Sprintf("support.%d.%s.%s@%s", m.ticket, m.token, hex.EncodeToString(rnd[:]), host)
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s <%s>\r\n", mime.QEncoding.Encode("utf-8", m.fromName), m.from)
	fmt.Fprintf(&b, "Reply-To: <%s>\r\n", taggedAddress(m.from, m.ticket, m.token))
	fmt.Fprintf(&b, "To: <%s>\r\n", m.to)
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", replySubject(m.subject, m.ticket)))
	fmt.Fprintf(&b, "Date: %s\r\n", m.date.UTC().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s>\r\n", msgID)
	if m.inReplyTo != "" {
		fmt.Fprintf(&b, "In-Reply-To: <%s>\r\n", m.inReplyTo)
	}
	refs := append([]string(nil), m.refs...)
	if len(refs) > 20 {
		refs = refs[len(refs)-20:]
	}
	if len(refs) > 0 {
		b.WriteString("References:")
		for _, r := range refs {
			fmt.Fprintf(&b, " <%s>", r)
		}
		b.WriteString("\r\n")
	}
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	qp := quotedprintable.NewWriter(&b)
	body := strings.ReplaceAll(strings.ReplaceAll(m.body, "\r\n", "\n"), "\n", "\r\n")
	_, _ = qp.Write([]byte(body))
	_ = qp.Close()
	return b.Bytes(), msgID
}

// sendReply records a team answer and queues it as mail to the requester,
// in one transaction. status "" keeps the default (waiting).
func (s *service) sendReply(ctx context.Context, staff *store.User, id int64, text, status string) error {
	t, err := s.ticket(ctx, id)
	if err != nil {
		return err
	}
	if status == "" {
		status = StatusWaiting
	}
	return s.mailTicket(ctx, t, staff.ID, text, func(tx *store.Tx, now int64) error {
		if _, err := tx.ExecContext(ctx, `UPDATE support_tickets SET status = ?, user_unread = 1, staff_unread = 0, updated_at = ? WHERE id = ?`,
			status, now, id); err != nil {
			return err
		}
		if t.UserID > 0 {
			tx.Emit(events.Event{Type: EventTicket, UserID: t.UserID, Data: map[string]any{"ticketId": id}})
		}
		return tx.Audit(ctx, store.AuditEntry{UserID: staff.ID, Actor: "web", Action: "support.reply", Target: fmt.Sprintf("ticket %d", id)})
	})
}

var errNoRequester = httpapi.Conflict("no_requester", "This ticket has no address to answer")

// mailTicket queues text as mail from the support address to the requester,
// threaded into the ticket like every team reply (Message-ID, Reply-To +tag),
// and records it as a staff entry by author (0 = the desk itself, e.g. the
// receipt of a notice). then runs in the same transaction.
func (s *service) mailTicket(ctx context.Context, t *TicketDTO, author int64, text string, then func(tx *store.Tx, now int64) error) error {
	id := t.ID
	// Answers go to the requester, or to the Reply-To of their verified
	// mail (intake.go); the requester stays who the ticket is from.
	to := t.RequesterEmail
	if t.ReplyTo != "" {
		to = t.ReplyTo
	}
	if to == "" {
		return errNoRequester // an anonymous notice (report.go)
	}
	if _, _, loop := s.isSupportAddress(ctx, to); loop {
		return fmt.Errorf("%w: the requester is a support address", store.ErrInvalid)
	}
	from := t.SupportAddress
	if _, _, ok := s.isSupportAddress(ctx, from); !ok {
		from = s.publicAddress(ctx)
	}
	if from == "" {
		return errNoAddress
	}
	inReplyTo, refs, err := s.threadIDs(ctx, id)
	if err != nil {
		return err
	}
	rm := &replyMail{ticket: id, token: t.token, from: from, fromName: s.fromName(ctx), to: to, subject: t.Subject, body: text,
		inReplyTo: inReplyTo, refs: refs, date: s.now(), host: domainPart(from)}
	raw, msgID := rm.build()
	p, err := s.st.PrepareMessage(ctx, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	defer p.Close()
	return s.st.Write(ctx, func(tx *store.Tx) error {
		if _, err := s.a.Outbound.SubmitTx(ctx, tx, submit.Submission{Kind: submit.KindSystem, UserID: 0,
			MailFrom: taggedAddress(from, id, t.token), Rcpts: []string{to}, Message: p, Source: "support"}); err != nil {
			return err
		}
		now := tx.Now()
		if _, err := insertMessage(ctx, tx, id, KindStaff, author, from, "", text, "", msgID, true, now); err != nil {
			return err
		}
		return then(tx, now)
	})
}

// threadIDs returns the newest customer Message-ID and all Message-IDs of
// the ticket, oldest first.
func (s *service) threadIDs(ctx context.Context, id int64) (string, []string, error) {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT kind, message_id FROM support_messages
		WHERE ticket_id = ? AND message_id <> '' AND kind IN ('customer', 'staff') ORDER BY id`, id)
	if err != nil {
		return "", nil, err
	}
	defer rows.Close()
	var last string
	var all []string
	for rows.Next() {
		var kind, mid string
		if err := rows.Scan(&kind, &mid); err != nil {
			return "", nil, err
		}
		all = append(all, mid)
		if kind == KindCustomer {
			last = mid
		}
	}
	return last, all, rows.Err()
}

func domainPart(addr string) string {
	if at := strings.LastIndexByte(addr, '@'); at >= 0 {
		return addr[at+1:]
	}
	return ""
}
