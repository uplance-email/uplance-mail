package support_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"strings"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/delivery"
	_ "uplancemail/internal/outbound" // replies go out through the queue
	"uplancemail/internal/store"
	"uplancemail/internal/support"
)

const pw = "correct horse battery staple"

type fixture struct {
	env   *apptest.Env
	anon  *apptest.Client
	user  *apptest.Client
	other *apptest.Client
	admin *apptest.Client
}

func setup(t *testing.T, opts ...apptest.Option) *fixture {
	t.Helper()
	env := apptest.Start(t, opts...)
	env.Domain("uplance.cloud")
	env.Admin("admin@uplance.cloud", pw)
	env.User("anna@uplance.cloud", pw)
	env.User("ben@uplance.cloud", pw)
	return &fixture{env: env, anon: env.Client(), user: env.Login("anna@uplance.cloud", pw),
		other: env.Login("ben@uplance.cloud", pw), admin: env.Login("admin@uplance.cloud", pw)}
}

type listResp struct {
	Items  []support.TicketDTO `json:"items"`
	Counts map[string]int      `json:"counts"`
}

func (f *fixture) tickets(t *testing.T, filter string) []support.TicketDTO {
	t.Helper()
	var l listResp
	if st := f.admin.Get("/api/admin/support/tickets?filter="+filter, &l); st != http.StatusOK {
		t.Fatalf("list: %d", st)
	}
	return l.Items
}

func (f *fixture) detail(t *testing.T, id int64) support.TicketDetail {
	t.Helper()
	var d support.TicketDetail
	if st := f.admin.Get(fmt.Sprintf("/api/admin/support/tickets/%d", id), &d); st != http.StatusOK {
		t.Fatalf("ticket %d: %d", id, st)
	}
	return d
}

// deliverAuth hands a message to delivery as smtpin would after the inbound
// checks, with the given DMARC result (apptest is offline, so mail sent over
// SMTP never passes DMARC).
func (f *fixture) deliverAuth(t *testing.T, mailFrom, rcpt, msg, dmarc string, junk bool) error {
	t.Helper()
	ctx := context.Background()
	route, err := f.env.App.Delivery.Resolve(ctx, rcpt)
	if err != nil {
		t.Fatal(err)
	}
	p, err := f.env.App.Store.PrepareMessage(ctx, strings.NewReader(msg))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	_, err = f.env.App.Delivery.Deliver(ctx, delivery.Envelope{MailFrom: mailFrom, Routes: []*delivery.Route{route}, Source: "smtp",
		Junk: junk, Auth: delivery.SenderAuth{DMARC: dmarc}}, p)
	return err
}

func customerMail(from, subject, msgID, extra, body string) string {
	return "From: Alice Example <" + from + ">\r\nTo: support@uplance.cloud\r\nSubject: " + subject +
		"\r\nMessage-ID: <" + msgID + ">\r\nDate: Mon, 02 Nov 2026 10:00:00 +0000\r\n" + extra +
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + body + "\r\n"
}

// outbound returns the queued messages: envelope sender and parsed message.
func outbound(t *testing.T, env *apptest.Env) []queued {
	t.Helper()
	ctx := context.Background()
	rows, err := env.App.Store.Reader().QueryContext(ctx, `SELECT kind, mail_from, header_from, blob_id FROM outbound_messages ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []queued
	for rows.Next() {
		var q queued
		var blob int64
		if err := rows.Scan(&q.kind, &q.mailFrom, &q.headerFrom, &blob); err != nil {
			t.Fatal(err)
		}
		f, err := env.App.Store.OpenBlob(ctx, blob)
		if err != nil {
			t.Fatal(err)
		}
		m, err := mail.ReadMessage(f)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(m.Body)
		f.Close()
		q.header, q.body = m.Header, string(b)
		out = append(out, q)
	}
	return out
}

type queued struct {
	kind, mailFrom, headerFrom string
	header                     mail.Header
	body                       string
}

// Mail to the support address becomes a ticket: text, sanitized HTML,
// attachments; it is not filed into any mailbox.
func TestMailBecomesTicket(t *testing.T) {
	f := setup(t)
	msg := "From: Alice <alice@example.org>\r\nTo: support@uplance.cloud\r\nSubject: Login klappt nicht\r\n" +
		"Message-ID: <m1@example.org>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b1\r\n\r\n" +
		"--b1\r\nContent-Type: multipart/alternative; boundary=b2\r\n\r\n" +
		"--b2\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHallo, ich komme nicht rein.\r\n" +
		"--b2\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p onclick=\"x()\">Hallo</p><script>alert(1)</script><img src=\"https://t.example/p.gif\">\r\n" +
		"--b2--\r\n" +
		"--b1\r\nContent-Type: text/plain; name=log.txt\r\nContent-Disposition: attachment; filename=log.txt\r\n\r\nerror 42\r\n" +
		"--b1--\r\n"
	if err := f.env.SMTPSend("alice@example.org", []string{"support@uplance.cloud"}, msg); err != nil {
		t.Fatal(err)
	}
	list := f.tickets(t, "open")
	if len(list) != 1 {
		t.Fatalf("tickets: %+v", list)
	}
	tk := list[0]
	if tk.Subject != "Login klappt nicht" || tk.RequesterEmail != "alice@example.org" || !tk.Unread || tk.Source != "mail" {
		t.Fatalf("ticket: %+v", tk)
	}
	d := f.detail(t, tk.ID)
	if len(d.Messages) != 1 {
		t.Fatalf("messages: %+v", d.Messages)
	}
	m := d.Messages[0]
	if !strings.Contains(m.Text, "ich komme nicht rein") {
		t.Fatalf("text: %q", m.Text)
	}
	if strings.Contains(m.HTML, "script") || strings.Contains(m.HTML, "onclick") || strings.Contains(m.HTML, "<img") || !strings.Contains(m.HTML, "Hallo") {
		t.Fatalf("html not sanitized: %q", m.HTML)
	}
	if len(m.Attachments) != 1 || m.Attachments[0].Filename != "log.txt" {
		t.Fatalf("attachments: %+v", m.Attachments)
	}
	if d.Customer.Email != "alice@example.org" || d.Customer.User != nil || d.Customer.Tickets != 1 {
		t.Fatalf("customer: %+v", d.Customer)
	}
	resp, err := http.Get(f.env.URL + fmt.Sprintf("/api/admin/support/attachments/%d", m.Attachments[0].ID))
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("anonymous download: %d", resp.StatusCode)
		}
	}
	// Opening the ticket marks it read.
	if l := f.tickets(t, "open"); l[0].Unread {
		t.Fatal("still unread after opening")
	}
	var n int
	if err := f.env.App.Store.Reader().QueryRow(`SELECT COUNT(*) FROM messages`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("filed into a mailbox: %d %v", n, err)
	}
}

// Spam passes the inbound checks first: it is kept as "spam", not "open".
// Mail with a null sender and no ticket is dropped.
func TestUnknownAddressAndAuto(t *testing.T) {
	f := setup(t)
	if err := f.env.SMTPSend("", []string{"support@uplance.cloud"}, customerMail("mailer-daemon@example.org", "Undelivered", "b1@example.org", "", "bounce")); err != nil {
		t.Fatal(err)
	}
	auto := customerMail("bot@example.org", "Out of office", "a1@example.org", "Auto-Submitted: auto-replied\r\n", "away")
	if err := f.env.SMTPSend("bot@example.org", []string{"support@uplance.cloud"}, auto); err != nil {
		t.Fatal(err)
	}
	if l := f.tickets(t, "all"); len(l) != 0 {
		t.Fatalf("automatic mail opened tickets: %+v", l)
	}
	// The inbound checks said spam: kept as "spam", not in the open list.
	ctx := context.Background()
	route, err := f.env.App.Delivery.Resolve(ctx, "support@uplance.cloud")
	if err != nil || !route.Intake {
		t.Fatalf("resolve: %+v %v", route, err)
	}
	prep, err := f.env.App.Store.PrepareMessage(ctx, strings.NewReader(customerMail("spam@example.org", "WIN", "s1@example.org", "", "cheap pills")))
	if err != nil {
		t.Fatal(err)
	}
	defer prep.Close()
	if _, err := f.env.App.Delivery.Deliver(ctx, delivery.Envelope{MailFrom: "spam@example.org", Routes: []*delivery.Route{route},
		Junk: true, Source: "smtp"}, prep); err != nil {
		t.Fatal(err)
	}
	if l := f.tickets(t, "all"); len(l) != 0 {
		t.Fatalf("spam in the list: %+v", l)
	}
	if l := f.tickets(t, "spam"); len(l) != 1 || l[0].Status != support.StatusSpam {
		t.Fatalf("spam filter: %+v", l)
	}
	// support@ on a domain that is not set up is not claimed.
	if err := f.env.SMTPSend("x@example.org", []string{"support@casacloner.com"}, customerMail("x@example.org", "hi", "c1@example.org", "", "hi")); err == nil {
		t.Fatal("mail for a foreign domain accepted")
	}
}

// Replies thread by our Message-ID, by the tagged Reply-To address and by
// [#id] from the requester; a stranger's [#id] opens a new ticket.
func TestThreadingAndReply(t *testing.T) {
	f := setup(t)
	env := f.env
	if err := env.SMTPSend("alice@example.org", []string{"support@uplance.cloud"},
		customerMail("alice@example.org", "Frage zu Domains", "q1@example.org", "", "Wie füge ich eine Domain hinzu?")); err != nil {
		t.Fatal(err)
	}
	tk := f.tickets(t, "open")[0]

	// The team answers: a mail from the support address with threading headers.
	var d support.TicketDetail
	if st := f.admin.Post(fmt.Sprintf("/api/admin/support/tickets/%d/reply", tk.ID), map[string]string{"message": "Unter Domains → Hinzufügen."}, &d); st != http.StatusOK {
		t.Fatalf("reply: %d", st)
	}
	if d.Ticket.Status != support.StatusWaiting || len(d.Messages) != 2 || d.Messages[1].Kind != support.KindStaff {
		t.Fatalf("after reply: %+v", d)
	}
	q := outbound(t, env)
	if len(q) != 1 {
		t.Fatalf("queued: %d", len(q))
	}
	h := q[0].header
	from, _ := mail.ParseAddress(h.Get("From"))
	replyTo, _ := mail.ParseAddress(h.Get("Reply-To"))
	msgID := strings.Trim(h.Get("Message-Id"), "<>")
	if q[0].kind != "system" || q[0].headerFrom != "support@uplance.cloud" || from == nil || from.Address != "support@uplance.cloud" {
		t.Fatalf("sender: kind %s header %s from %v", q[0].kind, q[0].headerFrom, from)
	}
	if h.Get("To") != "<alice@example.org>" || h.Get("In-Reply-To") != "<q1@example.org>" || !strings.Contains(h.Get("References"), "<q1@example.org>") {
		t.Fatalf("headers: %v", h)
	}
	if !strings.Contains(h.Get("Subject"), fmt.Sprintf("[#%d]", tk.ID)) || !strings.HasPrefix(h.Get("Subject"), "Re: ") {
		t.Fatalf("subject: %q", h.Get("Subject"))
	}
	if !strings.HasPrefix(msgID, fmt.Sprintf("support.%d.", tk.ID)) || replyTo == nil ||
		!strings.HasPrefix(replyTo.Address, fmt.Sprintf("support+%d-", tk.ID)) || q[0].mailFrom != replyTo.Address {
		t.Fatalf("threading ids: msgid %q reply-to %v mail from %q", msgID, replyTo, q[0].mailFrom)
	}
	if !strings.Contains(q[0].body, "Unter Domains") {
		t.Fatalf("body: %q", q[0].body)
	}

	count := func() int {
		var n int
		if err := env.App.Store.Reader().QueryRow(`SELECT COUNT(*) FROM support_tickets`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// 1. by References (subject without a number).
	if err := env.SMTPSend("alice@example.org", []string{"support@uplance.cloud"},
		customerMail("alice@example.org", "Danke", "q2@example.org", "In-Reply-To: <"+msgID+">\r\nReferences: <q1@example.org> <"+msgID+">\r\n", "Danke!")); err != nil {
		t.Fatal(err)
	}
	// 2. by the tagged address.
	if err := env.SMTPSend("alice@example.org", []string{replyTo.Address},
		customerMail("alice@example.org", "Noch was", "q3@example.org", "", "Noch eine Frage.")); err != nil {
		t.Fatal(err)
	}
	// 3. by [#id] from the requester, with a verified From (DMARC pass).
	if err := f.deliverAuth(t, "alice@example.org", "support@uplance.cloud",
		customerMail("alice@example.org", fmt.Sprintf("Nachtrag [#%d]", tk.ID), "q4@example.org", "", "Nachtrag."), "pass", false); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 1 {
		t.Fatalf("replies opened %d tickets", n)
	}
	d = f.detail(t, tk.ID)
	if len(d.Messages) != 5 || d.Ticket.Status != support.StatusOpen {
		t.Fatalf("thread: %d messages, status %s", len(d.Messages), d.Ticket.Status)
	}
	// A forged token, or [#id] from somebody else, opens a new ticket.
	if err := env.SMTPSend("eve@example.org", []string{"support@uplance.cloud"},
		customerMail("eve@example.org", fmt.Sprintf("Re: [#%d]", tk.ID), "e1@example.org",
			fmt.Sprintf("References: <support.%d.aaaaaaaaaaaaaaaa.00@uplance.cloud>\r\n", tk.ID), "rein da")); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 2 {
		t.Fatalf("stranger threaded in: %d tickets", n)
	}
	// The same mail twice (e.g. to two support addresses) is kept once.
	if err := f.deliverAuth(t, "alice@example.org", "support@uplance.cloud",
		customerMail("alice@example.org", fmt.Sprintf("Nachtrag [#%d]", tk.ID), "q4@example.org", "", "Nachtrag."), "pass", false); err != nil {
		t.Fatal(err)
	}
	if d := f.detail(t, tk.ID); len(d.Messages) != 5 {
		t.Fatalf("duplicate kept: %d", len(d.Messages))
	}
}

// Internal notes are never sent and never shown to the requester.
func TestNotesNeverSent(t *testing.T) {
	f := setup(t)
	var mine struct {
		Ticket support.MyTicketDTO `json:"ticket"`
	}
	if st := f.user.Post("/api/support/tickets", map[string]string{"subject": "Speicher voll", "message": "Mein Postfach ist voll.", "category": "mail"}, &mine); st != http.StatusCreated {
		t.Fatalf("create: %d", st)
	}
	id := mine.Ticket.ID
	if st := f.admin.Post(fmt.Sprintf("/api/admin/support/tickets/%d/notes", id), map[string]string{"message": "GEHEIM: Kunde nervt"}, nil); st != http.StatusOK {
		t.Fatalf("note: %d", st)
	}
	if q := outbound(t, f.env); len(q) != 0 {
		t.Fatalf("a note was queued: %d", len(q))
	}
	if st := f.admin.Post(fmt.Sprintf("/api/admin/support/tickets/%d/reply", id), map[string]string{"message": "Wir haben aufgeräumt.", "status": "solved"}, nil); st != http.StatusOK {
		t.Fatalf("reply: %d", st)
	}
	q := outbound(t, f.env)
	if len(q) != 1 || strings.Contains(q[0].body, "GEHEIM") {
		t.Fatalf("queued: %+v", q)
	}
	if to := q[0].header.Get("To"); to != "<anna@uplance.cloud>" {
		t.Fatalf("to: %q", to)
	}
	var d struct {
		Ticket   support.MyTicketDTO    `json:"ticket"`
		Messages []support.MyMessageDTO `json:"messages"`
	}
	var list struct {
		Items []support.MyTicketDTO `json:"items"`
	}
	f.user.Get("/api/support/tickets", &list)
	if len(list.Items) != 1 || !list.Items[0].Unread || list.Items[0].Status != support.StatusSolved {
		t.Fatalf("my list: %+v", list.Items)
	}
	if st := f.user.Get(fmt.Sprintf("/api/support/tickets/%d", id), &d); st != http.StatusOK {
		t.Fatalf("my ticket: %d", st)
	}
	if len(d.Messages) != 2 {
		t.Fatalf("my conversation: %+v", d.Messages)
	}
	for _, m := range d.Messages {
		if strings.Contains(m.Text, "GEHEIM") || m.Kind == support.KindNote {
			t.Fatal("the requester sees a note")
		}
	}
	// The requester answers in the app: the ticket opens again.
	if st := f.user.Post(fmt.Sprintf("/api/support/tickets/%d/messages", id), map[string]string{"message": "Danke!"}, &d); st != http.StatusOK {
		t.Fatalf("my reply: %d", st)
	}
	if d.Ticket.Status != support.StatusOpen || len(d.Messages) != 3 {
		t.Fatalf("after my reply: %+v", d)
	}
}

// Only staff reach the desk; users see only their own tickets; support staff
// are not administrators.
func TestAccessControl(t *testing.T) {
	f := setup(t)
	var mine struct {
		Ticket support.MyTicketDTO `json:"ticket"`
	}
	f.user.Post("/api/support/tickets", map[string]string{"subject": "Hilfe", "message": "Bitte helfen."}, &mine)
	id := mine.Ticket.ID
	staffPaths := []string{"/api/admin/support/tickets", fmt.Sprintf("/api/admin/support/tickets/%d", id), "/api/admin/support/snippets", "/api/admin/support/team"}
	for _, p := range staffPaths {
		if st := f.other.Get(p, nil); st != http.StatusForbidden {
			t.Errorf("user GET %s: %d", p, st)
		}
		if st := f.anon.Get(p, nil); st != http.StatusUnauthorized {
			t.Errorf("anon GET %s: %d", p, st)
		}
	}
	if st := f.other.Post(fmt.Sprintf("/api/admin/support/tickets/%d/reply", id), map[string]string{"message": "x"}, nil); st != http.StatusForbidden {
		t.Errorf("user reply: %d", st)
	}
	if st := f.other.Get(fmt.Sprintf("/api/support/tickets/%d", id), nil); st != http.StatusNotFound {
		t.Errorf("someone else's ticket: %d", st)
	}
	if st := f.other.Post(fmt.Sprintf("/api/support/tickets/%d/messages", id), map[string]string{"message": "x"}, nil); st != http.StatusNotFound {
		t.Errorf("reply to someone else's ticket: %d", st)
	}
	var other struct {
		Items []support.MyTicketDTO `json:"items"`
	}
	f.other.Get("/api/support/tickets", &other)
	if len(other.Items) != 0 {
		t.Fatalf("someone else's list: %+v", other.Items)
	}

	// ben gets the role support: the desk, its snippets and the help
	// articles open; where the desk lives stays the administrators'.
	setRole(t, f, "ben@uplance.cloud", store.RoleSupport)
	for _, p := range append(staffPaths, "/api/admin/support/faq") {
		if st := f.other.Get(p, nil); st != http.StatusOK {
			t.Errorf("staff GET %s: %d", p, st)
		}
	}
	var me struct {
		Staff bool `json:"staff"`
	}
	f.other.Get("/api/support/me", &me)
	if !me.Staff {
		t.Error("me.staff false for staff")
	}
	if st := f.other.Get("/api/admin/support/settings", nil); st != http.StatusForbidden {
		t.Errorf("staff GET settings: %d", st)
	}
	if st := f.other.Post("/api/admin/support/snippets", map[string]string{"title": "x", "body": "y"}, nil); st != http.StatusOK {
		t.Errorf("staff snippet write: %d", st)
	}
	// The public answer: FAQ and the address, no session needed.
	var pub struct {
		Address string `json:"address"`
		FAQ     []any  `json:"faq"`
	}
	if st := f.anon.Get("/api/support/public", &pub); st != http.StatusOK || pub.Address != "support@uplance.cloud" || pub.FAQ == nil {
		t.Fatalf("public: %d %+v", st, pub)
	}
}

// The in-app form is rate-limited per user and size-limited.
func TestFormLimits(t *testing.T) {
	f := setup(t)
	long := strings.Repeat("a", support.MaxMessage+1)
	if st := f.user.Post("/api/support/tickets", map[string]string{"subject": "x", "message": long}, nil); st != http.StatusUnprocessableEntity {
		t.Fatalf("long message: %d", st)
	}
	if st := f.user.Post("/api/support/tickets", map[string]string{"subject": "x", "message": "y", "category": "nope"}, nil); st != http.StatusUnprocessableEntity {
		t.Fatalf("bad category: %d", st)
	}
	var last int
	for i := 0; i < 6; i++ {
		last = f.user.Post("/api/support/tickets", map[string]string{"subject": fmt.Sprint("t", i), "message": "m"}, nil)
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("sixth request: %d", last)
	}
}

// The support mailbox is never keyed, whatever signs in to it.
func TestSupportMailboxNeverKeyed(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	u := f.env.User("support@uplance.cloud", pw)
	if _, err := f.env.App.Keys.Login(ctx, u, pw); err != nil {
		t.Fatal(err)
	}
	if has, _ := f.env.App.Store.HasKey(ctx, u.ID); has {
		t.Fatal("the support mailbox got a key")
	}
	// A normal account does get one (the check above means something).
	n, _ := f.env.App.Store.UserByEmail(ctx, "anna@uplance.cloud")
	if _, err := f.env.App.Keys.Login(ctx, n, pw); err != nil {
		t.Fatal(err)
	}
	if has, _ := f.env.App.Store.HasKey(ctx, n.ID); !has {
		t.Fatal("a normal account got no key")
	}
	// A configured address is exempt too, and mail for it becomes a ticket.
	if st := f.admin.Put("/api/admin/support/settings", map[string]any{"addresses": []string{"help@uplance.cloud"}}, nil); st != http.StatusOK {
		t.Fatalf("settings: %d", st)
	}
	h := f.env.User("help@uplance.cloud", pw)
	if _, err := f.env.App.Keys.Login(ctx, h, pw); err != nil {
		t.Fatal(err)
	}
	if has, _ := f.env.App.Store.HasKey(ctx, h.ID); has {
		t.Fatal("the configured support mailbox got a key")
	}
	if err := f.env.SMTPSend("alice@example.org", []string{"help@uplance.cloud"},
		customerMail("alice@example.org", "Hallo", "h1@example.org", "", "Hallo")); err != nil {
		t.Fatal(err)
	}
	var n2 int
	_ = f.env.App.Store.Reader().QueryRow(`SELECT COUNT(*) FROM messages WHERE user_id = ?`, h.ID).Scan(&n2)
	if l := f.tickets(t, "open"); len(l) != 1 || n2 != 0 {
		t.Fatalf("tickets %d, mailbox %d", len(l), n2)
	}
}
