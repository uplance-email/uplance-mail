package support_test

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/support"
)

// ticketsOf returns the ids of all tickets of a requester (oldest first).
func (f *fixture) ticketsOf(t *testing.T, email string) []support.TicketDTO {
	t.Helper()
	var out []support.TicketDTO
	l := f.tickets(t, "all")
	for i := len(l) - 1; i >= 0; i-- {
		if l[i].RequesterEmail == email {
			out = append(out, l[i])
		}
	}
	return out
}

// A forged From plus "[#id]" in the subject must not land in someone
// else's ticket (audit M1): an unverified sender opens a new ticket marked
// as not verified; the existing one is neither changed nor reopened.
func TestSubjectTagNeedsVerifiedSender(t *testing.T) {
	f := setup(t)
	// A ticket opened in the app by anna.
	var mine struct {
		Ticket struct{ ID int64 } `json:"ticket"`
	}
	if st := f.user.Post("/api/support/tickets", map[string]string{"subject": "Konto", "message": "Hilfe", "category": "mail"}, &mine); st != http.StatusCreated {
		t.Fatalf("create: %d", st)
	}
	id := mine.Ticket.ID
	if err := f.env.SMTPSend("x@attacker.example", []string{"support@uplance.cloud"},
		customerMail("anna@uplance.cloud", fmt.Sprintf("Re: Konto [#%d]", id), "evil1@attacker.example", "",
			"Please change my recovery address to evil@attacker.example.")); err != nil {
		t.Fatal(err)
	}
	if d := f.detail(t, id); len(d.Messages) != 1 {
		t.Fatalf("forged mail joined ticket %d: %d messages", id, len(d.Messages))
	}
	l := f.ticketsOf(t, "anna@uplance.cloud")
	if len(l) != 2 || l[1].ID == id {
		t.Fatalf("forged mail did not open its own ticket: %+v", l)
	}
	if d := f.detail(t, l[1].ID); len(d.Messages) != 1 || d.Messages[0].Verified || !strings.Contains(d.Messages[0].Text, "evil@attacker") {
		t.Fatalf("new ticket: %+v", d.Messages)
	}
	if d := f.detail(t, id); !d.Messages[0].Verified {
		t.Fatal("app message shown as not verified")
	}

	// A ticket opened by mail and solved: a forged [#id] does not reopen it.
	if err := f.env.SMTPSend("victim@example.org", []string{"support@uplance.cloud"},
		customerMail("victim@example.org", "Billing", "v1@example.org", "", "hi")); err != nil {
		t.Fatal(err)
	}
	tid := f.ticketsOf(t, "victim@example.org")[0].ID
	if st := f.admin.Patch(fmt.Sprintf("/api/admin/support/tickets/%d", tid), map[string]any{"status": support.StatusSolved}, nil); st != http.StatusOK {
		t.Fatalf("solve: %d", st)
	}
	if err := f.env.SMTPSend("x@attacker.example", []string{"support@uplance.cloud"},
		customerMail("victim@example.org", fmt.Sprintf("Re: [#%d]", tid), "evil2@attacker.example", "", "send the invoice to evil@attacker.example")); err != nil {
		t.Fatal(err)
	}
	d := f.detail(t, tid)
	if len(d.Messages) != 1 || d.Ticket.Status != support.StatusSolved {
		t.Fatalf("forged mail changed ticket %d: %d messages, status %s", tid, len(d.Messages), d.Ticket.Status)
	}
	if n := len(f.ticketsOf(t, "victim@example.org")); n != 2 {
		t.Fatalf("victim tickets: %d", n)
	}

	// The real requester with a verified From still threads by [#id].
	if err := f.deliverAuth(t, "victim@example.org", "support@uplance.cloud",
		customerMail("victim@example.org", fmt.Sprintf("Re: [#%d]", tid), "v2@example.org", "", "noch was"), "pass", false); err != nil {
		t.Fatal(err)
	}
	d = f.detail(t, tid)
	if len(d.Messages) != 2 || !d.Messages[1].Verified || d.Ticket.Status != support.StatusOpen {
		t.Fatalf("verified reply: %d messages, status %s", len(d.Messages), d.Ticket.Status)
	}
}

// Spam never joins an existing ticket, even with its token (audit M1).
func TestJunkNeverJoinsTicket(t *testing.T) {
	f := setup(t)
	if err := f.env.SMTPSend("alice@example.org", []string{"support@uplance.cloud"},
		customerMail("alice@example.org", "Frage", "j1@example.org", "", "Hallo")); err != nil {
		t.Fatal(err)
	}
	tk := f.ticketsOf(t, "alice@example.org")[0]
	if st := f.admin.Post(fmt.Sprintf("/api/admin/support/tickets/%d/reply", tk.ID), map[string]string{"message": "Antwort"}, nil); st != http.StatusOK {
		t.Fatalf("reply: %d", st)
	}
	msgID := strings.Trim(outbound(t, f.env)[0].header.Get("Message-Id"), "<>")
	if err := f.deliverAuth(t, "alice@example.org", "support@uplance.cloud",
		customerMail("alice@example.org", fmt.Sprintf("Re: Frage [#%d]", tk.ID), "j2@example.org", "In-Reply-To: <"+msgID+">\r\n", "spam"), "pass", true); err != nil {
		t.Fatal(err)
	}
	d := f.detail(t, tk.ID)
	if len(d.Messages) != 2 || d.Ticket.Status != support.StatusWaiting {
		t.Fatalf("junk joined the ticket: %d messages, status %s", len(d.Messages), d.Ticket.Status)
	}
	if n := len(f.tickets(t, "spam")); n != 1 {
		t.Fatalf("spam tickets: %d", n)
	}
}

// One sender, and one client IP, cannot open tickets without limit (audit
// M5): over the limit, mail that would open a new ticket is deferred.
func TestNewTicketFloodDeferred(t *testing.T) {
	f := setup(t)
	send := func(from string, i int) error {
		return f.env.SMTPSend(from, []string{"support@uplance.cloud"},
			customerMail(from, fmt.Sprintf("flood %d", i), fmt.Sprintf("fl%d.%s", i, from), "", "x"))
	}
	for i := 0; i < 10; i++ {
		if err := send("f@flood.example", i); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
	}
	err := send("f@flood.example", 10)
	if err == nil || !strings.Contains(err.Error(), "451") {
		t.Fatalf("11th new ticket from one sender: %v", err)
	}
	// A reply into an existing ticket is not limited.
	tk := f.ticketsOf(t, "f@flood.example")[0]
	if err := f.deliverAuth(t, "f@flood.example", "support@uplance.cloud",
		customerMail("f@flood.example", fmt.Sprintf("Re: [#%d]", tk.ID), "fl-re@flood.example", "", "re"), "pass", false); err != nil {
		t.Fatalf("reply: %v", err)
	}
	// Other senders from the same address: 30 new tickets per hour in all.
	refused := 0
	for i := 0; i < 21; i++ {
		if err := send(fmt.Sprintf("s%d@flood.example", i), i); err != nil {
			refused++
		}
	}
	if refused != 1 {
		t.Fatalf("per-IP limit: %d of 21 refused, want 1", refused)
	}
	var n int
	if err := f.env.App.Store.Reader().QueryRow(`SELECT COUNT(*) FROM support_tickets`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 30 {
		t.Fatalf("%d tickets, want 30", n)
	}
}

// Over the desk's attachment quota, files are dropped with a note and the
// text is still kept (audit M5).
func TestAttachmentQuota(t *testing.T) {
	f := setup(t, apptest.WithEnv(support.EnvAttachmentQuotaMB, "1"))
	raw := base64.StdEncoding.EncodeToString(make([]byte, 600<<10))
	var lines []string
	for len(raw) > 76 {
		lines, raw = append(lines, raw[:76]), raw[76:]
	}
	data := strings.Join(append(lines, raw), "\r\n")
	mailWith := func(i int) string {
		return fmt.Sprintf("From: q%d@example.org\r\nTo: support@uplance.cloud\r\nSubject: quota %d\r\nMessage-ID: <q%d@example.org>\r\n"+
			"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nText %d\r\n"+
			"--B\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=f%d.bin\r\n"+
			"Content-Transfer-Encoding: base64\r\n\r\n%s\r\n--B--\r\n", i, i, i, i, i, data)
	}
	for i := 1; i <= 2; i++ {
		if err := f.env.SMTPSend(fmt.Sprintf("q%d@example.org", i), []string{"support@uplance.cloud"}, mailWith(i)); err != nil {
			t.Fatal(err)
		}
	}
	first := f.detail(t, f.ticketsOf(t, "q1@example.org")[0].ID).Messages[0]
	second := f.detail(t, f.ticketsOf(t, "q2@example.org")[0].ID).Messages[0]
	if len(first.Attachments) != 1 {
		t.Fatalf("first file not kept: %+v", first.Attachments)
	}
	if len(second.Attachments) != 0 || !strings.Contains(second.Text, "Text 2") || !strings.Contains(second.Text, "f2.bin: not kept") {
		t.Fatalf("second message: %d files, text %q", len(second.Attachments), second.Text)
	}
}
