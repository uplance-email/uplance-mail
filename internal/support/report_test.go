package support_test

import (
	"fmt"
	"io"
	"mime/quotedprintable"
	"net/http"
	"strings"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/store"
	"uplancemail/internal/support"
)

type reportResp struct {
	ID      int64 `json:"id"`
	Receipt bool  `json:"receipt"`
}

func validReport(extra map[string]any) map[string]any {
	r := map[string]any{"category": "fraud_phishing", "explanation": "Die Mail gibt sich als Bank aus und fragt nach der PIN.",
		"senderAddress": "phish@uplance.cloud", "dateTime": "2026-11-27 09:00", "name": "Nora Notifier",
		"email": "nora@example.org", "goodFaith": true, "lang": "de"}
	for k, v := range extra {
		r[k] = v
	}
	return r
}

func plainBody(t *testing.T, q queued) string {
	t.Helper()
	b, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(q.body)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A notice (DSA Art. 16) becomes a high-priority illegal_content ticket that
// leads the open list, and the notifier gets a receipt that threads into it.
func TestReportCreatesTicket(t *testing.T) {
	f := setup(t)
	var rep reportResp
	if st := f.anon.Post("/api/support/report", validReport(map[string]any{"lang": "en"}), &rep); st != http.StatusCreated || !rep.Receipt {
		t.Fatalf("report: %d %+v", st, rep)
	}
	// Two ordinary tickets, both newer than the notice.
	for i := 0; i < 2; i++ {
		if st := f.user.Post("/api/support/tickets", map[string]string{"subject": fmt.Sprint("Frage ", i), "message": "Hallo"}, nil); st != http.StatusCreated {
			t.Fatalf("ticket: %d", st)
		}
	}
	open := f.tickets(t, "open")
	if len(open) != 3 || open[0].ID != rep.ID || open[0].Priority != support.PriorityHigh || open[0].Category != support.CategoryIllegal ||
		open[0].RequesterEmail != "nora@example.org" || !strings.Contains(open[0].Subject, "Fraud or phishing") {
		t.Fatalf("open list: %+v", open)
	}
	// Paging the open list keeps the priority order.
	var seen []int64
	cursor := ""
	for {
		var page struct {
			Items      []support.TicketDTO `json:"items"`
			NextCursor *string             `json:"nextCursor"`
		}
		if st := f.admin.Get("/api/admin/support/tickets?filter=open&limit=1&cursor="+cursor, &page); st != http.StatusOK {
			t.Fatalf("page: %d", st)
		}
		for _, x := range page.Items {
			seen = append(seen, x.ID)
		}
		if page.NextCursor == nil {
			break
		}
		cursor = *page.NextCursor
	}
	if len(seen) != 3 || seen[0] != open[0].ID || seen[1] != open[1].ID || seen[2] != open[2].ID {
		t.Fatalf("paged %v, listed %+v", seen, open)
	}
	d := f.detail(t, rep.ID)
	body := d.Messages[0].Text
	for _, want := range []string{"fraud_phishing", "phish@uplance.cloud", "nach der PIN", "Nora Notifier", "gutem Glauben"} {
		if !strings.Contains(body, want) {
			t.Errorf("ticket body lacks %q:\n%s", want, body)
		}
	}
	if len(d.Messages) != 2 || d.Messages[1].Kind != support.KindStaff {
		t.Fatalf("receipt not recorded: %+v", d.Messages)
	}

	q := outbound(t, f.env)
	if len(q) != 1 {
		t.Fatalf("queued: %d", len(q))
	}
	r := q[0]
	text := plainBody(t, r)
	if r.header.Get("To") != "<nora@example.org>" || !strings.HasPrefix(r.mailFrom, fmt.Sprintf("support+%d-", rep.ID)) ||
		!strings.Contains(r.header.Get("Subject"), fmt.Sprintf("[#%d]", rep.ID)) ||
		!strings.Contains(text, fmt.Sprintf("reference number is #%d", rep.ID)) || !strings.Contains(text, "Fraud or phishing") ||
		!strings.Contains(text, "do not use automated decision-making") {
		t.Fatalf("receipt: %+v\n%s", r.header, text)
	}
	// The notifier answers the receipt: it joins the ticket.
	msgID := strings.Trim(r.header.Get("Message-Id"), "<>")
	if err := f.deliverAuth(t, "nora@example.org", "support@uplance.cloud",
		customerMail("nora@example.org", "Re: notice", "re1@example.org", "In-Reply-To: <"+msgID+">\r\n", "More details."), "none", false); err != nil {
		t.Fatal(err)
	}
	if d := f.detail(t, rep.ID); len(d.Messages) != 3 || strings.TrimSpace(d.Messages[2].Text) != "More details." {
		t.Fatalf("reply did not thread: %+v", d.Messages)
	}
}

// What Art. 16(2) asks for is enforced; a CSAM notice may be anonymous; the
// form is rate-limited per client.
func TestReportValidation(t *testing.T) {
	f := setup(t)
	bad := func(body map[string]any, field string) {
		t.Helper()
		var e apptest.APIError
		if st := f.anon.Do(http.MethodPost, "/api/support/report", body, nil, &e); st != http.StatusUnprocessableEntity || e.Error.Fields[field] == "" {
			t.Errorf("want %s refused: %d %+v", field, st, e.Error.Fields)
		}
	}
	bad(validReport(map[string]any{"email": ""}), "email")
	bad(validReport(map[string]any{"name": ""}), "name")
	bad(validReport(map[string]any{"email": "not an address"}), "email")
	bad(validReport(map[string]any{"email": "support@uplance.cloud"}), "email")
	bad(validReport(map[string]any{"goodFaith": false}), "goodFaith")
	bad(validReport(map[string]any{"explanation": " "}), "explanation")
	bad(validReport(map[string]any{"category": "nope"}), "category")
	bad(validReport(map[string]any{"senderAddress": "", "dateTime": ""}), "location")

	var rep reportResp
	if st := f.anon.Post("/api/support/report", validReport(map[string]any{"category": "csam", "name": "", "email": ""}), &rep); st != http.StatusCreated || rep.Receipt {
		t.Fatalf("anonymous csam: %d %+v", st, rep)
	}
	if q := outbound(t, f.env); len(q) != 0 {
		t.Fatalf("mail for an anonymous notice: %d", len(q))
	}
	if d := f.detail(t, rep.ID); d.Ticket.RequesterEmail != "" || d.Ticket.Priority != support.PriorityHigh {
		t.Fatalf("anonymous ticket: %+v", d.Ticket)
	}
	// The desk cannot answer it, and says so.
	if st := f.admin.Post(fmt.Sprintf("/api/admin/support/tickets/%d/reply", rep.ID), map[string]string{"message": "x"}, nil); st != http.StatusConflict {
		t.Fatalf("reply to an anonymous notice: %d", st)
	}
	last := 0
	for i := 0; i < 5; i++ {
		last = f.anon.Post("/api/support/report", validReport(nil), nil)
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("sixth notice from one client: %d", last)
	}
}

// The decision notice (Art. 16(5)) goes out from the ticket, threaded, for
// notices only, and only from the desk.
func TestReportDecision(t *testing.T) {
	f := setup(t)
	var rep reportResp
	if st := f.anon.Post("/api/support/report", validReport(nil), &rep); st != http.StatusCreated {
		t.Fatalf("report: %d", st)
	}
	var mine struct {
		Ticket support.MyTicketDTO `json:"ticket"`
	}
	f.user.Post("/api/support/tickets", map[string]string{"subject": "Hilfe", "message": "Bitte helfen."}, &mine)
	var anonRep reportResp
	f.anon.Post("/api/support/report", validReport(map[string]any{"category": "csam", "name": "", "email": ""}), &anonRep)

	dec := map[string]any{"decision": "action_taken", "text": "Das Konto wurde gesperrt.", "automated": false}
	path := func(id int64) string { return fmt.Sprintf("/api/admin/support/tickets/%d/decision", id) }
	if st := f.anon.Post(path(rep.ID), dec, nil); st != http.StatusUnauthorized {
		t.Errorf("anon: %d", st)
	}
	if st := f.other.Post(path(rep.ID), dec, nil); st != http.StatusForbidden {
		t.Errorf("user: %d", st)
	}
	if st := f.admin.Post(path(mine.Ticket.ID), dec, nil); st != http.StatusConflict {
		t.Errorf("ordinary ticket: %d", st)
	}
	if st := f.admin.Post(path(anonRep.ID), dec, nil); st != http.StatusConflict {
		t.Errorf("anonymous notice: %d", st)
	}
	if st := f.admin.Post(path(rep.ID), map[string]any{"decision": "maybe", "text": "x"}, nil); st != http.StatusUnprocessableEntity {
		t.Errorf("bad decision: %d", st)
	}
	if st := f.admin.Post(path(rep.ID), map[string]any{"decision": "no_action", "text": " "}, nil); st != http.StatusUnprocessableEntity {
		t.Errorf("no reasons: %d", st)
	}

	// Support staff may send it, like any desk reply.
	setRole(t, f, "ben@uplance.cloud", store.RoleSupport)
	var d support.TicketDetail
	if st := f.other.Post(path(rep.ID), dec, &d); st != http.StatusOK {
		t.Fatalf("decision: %d", st)
	}
	if d.Ticket.Status != support.StatusSolved || d.Messages[len(d.Messages)-1].Kind != support.KindStaff {
		t.Fatalf("after decision: %+v", d.Ticket)
	}
	q := outbound(t, f.env)
	if len(q) != 2 {
		t.Fatalf("queued: %d", len(q))
	}
	receiptID := q[0].header.Get("Message-Id")
	text := plainBody(t, q[1])
	for _, want := range []string{"Entscheidung: Wir haben Maßnahmen", "Das Konto wurde gesperrt.", "keine automatisierten Mittel",
		"außergerichtliche Streitbeilegung bieten wir nicht an", fmt.Sprintf("Meldung #%d", rep.ID), "Betrug oder Phishing"} {
		if !strings.Contains(text, want) {
			t.Errorf("decision mail lacks %q:\n%s", want, text)
		}
	}
	if q[1].header.Get("To") != "<nora@example.org>" || !strings.Contains(q[1].header.Get("References"), receiptID) {
		t.Fatalf("decision mail headers: %+v", q[1].header)
	}
	var n int
	var detail string
	if err := f.env.App.Store.Reader().QueryRow(`SELECT COUNT(*), COALESCE(MAX(detail), '') FROM audit_log WHERE action = 'support.report_decision'`).Scan(&n, &detail); err != nil || n != 1 {
		t.Fatalf("audit: %d %v", n, err)
	}
	if strings.Contains(detail, "nora@") {
		t.Fatalf("audit names the notifier: %s", detail)
	}
}
