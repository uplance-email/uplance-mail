package support_test

import (
	"fmt"
	"net/http"
	"net/mail"
	"testing"

	"uplancemail/internal/support"
)

// The requester is the From; a Reply-To only says where answers go, and only
// when the From is verified. Unverified mail ignores it.
func TestReplyToKeepsRequester(t *testing.T) {
	f := setup(t)
	// Verified sender with a Reply-To.
	if err := f.deliverAuth(t, "alice@example.org", "support@uplance.cloud",
		customerMail("alice@example.org", "Frage", "r1@example.org", "Reply-To: Desk <desk@example.org>\r\n", "Hallo"), "pass", false); err != nil {
		t.Fatal(err)
	}
	// Unverified sender with a Reply-To naming someone else.
	if err := f.deliverAuth(t, "mallory@example.net", "support@uplance.cloud",
		customerMail("mallory@example.net", "Andere Frage", "r2@example.net", "Reply-To: <victim@example.org>\r\n", "Hallo"), "fail", false); err != nil {
		t.Fatal(err)
	}
	byReq := map[string]support.TicketDTO{}
	for _, tk := range f.tickets(t, "open") {
		byReq[tk.RequesterEmail] = tk
	}
	alice, ok := byReq["alice@example.org"]
	if !ok || alice.ReplyTo != "desk@example.org" {
		t.Fatalf("verified sender: %+v (tickets %+v)", alice, byReq)
	}
	mal, ok := byReq["mallory@example.net"]
	if !ok || mal.ReplyTo != "" {
		t.Fatalf("unverified sender: %+v (tickets %+v)", mal, byReq)
	}
	if _, ok := byReq["victim@example.org"]; ok {
		t.Fatal("an unverified Reply-To became the requester")
	}

	// Answers: to the verified Reply-To; to the From otherwise. The From
	// name is the support.from_name setting.
	if st := f.admin.Put("/api/admin/support/settings", map[string]any{"fromName": "Uplance Hilfe"}, nil); st != http.StatusOK {
		t.Fatalf("settings: %d", st)
	}
	var s support.SettingsDTO
	if f.admin.Get("/api/admin/support/settings", &s); s.FromName != "Uplance Hilfe" || len(s.Effective) == 0 {
		t.Fatalf("settings after fromName only: %+v", s)
	}
	for _, id := range []int64{alice.ID, mal.ID} {
		if st := f.admin.Post(fmt.Sprintf("/api/admin/support/tickets/%d/reply", id), map[string]string{"message": "Antwort"}, nil); st != http.StatusOK {
			t.Fatalf("reply %d: %d", id, st)
		}
	}
	q := outbound(t, f.env)
	if len(q) != 2 {
		t.Fatalf("queued: %d", len(q))
	}
	if to := q[0].header.Get("To"); to != "<desk@example.org>" {
		t.Errorf("reply to the verified sender went to %s", to)
	}
	if to := q[1].header.Get("To"); to != "<mallory@example.net>" {
		t.Errorf("reply to the unverified sender went to %s", to)
	}
	from, _ := mail.ParseAddress(q[0].header.Get("From"))
	if from == nil || from.Name != "Uplance Hilfe" {
		t.Errorf("From: %v", from)
	}

	// Empty = the default name again; a multi-line one is refused.
	if st := f.admin.Put("/api/admin/support/settings", map[string]any{"fromName": "a\nb"}, nil); st != http.StatusUnprocessableEntity {
		t.Errorf("multi-line name: %d", st)
	}
	if f.admin.Put("/api/admin/support/settings", map[string]any{"fromName": ""}, &s); s.FromName != support.DefaultFromName {
		t.Errorf("default name: %q", s.FromName)
	}
}

// Spam tickets: no notice to the team's channels, kept out of the normal
// lists, visible under the spam filter, and staff can release one.
func TestSpamTicketRelease(t *testing.T) {
	f := setup(t)
	if err := f.deliverAuth(t, "bulk@example.net", "support@uplance.cloud",
		customerMail("bulk@example.net", "WIN", "s1@example.net", "", "cheap pills"), "none", true); err != nil {
		t.Fatal(err)
	}
	var l listResp
	if f.admin.Get("/api/admin/support/tickets?filter=all", &l); len(l.Items) != 0 || l.Counts["spam"] != 1 || l.Counts["unread"] != 0 {
		t.Fatalf("spam in the lists: %+v %v", l.Items, l.Counts)
	}
	sp := f.tickets(t, "spam")
	if len(sp) != 1 {
		t.Fatalf("spam filter: %+v", sp)
	}
	if st := f.admin.Patch(fmt.Sprintf("/api/admin/support/tickets/%d", sp[0].ID), map[string]any{"status": support.StatusOpen}, nil); st != http.StatusOK {
		t.Fatalf("release: %d", st)
	}
	if l := f.tickets(t, "open"); len(l) != 1 || l[0].ID != sp[0].ID {
		t.Fatalf("released ticket not open: %+v", l)
	}
	if l := f.tickets(t, "spam"); len(l) != 0 {
		t.Fatalf("still spam: %+v", l)
	}
}
