package outbound

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	_ "uplancemail/internal/logs"
)

// A held message's recipients never reach the delivery log (list, detail,
// address search) before it is released: moderators read the log without
// the sender's consent or an audit entry (docs/TEAM.md, held mail).
func TestHeldRecipientsNotInDeliveryLog(t *testing.T) {
	h := setup(t, nil)
	h.env.Admin("root@example.test", pw)
	h.spamSet(func(s *SpamSettings) { s.BlockLimit = 0 })
	const rcpt = "secret.person@remote.test"
	rec, err := h.userSubmit("alice@example.test", []string{rcpt}, holdMsg("alice@example.test"))
	if err != nil || h.hold(rec.ID) != "held" {
		t.Fatalf("submit: %v, hold %q", err, h.hold(rec.ID))
	}
	admin := h.env.Login("root@example.test", pw)
	type row struct {
		ID    int64    `json:"id"`
		Event string   `json:"event"`
		Rcpts []string `json:"rcpts"`
	}
	var list struct{ Items []row }
	var raw json.RawMessage
	byQueue := fmt.Sprintf("/api/admin/logs/delivery?direction=out&queue=%d", rec.ID)
	waitFor(t, "queued row", func() bool {
		admin.Get(byQueue, &list)
		return len(list.Items) == 1
	})
	admin.Get(byQueue, &raw)
	if strings.Contains(string(raw), "secret.person") || len(list.Items[0].Rcpts) != 1 || list.Items[0].Rcpts[0] != "…@remote.test" {
		t.Fatalf("held list shows the recipient: %s", raw)
	}
	admin.Get(fmt.Sprintf("/api/admin/logs/delivery/%d", list.Items[0].ID), &raw)
	if strings.Contains(string(raw), "secret.person") {
		t.Fatalf("held detail shows the recipient: %s", raw)
	}
	var found struct{ Items []row }
	admin.Get("/api/admin/logs/delivery?address="+rcpt, &found)
	if len(found.Items) != 0 {
		t.Fatalf("address search finds held mail: %+v", found.Items)
	}
	if n := h.count(`SELECT count(*) FROM logs_delivery_addrs WHERE addr LIKE 'secret.person%'`); n != 0 {
		t.Fatalf("held recipient indexed: %d", n)
	}

	// Approved and delivered: normal logging, the queued row included.
	if s := admin.Post(fmt.Sprintf("/api/admin/outbound/spam/held/%d/approve", rec.ID), nil, nil); s != 204 {
		t.Fatalf("approve: %d", s)
	}
	waitFor(t, "queued row unmasked", func() bool {
		admin.Get("/api/admin/logs/delivery?address="+rcpt, &found)
		for _, r := range found.Items {
			if r.Event == "queued" && len(r.Rcpts) == 1 && r.Rcpts[0] == rcpt {
				return true
			}
		}
		return false
	})
}

// A scan reason that names something from the message (the domain a
// block-listed link points to) shows only its category to moderators;
// the full reason comes with the content, after the sender's consent.
func TestHeldReasonsWithoutContent(t *testing.T) {
	h := setup(t, nil)
	h.env.Admin("root@example.test", pw)
	h.spamSet(func(s *SpamSettings) { s.BlockLimit = 0 })
	h.q.spam.setResolver(&blDNS{hosts: map[string][]string{"bad.example.dbl.spamhaus.org.": {"127.0.1.2"}}})
	raw := htmlMsg("Alice", "alice@example.test", "x@remote.test", "links", `<p>See <a href="https://www.bad.example/x">this</a>.</p>`)
	rec, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, raw)
	if err != nil || h.hold(rec.ID) != "held" {
		t.Fatalf("submit: %v, hold %q", err, h.hold(rec.ID))
	}
	admin := h.env.Login("root@example.test", pw)
	for _, path := range []string{"/api/admin/outbound/spam/held", fmt.Sprintf("/api/admin/outbound/spam/held/%d", rec.ID),
		"/api/admin/outbound/spam/log?verdict=hold"} {
		var raw json.RawMessage
		if s := admin.Get(path, &raw); s != 200 {
			t.Fatalf("%s: %d", path, s)
		}
		if strings.Contains(string(raw), "bad.example") || !strings.Contains(string(raw), `"uribl=dbl.spamhaus.org"`) {
			t.Errorf("%s: %s", path, raw)
		}
	}
	if n := h.count(`SELECT count(*) FROM audit_log WHERE detail LIKE '%bad.example%'`); n != 0 {
		t.Errorf("audit log names the linked domain")
	}
	if s := h.env.Login("alice@example.test", pw).Post(fmt.Sprintf("/api/outbound/held/%d/consent", rec.ID), nil, nil); s != 204 {
		t.Fatalf("consent: %d", s)
	}
	var content HeldContentDTO
	if s := admin.Get(fmt.Sprintf("/api/admin/outbound/spam/held/%d/content", rec.ID), &content); s != 200 {
		t.Fatalf("content: %d", s)
	}
	full := false
	for _, r := range content.Reasons {
		full = full || r.Reason == "uribl=dbl.spamhaus.org:bad.example"
	}
	if !full {
		t.Errorf("content reasons: %+v", content.Reasons)
	}
}
