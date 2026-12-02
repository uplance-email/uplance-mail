package webmail_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"uplancemail/internal/webmail"
)

// TestDeliveredToInDTO: the message list and the reading pane carry the
// envelope recipient (docs/ARCHITECTURE.md 5b), so a reply to mail on a
// hide-my-email alias goes out from the alias even when the sender's To and
// Cc name the account address. Mail without an envelope has none.
func TestDeliveredToInDTO(t *testing.T) {
	f := setupAlias(t)
	tagged := strings.Replace(f.alias, "@", "+Shop@", 1)
	msg := "From: Mallory <mallory@remote.test>\r\nTo: alice@example.test, bob2@example.test\r\nCc: alice@example.test\r\n" +
		"Subject: probe\r\nMessage-ID: <probe-dto@remote.test>\r\n\r\nhello\r\n"
	if err := f.env.SMTPSend("mallory@remote.test", []string{strings.ToUpper(tagged)}, msg); err != nil {
		t.Fatal(err)
	}
	inbox := f.list("inbox")
	if len(inbox) != 1 || inbox[0].DeliveredTo != f.alias {
		t.Fatalf("inbox = %+v, want deliveredTo %q", inbox, f.alias)
	}
	var d webmail.MessageDetailDTO
	if st := f.c.Get(fmt.Sprintf("/api/messages/%d", inbox[0].ID), &d); st != 200 || d.DeliveredTo != f.alias {
		t.Fatalf("detail: HTTP %d, deliveredTo %q", st, d.DeliveredTo)
	}

	// A draft has no envelope.
	var saved webmail.MessageDTO
	if st := f.c.Post("/api/drafts", map[string]any{"to": []map[string]string{{"email": "bob@remote.test"}}, "subject": "d", "text": "x"}, &saved); st/100 != 2 {
		t.Fatalf("save draft: HTTP %d", st)
	}
	if saved.DeliveredTo != "" {
		t.Fatalf("draft deliveredTo = %q", saved.DeliveredTo)
	}
}

// TestDeliveredToAliasState: the DTO says when the delivered-to address is
// (or was) a hide-my-email alias of the user, and whether it is still on.
// A disabled or deleted alias is no identity any more: compose must not
// answer from the account address instead without warning.
func TestDeliveredToAliasState(t *testing.T) {
	f := setupAlias(t)
	send := func(rcpt, id string) {
		t.Helper()
		msg := "From: Mallory <mallory@remote.test>\r\nTo: " + rcpt + "\r\nSubject: " + id + "\r\nMessage-ID: <" + id + "@remote.test>\r\n\r\nhello\r\n"
		if err := f.env.SMTPSend("mallory@remote.test", []string{rcpt}, msg); err != nil {
			t.Fatal(err)
		}
	}
	send(f.alias, "to-alias")
	send("alice@example.test", "to-account")
	state := func(want map[string]string) {
		t.Helper()
		got := map[string]string{}
		for _, m := range f.list("inbox") {
			if m.DeliveredToAlias != (m.DeliveredToAliasState != "") {
				t.Fatalf("%s: deliveredToAlias %v, state %q", m.Subject, m.DeliveredToAlias, m.DeliveredToAliasState)
			}
			got[m.Subject] = m.DeliveredToAliasState
			var d webmail.MessageDetailDTO
			if st := f.c.Get(fmt.Sprintf("/api/messages/%d", m.ID), &d); st != 200 || d.DeliveredToAliasState != m.DeliveredToAliasState ||
				d.DeliveredToAlias != m.DeliveredToAlias {
				t.Fatalf("detail of %s: HTTP %d, %v %q", m.Subject, st, d.DeliveredToAlias, d.DeliveredToAliasState)
			}
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("alias states = %v, want %v", got, want)
		}
	}
	state(map[string]string{"to-alias": "active", "to-account": ""})

	var list struct {
		Items []struct {
			ID    int64  `json:"id"`
			Email string `json:"email"`
		} `json:"items"`
	}
	if st := f.c.Get("/api/aliases", &list); st != 200 || len(list.Items) != 1 || list.Items[0].Email != f.alias {
		t.Fatalf("aliases: HTTP %d %+v", st, list)
	}
	path := fmt.Sprintf("/api/aliases/%d", list.Items[0].ID)
	if st := f.c.Do(http.MethodPatch, path, map[string]any{"enabled": false}, nil, nil); st/100 != 2 {
		t.Fatalf("disable: HTTP %d", st)
	}
	state(map[string]string{"to-alias": "disabled", "to-account": ""})
	if st := f.c.Delete(path); st/100 != 2 {
		t.Fatalf("delete: HTTP %d", st)
	}
	state(map[string]string{"to-alias": "deleted", "to-account": ""})
}
