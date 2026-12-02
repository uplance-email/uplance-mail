package webmail_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/webmail"
)

// TestInternationalSender: mail from an internationalized address (RFC
// 6531/6532) shows as sent in the list and the reader. A reply to it can be
// drafted, but sending it is refused with a message that says why (no
// SMTPUTF8 on the way out yet); an IDN domain with an ASCII local part is
// sent, as A-labels in the header.
func TestInternationalSender(t *testing.T) {
	f := setup(t)
	msg := "From: Jörg Müller <jörg@bücher.example>\r\nTo: alice@example.test\r\nCc: Anna <anna@bücher.example>\r\n" +
		"Subject: Grüße aus Köln\r\nDate: Fri, 27 Nov 2026 10:00:00 +0000\r\nMessage-ID: <eai@remote.test>\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\nGrüezi Alice.\r\n"
	if err := f.env.SMTPSendUTF8("jörg@bücher.example", []string{"alice@example.test"}, msg); err != nil {
		t.Fatal(err)
	}
	items := f.list("inbox")
	if len(items) != 1 || items[0].Subject != "Grüße aus Köln" || len(items[0].From) != 1 ||
		items[0].From[0].Email != "jörg@bücher.example" || items[0].From[0].Name != "Jörg Müller" {
		t.Fatalf("list: %+v", items)
	}
	var d webmail.MessageDetailDTO
	if st := f.c.Get(fmt.Sprintf("/api/messages/%d", items[0].ID), &d); st != 200 {
		t.Fatalf("detail: %d", st)
	}
	if len(d.Cc) != 1 || d.Cc[0].Email != "anna@bücher.example" || !strings.Contains(d.Text, "Grüezi Alice.") || d.MessageID != "eai@remote.test" {
		t.Fatalf("detail: %+v", d)
	}

	reply := map[string]any{
		"to":      []map[string]string{{"email": "jörg@bücher.example", "name": "Jörg Müller"}},
		"cc":      []map[string]string{{"email": "anna@bücher.example", "name": "Anna"}},
		"subject": "Re: Grüße aus Köln", "text": "Danke!", "replyToId": d.ID,
		"inReplyTo": d.MessageID, "references": []string{d.MessageID},
	}
	var draft webmail.MessageDTO
	if st := f.c.Post("/api/drafts", reply, &draft); st != 200 || len(draft.To) != 1 || draft.To[0].Email != "jörg@bücher.example" {
		t.Fatalf("draft of the reply: %d %+v", st, draft)
	}
	var apiErr apptest.APIError
	if st := f.c.Do(http.MethodPost, "/api/send", reply, nil, &apiErr); st != http.StatusUnprocessableEntity ||
		!strings.Contains(apiErr.Error.Fields["to"], "international addresses") || !strings.Contains(apiErr.Error.Fields["to"], "jörg@bücher.example") {
		t.Fatalf("send to an international address: %d %+v", st, apiErr)
	}
	if len(f.out.subs) != 0 {
		t.Fatalf("submitted: %+v", f.out.subs)
	}

	// Reply-all without the international address: the IDN domain goes out
	// as A-labels, in the envelope and in the header.
	reply["to"] = []map[string]string{{"email": "anna@bücher.example", "name": "Anna"}}
	delete(reply, "cc")
	var res webmail.SendResultDTO
	if st := f.c.Post("/api/send", reply, &res); st != 200 || res.SentID == 0 {
		t.Fatalf("send to an IDN domain: %d %+v", st, res)
	}
	if len(f.out.subs) != 1 || len(f.out.subs[0].Rcpts) != 1 || f.out.subs[0].Rcpts[0] != "anna@xn--bcher-kva.example" {
		t.Fatalf("submission: %+v", f.out.subs)
	}
	raw := f.out.raw[0]
	head, _, _ := strings.Cut(raw, "\r\n\r\n")
	if !strings.Contains(head, "\r\nTo: \"Anna\" <anna@xn--bcher-kva.example>\r\n") {
		t.Errorf("To header:\n%s", head)
	}
	for i := 0; i < len(head); i++ {
		if head[i] >= 0x80 {
			t.Fatalf("8-bit header sent without SMTPUTF8:\n%s", head)
		}
	}
}
