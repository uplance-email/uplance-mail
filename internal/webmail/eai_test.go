package webmail_test

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/webmail"
)

// TestInternationalSender: mail from an internationalized address (RFC
// 6531/6532) shows as sent in the list and the reader. A reply to it is
// drafted and sent: the address stays raw UTF-8 in the header (RFC 6532,
// never an encoded-word), its domain as A-labels, as in the envelope. An
// IDN domain with an ASCII local part keeps the header ASCII.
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
	var res webmail.SendResultDTO
	if st := f.c.Post("/api/send", reply, &res); st != 200 || res.SentID == 0 {
		t.Fatalf("send to an international address: %d %+v", st, res)
	}
	if len(f.out.subs) != 1 || !slices.Equal(f.out.subs[0].Rcpts, []string{"jörg@xn--bcher-kva.example", "anna@xn--bcher-kva.example"}) {
		t.Fatalf("submission: %+v", f.out.subs)
	}
	head, _, _ := strings.Cut(f.out.raw[0], "\r\n\r\n")
	if !strings.Contains(head, "\r\nTo: =?utf-8?q?J=C3=B6rg_M=C3=BCller?= <jörg@xn--bcher-kva.example>\r\n") ||
		!strings.Contains(head, "\r\nCc: \"Anna\" <anna@xn--bcher-kva.example>\r\n") {
		t.Errorf("To/Cc header:\n%s", head)
	}
	// The sent copy reads back with the same address.
	var sent webmail.MessageDetailDTO
	if st := f.c.Get(fmt.Sprintf("/api/messages/%d", res.SentID), &sent); st != 200 || len(sent.To) != 1 ||
		sent.To[0].Email != "jörg@xn--bcher-kva.example" || sent.To[0].Name != "Jörg Müller" {
		t.Errorf("sent copy: %d %+v", st, sent.To)
	}

	// Reply-all without the international address: the IDN domain goes out
	// as A-labels, in the envelope and in the header, which stays ASCII.
	reply["to"] = []map[string]string{{"email": "anna@bücher.example", "name": "Anna"}}
	delete(reply, "cc")
	if st := f.c.Post("/api/send", reply, &res); st != 200 || res.SentID == 0 {
		t.Fatalf("send to an IDN domain: %d %+v", st, res)
	}
	if len(f.out.subs) != 2 || len(f.out.subs[1].Rcpts) != 1 || f.out.subs[1].Rcpts[0] != "anna@xn--bcher-kva.example" {
		t.Fatalf("submission: %+v", f.out.subs)
	}
	head, _, _ = strings.Cut(f.out.raw[1], "\r\n\r\n")
	if !strings.Contains(head, "\r\nTo: \"Anna\" <anna@xn--bcher-kva.example>\r\n") {
		t.Errorf("To header:\n%s", head)
	}
	for i := 0; i < len(head); i++ {
		if head[i] >= 0x80 {
			t.Fatalf("8-bit header for an ASCII address:\n%s", head)
		}
	}

	// A local part that is not one we can send to is refused as invalid.
	reply["to"] = []map[string]string{{"email": "j\u202eg@bücher.example"}}
	var apiErr apptest.APIError
	if st := f.c.Do(http.MethodPost, "/api/send", reply, nil, &apiErr); st != http.StatusUnprocessableEntity ||
		!strings.Contains(apiErr.Error.Fields["to"], "is not a valid address") {
		t.Fatalf("bidi override in the local part: %d %+v", st, apiErr)
	}
	if len(f.out.subs) != 2 {
		t.Fatalf("submitted: %+v", f.out.subs)
	}
}
