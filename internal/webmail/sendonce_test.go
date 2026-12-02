package webmail_test

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/webmail"
)

// A draft goes out once: parallel sends of the same draft queue one message,
// the others are refused (409 already_sent, or 429 while the compose slots
// are taken), and so is a later send of a draft that was already sent or
// waits in the outbox.
func TestDraftIsSentOnce(t *testing.T) {
	f := setup(t)
	compose := map[string]any{"to": []map[string]string{{"email": "bob@remote.test"}}, "subject": "Once", "text": "hi"}
	newDraft := func() int64 {
		var d webmail.MessageDTO
		if st := f.c.Post("/api/drafts", compose, &d); st != http.StatusOK {
			t.Fatalf("draft: %d", st)
		}
		return d.ID
	}
	parallel := func(n int, send func() int) map[int]int {
		var mu sync.Mutex
		var wg sync.WaitGroup
		codes := map[int]int{}
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				st := send()
				mu.Lock()
				codes[st]++
				mu.Unlock()
			}()
		}
		wg.Wait()
		return codes
	}
	ok := func(codes map[int]int) int { return codes[http.StatusOK] + codes[http.StatusAccepted] }

	// Sent right away.
	id := newDraft()
	body := map[string]any{"to": compose["to"], "subject": "Once", "text": "hi", "draftId": id}
	codes := parallel(3, func() int { return f.c.Post("/api/send", body, nil) })
	if ok(codes) != 1 || f.subCount() != 1 {
		t.Fatalf("parallel sends: %v, %d queued", codes, f.subCount())
	}
	var e apptest.APIError
	if st := f.c.Do(http.MethodPost, "/api/send", body, nil, &e); st != http.StatusConflict || e.Error.Code != "already_sent" {
		t.Fatalf("send again: %d %+v", st, e)
	}

	// Undo send: the first one waits in the outbox, the others are refused.
	if err := f.env.App.Store.SetUserSetting(context.Background(), f.user.ID, "web.undoSendSeconds", "10"); err != nil {
		t.Fatal(err)
	}
	id = newDraft()
	body["draftId"] = id
	codes = parallel(3, func() int { return f.c.Post("/api/send", body, nil) })
	if codes[http.StatusAccepted] != 1 || codes[http.StatusOK] != 0 || f.outboxRows() != 1 {
		t.Fatalf("parallel undo-send: %v, %d waiting", codes, f.outboxRows())
	}

	// End to end: the same rule for the main message.
	payload := encryptedArmor(t, "Subject: s\r\n\r\nx")
	id = newDraft()
	eb := webmail.EncryptedBody{Envelope: webmail.EncryptedEnvelope{From: "alice@example.test", To: []string{"bob@remote.test"}},
		Message: pgpMIME("alice@example.test", "bob@remote.test", payload, ""), DraftID: id}
	before := f.subCount()
	codes = parallel(3, func() int { return f.c.Post("/api/mail/send-encrypted", eb, nil) })
	if ok(codes) != 1 || f.subCount() != before+1 {
		t.Fatalf("parallel encrypted sends: %v, %d queued", codes, f.subCount()-before)
	}
	if st := f.c.Do(http.MethodPost, "/api/mail/send-encrypted", eb, nil, &e); st != http.StatusConflict {
		t.Fatalf("encrypted send again: %d", st)
	}
	// A Bcc copy names no draft of its own: not refused.
	no := false
	if st := f.c.Post("/api/mail/send-encrypted", webmail.EncryptedBody{Envelope: webmail.EncryptedEnvelope{From: "alice@example.test", Bcc: []string{"carl@remote.test"}},
		Message: pgpMIME("alice@example.test", "", payload, ""), DraftID: id, SaveSent: &no}, nil); st != http.StatusOK {
		t.Fatalf("bcc copy: %d", st)
	}
}
