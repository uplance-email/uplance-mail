package webmail_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/store"
	"uplancemail/internal/webmail"
)

type scheduledList struct {
	Items []webmail.ScheduledDTO `json:"items"`
}

func (f *fixture) makeDue(id int64) {
	f.env.T.Helper()
	ctx := context.Background()
	if err := f.env.App.Store.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE webmail_outbox SET send_at = 1 WHERE id = ?`, id)
		return err
	}); err != nil {
		f.env.T.Fatal(err)
	}
}

func (f *fixture) subCount() int {
	f.out.mu.Lock()
	defer f.out.mu.Unlock()
	return len(f.out.subs)
}

func TestScheduledSendPlain(t *testing.T) {
	f := setup(t)
	f.undoAfter(30) // a scheduled send ignores the undo window
	at := time.Now().Add(2 * time.Hour).Truncate(time.Second)
	compose := undoCompose("Later, please")
	compose["sendAt"] = at

	// Validation: past and too far ahead.
	for _, bad := range []time.Time{time.Now().Add(-time.Minute), time.Now().Add(400 * 24 * time.Hour)} {
		c := undoCompose("bad")
		c["sendAt"] = bad
		if s := f.c.Post("/api/send", c, nil); s != http.StatusUnprocessableEntity {
			t.Errorf("sendAt %v: HTTP %d", bad, s)
		}
	}

	var res webmail.SendResultDTO
	if s := f.c.Post("/api/send", compose, &res); s != http.StatusAccepted || !res.Scheduled || res.OutboxID == 0 || res.SendAt == nil ||
		!res.SendAt.Equal(at) || res.UndoSeconds != 0 {
		t.Fatalf("schedule: HTTP %d %+v", s, res)
	}
	var list scheduledList
	f.c.Get("/api/send/scheduled", &list)
	if len(list.Items) != 1 || list.Items[0].Subject != "Later, please" || list.Items[0].Encrypted || len(list.Items[0].To) != 2 {
		t.Fatalf("scheduled list: %+v", list.Items)
	}

	// Held until the time, also across a restart.
	webmail.RunWorkersOnce(t, f.env.App)
	if f.subCount() != 0 || f.outboxRows() != 1 {
		t.Fatalf("sent before its time: subs=%d", f.subCount())
	}

	// Edit the time; another user cannot.
	path := fmt.Sprintf("/api/send/%d", res.OutboxID)
	moved := at.Add(time.Hour)
	var item webmail.ScheduledDTO
	if s := f.c.Patch(path, map[string]any{"sendAt": moved}, &item); s != http.StatusOK || !item.SendAt.Equal(moved) {
		t.Fatalf("reschedule: HTTP %d %+v", s, item)
	}
	if s := f.c.Patch(path, map[string]any{"sendAt": time.Now().Add(-time.Hour)}, nil); s != http.StatusUnprocessableEntity {
		t.Errorf("reschedule to the past: HTTP %d", s)
	}
	f.env.User("eve@example.test", pw)
	eve := f.env.Login("eve@example.test", pw)
	if s := eve.Patch(path, map[string]any{"sendAt": moved}, nil); s != http.StatusNotFound {
		t.Errorf("eve reschedules: HTTP %d", s)
	}
	var evel scheduledList
	eve.Get("/api/send/scheduled", &evel)
	if len(evel.Items) != 0 {
		t.Fatalf("eve sees alice's scheduled mail")
	}

	// Due: it goes, dated now (not when it was written), with its Sent copy.
	f.makeDue(res.OutboxID)
	webmail.RunWorkersOnce(t, f.env.App)
	eventually(t, "scheduled send", func() bool { return f.outboxRows() == 0 && len(f.list("sent")) == 1 })
	if f.subCount() != 1 {
		t.Fatalf("submissions: %d", f.subCount())
	}
	f.out.mu.Lock()
	raw := f.out.raw[0]
	f.out.mu.Unlock()
	if strings.Count(raw, "\r\nDate: ")+boolInt(strings.HasPrefix(raw, "Date: ")) != 1 {
		t.Fatalf("Date headers: %q", raw[:300])
	}
	i := strings.Index(raw, "Date: ")
	d, err := time.Parse(time.RFC1123Z, strings.TrimSpace(raw[i+6:i+6+strings.Index(raw[i+6:], "\r\n")]))
	if err != nil || time.Since(d) > time.Minute {
		t.Fatalf("Date: %v %v", d, err)
	}

	// Cancel: back in Drafts.
	compose["sendAt"] = time.Now().Add(time.Hour)
	if s := f.c.Post("/api/send", compose, &res); s != http.StatusAccepted {
		t.Fatalf("schedule 2: HTTP %d", s)
	}
	var back webmail.MessageDTO
	if s := f.c.Post(fmt.Sprintf("/api/send/%d/cancel", res.OutboxID), nil, &back); s != http.StatusOK || !back.Draft {
		t.Fatalf("cancel: HTTP %d %+v", s, back)
	}
	if f.outboxRows() != 0 || len(f.list("drafts")) != 1 {
		t.Fatal("cancelled message not in Drafts")
	}
	// The undo window is not a scheduled message: PATCH refuses it.
	delete(compose, "sendAt")
	res = webmail.SendResultDTO{}
	if s := f.c.Post("/api/send", compose, &res); s != http.StatusAccepted || res.Scheduled {
		t.Fatalf("undo send: HTTP %d %+v", s, res)
	}
	if s := f.c.Patch(fmt.Sprintf("/api/send/%d", res.OutboxID), map[string]any{"sendAt": time.Now().Add(time.Hour)}, nil); s != http.StatusConflict {
		t.Errorf("reschedule an undo-send message: HTTP %d", s)
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestScheduledSendEncrypted(t *testing.T) {
	f := setup(t)
	payload := encryptedArmor(t, "Subject: real subject\r\n\r\nsecret text")
	env := webmail.EncryptedEnvelope{From: "alice@example.test", To: []string{"bob@remote.test"}}
	at := time.Now().Add(time.Hour)

	// A body that is not PGP/MIME is refused before anything waits.
	var e apptest.APIError
	if s := f.c.Do(http.MethodPost, "/api/mail/send-encrypted", webmail.EncryptedBody{Envelope: env, SendAt: &at,
		Message: []byte("From: alice@example.test\r\nTo: bob@remote.test\r\nSubject: hi\r\n\r\nhello\r\n")}, nil, &e); s != http.StatusBadRequest || e.Error.Code != "not_pgp_mime" {
		t.Fatalf("plain body: HTTP %d %+v", s, e)
	}
	if f.outboxRows() != 0 {
		t.Fatal("a refused message waits")
	}

	var res webmail.SendResultDTO
	if s := f.c.Do(http.MethodPost, "/api/mail/send-encrypted", webmail.EncryptedBody{Envelope: env, SendAt: &at,
		Message: pgpMIME("Alice <alice@example.test>", "bob@remote.test", payload, "")}, &res, &e); s != http.StatusAccepted || !res.Scheduled {
		t.Fatalf("schedule: HTTP %d %+v %+v", s, res, e)
	}
	// A Bcc copy (no Sent copy) waits too; cancelling it just drops it.
	no := false
	bccEnv := webmail.EncryptedEnvelope{From: "alice@example.test", Bcc: []string{"carl@remote.test"}}
	var bcc webmail.SendResultDTO
	if s := f.c.Do(http.MethodPost, "/api/mail/send-encrypted", webmail.EncryptedBody{Envelope: bccEnv, SendAt: &at, SaveSent: &no,
		Message: pgpMIME("alice@example.test", "", payload, "")}, &bcc, &e); s != http.StatusAccepted {
		t.Fatalf("schedule bcc copy: HTTP %d %+v", s, e)
	}
	var list scheduledList
	f.c.Get("/api/send/scheduled", &list)
	if len(list.Items) != 2 || !list.Items[0].Encrypted || list.Items[0].Subject != "" {
		t.Fatalf("scheduled list: %+v", list.Items)
	}
	if s := f.c.Post(fmt.Sprintf("/api/send/%d/cancel", bcc.OutboxID), nil, nil); s != http.StatusNoContent {
		t.Fatalf("cancel bcc copy: HTTP %d", s)
	}
	if len(f.list("drafts")) != 0 || f.outboxRows() != 1 {
		t.Fatal("cancelled copy left something behind")
	}

	// Held, then sent through the same checks, dated when it goes.
	webmail.RunWorkersOnce(t, f.env.App)
	if f.subCount() != 0 {
		t.Fatal("sent before its time")
	}
	f.makeDue(res.OutboxID)
	webmail.RunWorkersOnce(t, f.env.App)
	eventually(t, "encrypted scheduled send", func() bool { return f.outboxRows() == 0 && len(f.list("sent")) == 1 })
	f.out.mu.Lock()
	sub, raw := f.out.subs[0], f.out.raw[0]
	f.out.mu.Unlock()
	if sub.Source != "web-e2ee" || !strings.HasPrefix(raw, "Date: ") || strings.Contains(raw, "secret text") || !strings.Contains(raw, "Message-ID: <") {
		t.Fatalf("submitted: %+v %q", sub, raw[:200])
	}
	m, err := f.env.App.Store.MessageByID(context.Background(), f.user.ID, f.list("sent")[0].ID)
	if err != nil || !m.Sealed {
		t.Fatalf("sent copy: %v", err)
	}

	// A row whose blob is no longer PGP/MIME (it cannot happen through the
	// API) is refused when it goes, and returns to Drafts.
	if s := f.c.Do(http.MethodPost, "/api/mail/send-encrypted", webmail.EncryptedBody{Envelope: env, SendAt: &at,
		Message: pgpMIME("alice@example.test", "bob@remote.test", payload, "")}, &res, &e); s != http.StatusAccepted {
		t.Fatalf("schedule 3: HTTP %d", s)
	}
	ctx := context.Background()
	st := f.env.App.Store
	prep, err := st.PrepareMessage(ctx, strings.NewReader("From: alice@example.test\r\nTo: bob@remote.test\r\nSubject: hi\r\n\r\nplain\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	defer prep.Close()
	if err := st.Write(ctx, func(tx *store.Tx) error {
		id, err := tx.RetainBlob(ctx, prep)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE webmail_outbox SET blob_id = ?, send_at = 1 WHERE id = ?`, id, res.OutboxID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	before := f.subCount()
	webmail.RunWorkersOnce(t, f.env.App)
	eventually(t, "refused at send time", func() bool { return f.outboxRows() == 0 })
	if f.subCount() != before || len(f.list("drafts")) != 1 {
		t.Fatalf("a non-PGP body was sent: subs %d->%d", before, f.subCount())
	}
}
