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
	"uplancemail/internal/submit"
	"uplancemail/internal/webmail"
)

// undoAfter sets the user's undo-send window.
func (f *fixture) undoAfter(seconds int) {
	f.env.T.Helper()
	if err := f.env.App.Store.SetUserSetting(context.Background(), f.user.ID, "web.undoSendSeconds", fmt.Sprint(seconds)); err != nil {
		f.env.T.Fatal(err)
	}
}

func (f *fixture) submissions() int {
	f.out.mu.Lock()
	defer f.out.mu.Unlock()
	return len(f.out.subs)
}

func (f *fixture) outboxRows() int {
	f.env.T.Helper()
	var n int
	if err := f.env.App.Store.Reader().QueryRow(`SELECT count(*) FROM webmail_outbox`).Scan(&n); err != nil {
		f.env.T.Fatal(err)
	}
	return n
}

// waitEvent waits for an SSE event of the given type.
func waitEvent(t *testing.T, ch <-chan string, want string, timeout time.Duration) {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				t.Fatalf("event stream ended before %s", want)
			}
			if ev == want {
				return
			}
		case <-deadline:
			t.Fatalf("no %s event within %s", want, timeout)
		}
	}
}

func undoCompose(subject string) map[string]any {
	return map[string]any{
		"to": []map[string]string{{"email": "bob@remote.test"}}, "bcc": []map[string]string{{"email": "hidden@remote.test"}},
		"subject": subject, "html": "<p>Hello <b>Bob</b></p>",
	}
}

func TestUndoSendDefault(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	env.User("alice@example.test", pw)
	c := env.Login("alice@example.test", pw)
	// Nothing chosen: 10 s (internal/accounts reports the same default).
	env.App.Outbound.Set(&fakeSubmitter{})
	var res webmail.SendResultDTO
	if st := c.Post("/api/send", undoCompose("Default delay"), &res); st != http.StatusAccepted || res.UndoSeconds != 10 || res.OutboxID == 0 || res.SendAt == nil {
		t.Fatalf("send: %d %+v", st, res)
	}
	if d := time.Until(*res.SendAt); d < 8*time.Second || d > 11*time.Second {
		t.Errorf("sendAt in %s", d)
	}
}

func TestUndoSendCancel(t *testing.T) {
	f := setup(t)
	f.undoAfter(30)
	up := f.upload("notes.txt", "text/plain", []byte("hello file"))
	compose := undoCompose("Take it back")
	compose["attachments"] = []map[string]any{{"uploadId": up.ID}}
	var draft webmail.MessageDTO
	if st := f.c.Post("/api/drafts", compose, &draft); st != 200 {
		t.Fatalf("draft: %d", st)
	}
	compose["draftId"] = draft.ID

	var res webmail.SendResultDTO
	if st := f.c.Post("/api/send", compose, &res); st != http.StatusAccepted || res.OutboxID == 0 || res.UndoSeconds != 30 || res.QueueID != 0 {
		t.Fatalf("send: %d %+v", st, res)
	}
	// Waiting: not submitted, not in Sent; the draft is gone meanwhile.
	if f.submissions() != 0 || len(f.list("sent")) != 0 || len(f.list("drafts")) != 0 || f.outboxRows() != 1 {
		t.Fatalf("while waiting: subs=%d sent=%d drafts=%d outbox=%d", f.submissions(), len(f.list("sent")), len(f.list("drafts")), f.outboxRows())
	}

	// Someone else's id is unknown to us.
	other := f.env.User("eve@example.test", pw)
	_ = other
	eve := f.env.Login("eve@example.test", pw)
	if st := eve.Post(fmt.Sprintf("/api/send/%d/cancel", res.OutboxID), nil, nil); st != http.StatusNotFound {
		t.Errorf("cancel by another user: %d", st)
	}

	var back webmail.MessageDTO
	if st := f.c.Post(fmt.Sprintf("/api/send/%d/cancel", res.OutboxID), nil, &back); st != 200 || !back.Draft || back.Subject != "Take it back" || !back.HasAttachments {
		t.Fatalf("cancel: %d %+v", st, back)
	}
	drafts := f.list("drafts")
	if len(drafts) != 1 || drafts[0].ID != back.ID {
		t.Fatalf("drafts after cancel: %+v", drafts)
	}
	var d webmail.MessageDetailDTO
	f.c.Get(fmt.Sprintf("/api/messages/%d", back.ID), &d)
	if len(d.Bcc) != 1 || d.Bcc[0].Email != "hidden@remote.test" || len(d.Attachments) != 1 || d.Attachments[0].Filename != "notes.txt" {
		t.Errorf("restored draft lost Bcc or attachment: bcc=%+v atts=%+v", d.Bcc, d.Attachments)
	}
	if f.outboxRows() != 0 {
		t.Error("outbox row left after cancel")
	}
	if st := f.c.Post(fmt.Sprintf("/api/send/%d/cancel", res.OutboxID), nil, nil); st != http.StatusConflict {
		t.Errorf("second cancel: %d", st)
	}
	time.Sleep(200 * time.Millisecond)
	if f.submissions() != 0 {
		t.Error("a cancelled message was submitted")
	}
}

func TestUndoSendAfterDelay(t *testing.T) {
	f := setup(t)
	f.undoAfter(5)
	orig := f.deliver("inbox", simple("Question", "Bob <bob@remote.test>", "well?"))
	events := f.c.Events()
	waitEvent(t, events, "ready", 5*time.Second)

	compose := undoCompose("Re: Question")
	compose["replyToId"] = orig.ID
	compose["inReplyTo"] = orig.MessageID
	var res webmail.SendResultDTO
	start := time.Now()
	if st := f.c.Post("/api/send", compose, &res); st != http.StatusAccepted {
		t.Fatalf("send: %d", st)
	}
	waitEvent(t, events, string(webmail.EventSent), 15*time.Second)
	if took := time.Since(start); took < 4500*time.Millisecond {
		t.Errorf("sent after %s, before the 5 s window was over", took)
	}
	if f.submissions() != 1 {
		t.Fatalf("submissions = %d", f.submissions())
	}
	f.out.mu.Lock()
	sub, raw := f.out.subs[0], f.out.raw[0]
	f.out.mu.Unlock()
	if sub.Kind != submit.KindUser || sub.UserID != f.user.ID || len(sub.Rcpts) != 2 || strings.Contains(raw, "hidden@remote.test") {
		t.Errorf("submission: %+v (Bcc must not be in the message)", sub)
	}
	sent := f.list("sent")
	if len(sent) != 1 || sent[0].Subject != "Re: Question" {
		t.Fatalf("sent: %+v", sent)
	}
	if m, _ := f.env.App.Store.MessageByID(context.Background(), f.user.ID, orig.ID); !m.Flags.Has(store.FlagAnswered) {
		t.Error("original not marked answered")
	}
	if f.outboxRows() != 0 {
		t.Error("outbox row left after sending")
	}
	if st := f.c.Post(fmt.Sprintf("/api/send/%d/cancel", res.OutboxID), nil, nil); st != http.StatusConflict {
		t.Errorf("cancel after sending: %d", st)
	}
}

// Limits, the spam block and the sender are Submit's business, checked when
// the message actually goes; the quota is checked then too.
func TestUndoSendChecksAtSubmitTime(t *testing.T) {
	f := setup(t)
	f.undoAfter(5)
	events := f.c.Events()
	waitEvent(t, events, "ready", 5*time.Second)

	// Accepted into the outbox, then the hourly limit is reached meanwhile.
	var res webmail.SendResultDTO
	if st := f.c.Post("/api/send", undoCompose("Over the limit"), &res); st != http.StatusAccepted {
		t.Fatalf("send: %d", st)
	}
	f.out.mu.Lock()
	f.out.err = &submit.LimitError{Limit: "hour", Max: 1, RetryAfter: 30 * time.Minute}
	f.out.mu.Unlock()
	waitEvent(t, events, string(webmail.EventSendFailed), 15*time.Second)
	drafts := f.list("drafts")
	if len(drafts) != 1 || drafts[0].Subject != "Over the limit" || f.submissions() != 0 || len(f.list("sent")) != 0 || f.outboxRows() != 0 {
		t.Fatalf("after a refused submit: drafts=%+v subs=%d", drafts, f.submissions())
	}

	// The quota: the mailbox filled up while the message waited.
	f.out.mu.Lock()
	f.out.err = nil
	f.out.mu.Unlock()
	if st := f.c.Post("/api/send", undoCompose("No room"), &res); st != http.StatusAccepted {
		t.Fatalf("send 2: %d", st)
	}
	u, _ := f.env.App.Store.UserByID(context.Background(), f.user.ID)
	q := u.UsedBytes + 10
	if err := f.env.App.Store.UpdateUser(context.Background(), f.user.ID, store.UserUpdate{QuotaBytes: &q}); err != nil {
		t.Fatal(err)
	}
	// Push the mailbox past the quota + overdraft.
	big := strings.Repeat("x", 2<<20)
	if _, err := f.env.App.Store.AppendRaw(context.Background(), store.AppendParams{MailboxID: f.mailbox("inbox").ID, IgnoreQuota: true},
		strings.NewReader("Subject: big\r\n\r\n"+big)); err != nil {
		t.Fatal(err)
	}
	waitEvent(t, events, string(webmail.EventSendFailed), 15*time.Second)
	if f.submissions() != 0 || len(f.list("drafts")) != 2 {
		t.Fatalf("quota at submit time: subs=%d drafts=%d", f.submissions(), len(f.list("drafts")))
	}
}

// Messages waiting in the outbox count against the quota, and only a few
// may wait at a time: they used to be invisible to the quota check, and
// cancelling them files them in Drafts without asking it (a 1 MiB mailbox
// took 12 MiB that way).
func TestOutboxCountsAgainstQuota(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	quota := int64(1 << 20)
	if err := f.env.App.Store.UpdateUser(ctx, f.user.ID, store.UserUpdate{QuotaBytes: &quota}); err != nil {
		t.Fatal(err)
	}
	f.undoAfter(30)
	send := func(i int, text string) (int, int64) {
		var res webmail.SendResultDTO
		st := f.c.Post("/api/send", map[string]any{"to": []map[string]string{{"email": "bob@remote.test"}},
			"subject": fmt.Sprint("m", i), "text": text}, &res)
		return st, res.OutboxID
	}
	var ids []int64
	refused := 0
	for i := range 12 {
		switch st, id := send(i, strings.Repeat("filler text ", 50000)); st { // 600 KB each
		case http.StatusAccepted:
			ids = append(ids, id)
		case http.StatusInsufficientStorage:
			refused++
		default:
			t.Fatalf("send %d: %d", i, st)
		}
	}
	if len(ids) == 0 || len(ids) > 3 || refused == 0 {
		t.Fatalf("%d messages accepted into the outbox of a 1 MiB mailbox, %d refused", len(ids), refused)
	}
	for _, id := range ids {
		if st := f.c.Post(fmt.Sprintf("/api/send/%d/cancel", id), nil, nil); st != 200 {
			t.Fatalf("cancel: %d", st)
		}
	}
	u, err := f.env.App.Store.UserByID(ctx, f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if u.UsedBytes > 2*quota+(64<<10) { // the quota plus the 1 MiB overdraft a Sent copy may take
		t.Fatalf("quota %d, used after cancelling %d", quota, u.UsedBytes)
	}

	// Without a quota the number of waiting messages is still limited.
	unlimited := int64(0)
	if err := f.env.App.Store.UpdateUser(ctx, f.user.ID, store.UserUpdate{QuotaBytes: &unlimited}); err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		if st, _ := send(i, "small"); st != http.StatusAccepted {
			t.Fatalf("small send %d: %d", i, st)
		}
	}
	if st, _ := send(20, "small"); st != http.StatusTooManyRequests {
		t.Fatalf("the 21st waiting message: %d", st)
	}
}
