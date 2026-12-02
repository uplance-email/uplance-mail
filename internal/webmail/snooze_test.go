package webmail_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/store"
	"uplancemail/internal/webmail"
)

type snoozeResult struct {
	webmail.MoveResultDTO
	Until time.Time `json:"until"`
}

// eventually polls cond (the running app's own worker may be the one that
// does the work, a moment later).
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (f *fixture) snoozeRows() int {
	f.env.T.Helper()
	var n int
	if err := f.env.App.Store.Reader().QueryRow(`SELECT count(*) FROM webmail_snoozes`).Scan(&n); err != nil {
		f.env.T.Fatal(err)
	}
	return n
}

func TestSnooze(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	st := f.env.App.Store
	inbox := f.mailbox("inbox")

	// An old message (two days) and a new one: the old one is snoozed and
	// must come back on top.
	old, err := st.AppendRaw(ctx, store.AppendParams{MailboxID: inbox.ID, InternalDate: time.Now().Add(-48 * time.Hour)},
		strings.NewReader(strings.ReplaceAll(simple("Old news", "bob@remote.test", "read me later"), "\n", "\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	if !old.Sealed {
		t.Fatal("alice has a key: the message should be sealed")
	}
	f.deliver("inbox", simple("Fresh", "carl@remote.test", "now"))
	if _, err := st.StoreFlags(ctx, store.StoreFlagsParams{MailboxID: inbox.ID, Sel: store.UIDSel{UIDs: []uint32{old.UID}},
		Op: store.FlagsAdd, Flags: store.FlagSeen | store.FlagFlagged}); err != nil {
		t.Fatal(err)
	}

	// Validation: a time in the past, too far ahead, nothing chosen.
	for _, until := range []time.Time{time.Now().Add(-time.Minute), time.Now().Add(400 * 24 * time.Hour), {}} {
		if s := f.c.Post("/api/messages/snooze", map[string]any{"ids": []int64{old.ID}, "until": until}, nil); s != http.StatusUnprocessableEntity {
			t.Errorf("until %v: HTTP %d", until, s)
		}
	}
	// Another user's message is not found.
	f.env.User("eve@example.test", pw)
	eve := f.env.Login("eve@example.test", pw)
	if s := eve.Post("/api/messages/snooze", map[string]any{"ids": []int64{old.ID}, "until": time.Now().Add(time.Hour)}, nil); s != http.StatusNotFound {
		t.Errorf("eve snoozes alice's message: HTTP %d", s)
	}

	until := time.Now().Add(3 * time.Hour).Truncate(time.Second)
	var res snoozeResult
	if s := f.c.Post("/api/messages/snooze", map[string]any{"ids": []int64{old.ID}, "until": until}, &res); s != http.StatusOK ||
		len(res.Moved) != 1 || !res.Until.Equal(until) {
		t.Fatalf("snooze: HTTP %d %+v", s, res)
	}
	snoozedID := res.Moved[0].NewID

	// The folder: a plain folder named Snoozed (IMAP sees it), role "snoozed".
	var boxes struct{ Items []webmail.MailboxDTO }
	f.c.Get("/api/mailboxes", &boxes)
	found := false
	for _, b := range boxes.Items {
		if b.Role == "snoozed" {
			found = b.Name == webmail.SnoozedMailbox && b.SpecialUse == "" && b.ID == res.MailboxID
		}
	}
	if !found {
		t.Fatalf("no snoozed folder: %+v", boxes.Items)
	}
	list := f.list("snoozed")
	if len(list) != 1 || list[0].ID != snoozedID || list[0].SnoozedUntil == nil || !list[0].SnoozedUntil.Equal(until) {
		t.Fatalf("snoozed list: %+v", list)
	}
	var threads struct{ Items []webmail.ThreadDTO }
	f.c.Get("/api/threads?mailbox=snoozed", &threads)
	if len(threads.Items) != 1 || threads.Items[0].SnoozedUntil == nil {
		t.Fatalf("snoozed threads: %+v", threads.Items)
	}
	if n := len(f.list("inbox")); n != 1 {
		t.Fatalf("inbox while snoozed: %d", n)
	}
	// eve cannot cancel it either.
	if s := eve.Post("/api/messages/unsnooze", map[string]any{"ids": []int64{snoozedID}}, nil); s != http.StatusNotFound {
		t.Errorf("eve unsnoozes: HTTP %d", s)
	}

	// Not due yet: a restart changes nothing.
	webmail.RunWorkersOnce(t, f.env.App)
	if f.snoozeRows() != 1 || len(f.list("snoozed")) != 1 {
		t.Fatal("woke before its time")
	}

	// Due: the next start (the wake time is in the database) files it in
	// INBOX, unread, on top; the blob is the same sealed one.
	if err := st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE webmail_snoozes SET wake_at = 1`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	webmail.RunWorkersOnce(t, f.env.App)
	eventually(t, "wake", func() bool { return f.snoozeRows() == 0 && len(f.list("snoozed")) == 0 })
	in := f.list("inbox")
	if len(in) != 2 || in[0].Seen || !in[0].Flagged {
		t.Fatalf("inbox after wake: %+v", in)
	}
	woke, err := st.MessageByID(ctx, f.user.ID, in[0].ID)
	if err != nil || !woke.Sealed || woke.BlobHash != old.BlobHash || woke.MessageID != old.MessageID || time.Since(woke.InternalDate) > time.Minute {
		t.Fatalf("woken message: %+v %v", woke, err)
	}

	// Cancel: back to INBOX right away, the row is gone.
	if s := f.c.Post("/api/messages/snooze", map[string]any{"ids": []int64{in[1].ID}, "until": time.Now().Add(time.Hour)}, &res); s != http.StatusOK {
		t.Fatalf("snooze again: HTTP %d", s)
	}
	// Snoozing it again only moves the time.
	later := time.Now().Add(5 * time.Hour).Truncate(time.Second)
	var again snoozeResult
	if s := f.c.Post("/api/messages/snooze", map[string]any{"ids": []int64{res.Moved[0].NewID}, "until": later}, &again); s != http.StatusOK || len(again.Moved) != 0 {
		t.Fatalf("re-snooze: HTTP %d %+v", s, again)
	}
	if l := f.list("snoozed"); len(l) != 1 || !l[0].SnoozedUntil.Equal(later) {
		t.Fatalf("re-snoozed: %+v", l)
	}
	var back webmail.MoveResultDTO
	if s := f.c.Post("/api/messages/unsnooze", map[string]any{"ids": []int64{res.Moved[0].NewID}}, &back); s != http.StatusOK || len(back.Moved) != 1 {
		t.Fatalf("unsnooze: HTTP %d %+v", s, back)
	}
	if f.snoozeRows() != 0 || len(f.list("inbox")) != 2 {
		t.Fatalf("after unsnooze: rows %d", f.snoozeRows())
	}

	// A snoozed message moved away by any client ends its snooze.
	f.c.Post("/api/messages/snooze", map[string]any{"ids": []int64{back.Moved[0].NewID}, "until": time.Now().Add(time.Hour)}, &res)
	f.c.Post("/api/messages/archive", map[string]any{"ids": []int64{res.Moved[0].NewID}}, nil)
	if f.snoozeRows() != 0 {
		t.Fatal("snooze row survived a move")
	}
	// Drafts are not snoozed.
	var draft webmail.MessageDTO
	f.c.Post("/api/drafts", map[string]any{"subject": "draft"}, &draft)
	if s := f.c.Post("/api/messages/snooze", map[string]any{"ids": []int64{draft.ID}, "until": time.Now().Add(time.Hour)}, nil); s != http.StatusUnprocessableEntity {
		t.Errorf("snooze a draft: HTTP %d", s)
	}
}

// A user without a key: the plaintext message is filed again as it is.
func TestSnoozePlaintext(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	st := f.env.App.Store
	carl := f.env.User("carl@example.test", pw) // never signed in on the web: no key
	in, _ := st.MailboxBySpecialUse(ctx, carl.ID, store.SpecialInbox)
	m, err := st.AppendRaw(ctx, store.AppendParams{MailboxID: in.ID, Flags: store.FlagSeen},
		strings.NewReader(strings.ReplaceAll(simple("Plain", "bob@remote.test", "hello"), "\n", "\r\n")))
	if err != nil || m.Sealed {
		t.Fatalf("append: %v sealed=%v", err, m != nil && m.Sealed)
	}
	box, err := st.CreateMailbox(ctx, carl.ID, webmail.SnoozedMailbox, "")
	if err != nil {
		t.Fatal(err)
	}
	moved, err := st.MoveMessages(ctx, in.ID, store.UIDSel{UIDs: []uint32{m.UID}}, box.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO webmail_snoozes (message_id, user_id, wake_at, created_at) VALUES (?, ?, 1, 1)`, moved[0].DstID, carl.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	webmail.RunWorkersOnce(t, f.env.App)
	eventually(t, "wake", func() bool {
		ms, _ := st.ListMessages(ctx, store.ListParams{MailboxID: in.ID})
		return len(ms) == 1 && !ms[0].Flags.Has(store.FlagSeen) && !ms[0].Sealed && ms[0].Subject == "Plain"
	})
}

// A snoozed message wakes up with the address it was delivered to: a reply
// to mail for a hide-my-email alias must still go out from the alias, not
// from the account address the header names.
func TestSnoozeKeepsDeliveredTo(t *testing.T) {
	f := setupAlias(t)
	msg := "From: Mallory <mallory@remote.test>\r\nTo: alice@example.test\r\nSubject: hi\r\nMessage-ID: <wake1@remote.test>\r\n\r\nhello\r\n"
	if err := f.env.SMTPSend("mallory@remote.test", []string{f.alias}, msg); err != nil {
		t.Fatal(err)
	}
	in := f.list("inbox")
	if len(in) != 1 || in[0].DeliveredTo != f.alias {
		t.Fatalf("delivered: %+v", in)
	}
	if s := f.c.Post("/api/messages/snooze", map[string]any{"ids": []int64{in[0].ID}, "until": time.Now().Add(time.Hour)}, nil); s != http.StatusOK {
		t.Fatal(s)
	}
	if sn := f.list("snoozed"); len(sn) != 1 || sn[0].DeliveredTo != f.alias {
		t.Fatalf("snoozed: %+v", sn)
	}
	if err := f.env.App.Store.Write(context.Background(), func(tx *store.Tx) error {
		_, err := tx.ExecContext(context.Background(), `UPDATE webmail_snoozes SET wake_at = 1`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	webmail.RunWorkersOnce(t, f.env.App)
	eventually(t, "snooze woke", func() bool { return len(f.list("snoozed")) == 0 })
	in = f.list("inbox")
	if len(in) != 1 || in[0].DeliveredTo != f.alias {
		t.Fatalf("after wake: %d messages, delivered to %q, want %q", len(in), in[0].DeliveredTo, f.alias)
	}
}
