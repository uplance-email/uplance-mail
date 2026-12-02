package outbound

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/store"
)

// The sender withdraws a held message: it is deleted unsent, a copy lands
// in their drafts, and moderators can no longer see or decide it.
func TestHeldWithdrawToDrafts(t *testing.T) {
	h := setup(t, nil)
	h.env.Admin("root@example.test", pw)
	h.spamSet(func(s *SpamSettings) { s.BlockLimit = 0 })
	rec, err := h.userSubmit("alice@example.test", []string{"x@remote.test", "hidden@remote.test"}, holdMsg("alice@example.test"))
	if err != nil || h.hold(rec.ID) != "held" {
		t.Fatalf("hold: %v %q", err, h.hold(rec.ID))
	}
	alice := h.env.Login("alice@example.test", pw)
	if s := h.env.Login("bob@example.test", pw).Post(fmt.Sprintf("/api/outbound/held/%d/withdraw", rec.ID), nil, nil); s != 404 {
		t.Errorf("withdraw by someone else: %d", s)
	}
	var out struct{ DraftSaved bool }
	if s := alice.Post(fmt.Sprintf("/api/outbound/held/%d/withdraw", rec.ID), nil, &out); s != 200 || !out.DraftSaved {
		t.Fatalf("withdraw: %d %+v", s, out)
	}
	if n := h.count(`SELECT count(*) FROM outbound_messages WHERE id = ?`, rec.ID); n != 0 {
		t.Errorf("withdrawn message still queued")
	}
	if n := h.count(`SELECT count(*) FROM outbound_spam WHERE message_id = ? AND consent = 'withdrawn'`, rec.ID); n != 1 {
		t.Errorf("spam entry not marked withdrawn")
	}
	drafts, err := h.st.MailboxBySpecialUse(context.Background(), h.alice.ID, store.SpecialDrafts)
	if err != nil {
		t.Fatal(err)
	}
	if n := h.count(`SELECT count(*) FROM messages WHERE mailbox_id = ?`, drafts.ID); n != 1 {
		t.Fatalf("drafts: %d messages", n)
	}
	// Alice signed in, so her drafts are sealed: the copy is read in her session.
	if n := h.count(`SELECT count(*) FROM messages m JOIN blobs b ON b.id = m.blob_id WHERE m.mailbox_id = ? AND b.sealed = 1`, drafts.ID); n != 1 {
		t.Errorf("draft copy of a keyed account not sealed")
	}
	if n := h.count(`SELECT count(*) FROM audit_log WHERE action = 'outbound.held_withdraw' AND target = ?`, fmt.Sprint(rec.ID)); n != 1 {
		t.Errorf("withdraw audit: %d", n)
	}
	admin := h.env.Login("root@example.test", pw)
	if s := admin.Get(fmt.Sprintf("/api/admin/outbound/spam/held/%d", rec.ID), nil); s != 404 {
		t.Errorf("withdrawn message still reviewable: %d", s)
	}
	if s := admin.Post(fmt.Sprintf("/api/admin/outbound/spam/held/%d/reject", rec.ID), nil, nil); s != 404 {
		t.Errorf("reject after withdraw: %d", s)
	}
	time.Sleep(200 * time.Millisecond)
	if len(h.mx.received()) != 0 {
		t.Error("withdrawn message was delivered")
	}
}

// The sender allowed a review but the moderator rejects without opening the
// content: the statement of reasons must not claim the content was looked
// at (found in QA: it said "Mit deiner Zustimmung hat ein Moderator den
// Inhalt angesehen" although nobody had).
func TestHeldRejectWithConsentButUnseen(t *testing.T) {
	h := setup(t, nil)
	h.env.Admin("root@example.test", pw)
	h.spamSet(func(s *SpamSettings) { s.BlockLimit = 0 })
	rec, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, holdMsg("alice@example.test"))
	if err != nil || h.hold(rec.ID) != "held" {
		t.Fatalf("hold: %v %q", err, h.hold(rec.ID))
	}
	if s := h.env.Login("alice@example.test", pw).Post(fmt.Sprintf("/api/outbound/held/%d/consent", rec.ID), nil, nil); s != 204 {
		t.Fatalf("consent: %d", s)
	}
	admin := h.env.Login("root@example.test", pw)
	if s := admin.Post(fmt.Sprintf("/api/admin/outbound/spam/held/%d/reject", rec.ID), map[string]any{"dsn": false}, nil); s != 204 {
		t.Fatalf("reject: %d", s)
	}
	if n := h.count(`SELECT count(*) FROM notices_items WHERE user_id = ? AND kind = 'held_rejected' AND body LIKE '%ohne Einblick in den Inhalt%'
		AND body NOT LIKE '%Mit deiner Zustimmung%'`, h.alice.ID); n != 1 {
		t.Errorf("statement of reasons claims a look at the content that never happened")
	}
}

// A held message without attachments: the review answers empty lists, never
// null (found in QA: "attachments": null made the admin page throw, so the
// content of a typical phishing mail could not be opened at all).
func TestHeldContentListsNeverNull(t *testing.T) {
	h := setup(t, nil)
	h.env.Admin("root@example.test", pw)
	h.spamSet(func(s *SpamSettings) { s.BlockLimit = 0 })
	rec, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, holdMsg("alice@example.test"))
	if err != nil || h.hold(rec.ID) != "held" {
		t.Fatalf("hold: %v %q", err, h.hold(rec.ID))
	}
	if s := h.env.Login("alice@example.test", pw).Post(fmt.Sprintf("/api/outbound/held/%d/consent", rec.ID), nil, nil); s != 204 {
		t.Fatalf("consent: %d", s)
	}
	var raw map[string]any
	if s := h.env.Login("root@example.test", pw).Get(fmt.Sprintf("/api/admin/outbound/spam/held/%d/content", rec.ID), &raw); s != 200 {
		t.Fatalf("content: %d", s)
	}
	for _, k := range []string{"headers", "attachments", "recipients", "reasons"} {
		if _, ok := raw[k].([]any); !ok {
			t.Errorf("%s is %#v, want a list", k, raw[k])
		}
	}
}

// Without the sender's answer by the deadline a moderator decides on the
// traffic data alone; the statement of reasons says so, and the error
// texts point to it.
func TestHeldRejectAfterDeadline(t *testing.T) {
	h := setup(t, nil)
	h.env.Admin("root@example.test", pw)
	h.spamSet(func(s *SpamSettings) { s.BlockLimit = 0; s.ConsentHours = 1 })
	rec, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, holdMsg("alice@example.test"))
	if err != nil || h.hold(rec.ID) != "held" {
		t.Fatalf("hold: %v %q", err, h.hold(rec.ID))
	}
	until := h.count(`SELECT consent_until - created_at FROM outbound_spam WHERE message_id = ?`, rec.ID)
	if until < int(55*time.Minute/time.Millisecond) || until > int(65*time.Minute/time.Millisecond) {
		t.Errorf("deadline %d ms after the hold, want an hour", until)
	}
	held := h.count(`SELECT count(*) FROM notices_items WHERE user_id = ? AND kind = 'held' AND body LIKE '%Prüfung erlauben%'
		AND body LIKE '%Zurückziehen%' AND body LIKE '%remote.test%' AND body NOT LIKE '%Account notice%' AND body NOT LIKE '%x@remote.test%'`, h.alice.ID)
	if held != 1 {
		t.Errorf("held notice: %d", held)
	}
	// The deadline passes.
	if err := h.st.Write(context.Background(), func(tx *store.Tx) error {
		_, err := tx.ExecContext(context.Background(), `UPDATE outbound_spam SET consent_until = ? WHERE message_id = ?`, time.Now().Add(-time.Minute).UnixMilli(), rec.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	admin := h.env.Login("root@example.test", pw)
	var det HeldDetailDTO
	if admin.Get(fmt.Sprintf("/api/admin/outbound/spam/held/%d", rec.ID), &det); det.AwaitingSender || det.ContentAllowed {
		t.Errorf("after the deadline: %+v", det)
	}
	var apiErr apptest.APIError
	if s := admin.Do("GET", fmt.Sprintf("/api/admin/outbound/spam/held/%d/content", rec.ID), nil, nil, &apiErr); s != 403 {
		t.Errorf("content without consent after the deadline: %d", s)
	}
	if s := admin.Post(fmt.Sprintf("/api/admin/outbound/spam/held/%d/reject", rec.ID), map[string]any{"dsn": false}, nil); s != 204 {
		t.Fatalf("reject: %d", s)
	}
	if n := h.count(`SELECT count(*) FROM notices_items WHERE user_id = ? AND kind = 'held_rejected' AND body LIKE '%ohne Einblick in den Inhalt%'
		AND body LIKE '%Einspruch%' AND body LIKE '%außergerichtliche Streitbeilegung%'`, h.alice.ID); n != 1 {
		t.Errorf("statement of reasons: %d", n)
	}
	// The notices reach the mailbox (the worker; alice's inbox).
	waitFor(t, "notices mailed", func() bool {
		return h.count(`SELECT count(*) FROM notices_items WHERE user_id = ? AND mail_state = 'sent'`, h.alice.ID) == 2
	})
	waitFor(t, "notices delivered", func() bool {
		return h.count(`SELECT count(*) FROM outbound_rcpts r JOIN outbound_messages m ON m.id = r.message_id
			WHERE m.source = 'notice' AND r.rcpt = 'alice@example.test' AND r.status = 'delivered'`) == 2
	})
	if !strings.Contains(suspendedMessage, "notice in your mailbox") || !strings.Contains(aliasBlockedMessage, "notice in your mailbox") {
		t.Error("error texts do not point to the notice")
	}
}
