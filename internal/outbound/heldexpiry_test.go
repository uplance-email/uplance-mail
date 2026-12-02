package outbound

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/store"
)

func (h *harness) exec(query string, args ...any) {
	h.t.Helper()
	ctx := context.Background()
	if err := h.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, query, args...)
		return err
	}); err != nil {
		h.t.Fatal(err)
	}
}

// Held mail nobody decides on is rejected after HeldMaxDays, never while
// its sender may still answer (nor within a day after): the recipients
// fail, the sender gets a DSN and a statement of reasons, and the queued
// copy is released.
func TestHeldMailExpires(t *testing.T) {
	h := setup(t, nil)
	h.env.Admin("root@example.test", pw)
	h.spamSet(func(s *SpamSettings) { s.BlockLimit = 0 })
	ctx := context.Background()
	rec, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, holdMsg("alice@example.test"))
	if err != nil || h.hold(rec.ID) != "held" {
		t.Fatalf("hold: %v %q", err, h.hold(rec.ID))
	}
	queuedBytes := func() int {
		return h.count(`SELECT COALESCE(sum(size), 0) FROM outbound_messages WHERE id = ? AND blob_id IS NOT NULL`, rec.ID)
	}
	if queuedBytes() == 0 {
		t.Fatal("held copy not counted")
	}
	expire := func() int {
		t.Helper()
		n, err := h.q.expireHeld(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := expire(); n != 0 {
		t.Fatalf("a fresh hold expired: %d", n)
	}
	// Eight days old, but the sender's window is open (or just closed).
	h.exec(`UPDATE outbound_messages SET created_at = ? WHERE id = ?`, time.Now().AddDate(0, 0, -8).UnixMilli(), rec.ID)
	if n := expire(); n != 0 {
		t.Fatalf("expired while the sender may answer: %d", n)
	}
	h.exec(`UPDATE outbound_spam SET consent_until = ? WHERE message_id = ?`, time.Now().Add(-2*time.Hour).UnixMilli(), rec.ID)
	if n := expire(); n != 0 {
		t.Fatalf("expired within a day after the window: %d", n)
	}
	h.exec(`UPDATE outbound_spam SET consent_until = ? WHERE message_id = ?`, time.Now().Add(-25*time.Hour).UnixMilli(), rec.ID)
	if n := expire(); n != 1 {
		t.Fatalf("expired %d", n)
	}
	if h.hold(rec.ID) != "" || queuedBytes() != 0 {
		t.Fatalf("after expiry: hold %q, %d bytes queued", h.hold(rec.ID), queuedBytes())
	}
	if n := h.count(`SELECT count(*) FROM outbound_rcpts WHERE message_id = ? AND status = 'failed'`, rec.ID); n != 1 {
		t.Fatalf("failed recipients %d", n)
	}
	if n := h.count(`SELECT count(*) FROM outbound_spam WHERE message_id = ? AND decision = 'rejected' AND decided_by = 0`, rec.ID); n != 1 {
		t.Fatalf("spam decision %d", n)
	}
	if n := h.count(`SELECT count(*) FROM audit_log WHERE action = 'outbound.held_expired' AND actor = 'system'`); n != 1 {
		t.Fatalf("audit %d", n)
	}
	if n := h.count(`SELECT count(*) FROM notices_items WHERE user_id = ? AND kind = 'held_rejected' AND body LIKE '%höchstens 7 Tage%'
		AND body LIKE '%Niemand hat ihren Inhalt angesehen%' AND body NOT LIKE '%Account notice%'`, h.alice.ID); n != 1 {
		t.Fatalf("statement of reasons %d", n)
	}
	if n := h.count(`SELECT count(*) FROM outbound_messages m JOIN outbound_rcpts r ON r.message_id = m.id
		WHERE m.source = 'dsn' AND r.rcpt = 'alice@example.test'`); n != 1 {
		t.Fatalf("DSN %d", n)
	}
	if n := expire(); n != 0 {
		t.Fatalf("expired twice: %d", n)
	}
	time.Sleep(200 * time.Millisecond)
	for _, m := range h.mx.received() {
		if strings.Contains(string(m.data), "Account notice") {
			t.Fatal("the expired message was delivered")
		}
	}
}

// Mail held only because the virus scanner failed is scanned again once
// the scanner answers: clean mail is released, infected mail stays held
// for a moderator with the new result.
func TestHeldScanErrorRescanned(t *testing.T) {
	h := setup(t, nil)
	h.env.Admin("root@example.test", pw)
	h.spamSet(func(s *SpamSettings) {
		s.ClamdAddr = "127.0.0.1:3310"
		s.BlockLimit = 0
		s.VirusOnError = VirusErrorHold
	})
	ctx := context.Background()
	verdict, scanErr := "", errors.New("clamd down")
	h.q.spam.setClamd(func(ctx context.Context, addr string, r io.Reader) (string, error) {
		io.Copy(io.Discard, r)
		return verdict, scanErr
	})
	clean, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, simpleMsg("alice@example.test", "x@remote.test", "clean one"))
	if err != nil || h.hold(clean.ID) != "held" {
		t.Fatalf("hold on scanner error: %v %q", err, h.hold(clean.ID))
	}
	infected, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, attachMsg("alice@example.test", "a.txt", "text/plain", []byte("eicar")))
	if err != nil || h.hold(infected.ID) != "held" {
		t.Fatalf("hold on scanner error: %v %q", err, h.hold(infected.ID))
	}
	// Still down: nothing changes.
	if n, err := h.q.rescanHeld(ctx); err != nil || n != 0 {
		t.Fatalf("rescan while down: %d %v", n, err)
	}
	if h.hold(clean.ID) != "held" || h.hold(infected.ID) != "held" {
		t.Fatal("released while the scanner is down")
	}
	// Back: the clean one goes, the infected one stays with its virus.
	calls := 0
	h.q.spam.setClamd(func(ctx context.Context, addr string, r io.Reader) (string, error) {
		b, _ := io.ReadAll(r)
		calls++
		if strings.Contains(string(b), "a.txt") {
			return "Eicar-Test-Signature", nil
		}
		return "", nil
	})
	if n, err := h.q.rescanHeld(ctx); err != nil || n != 1 {
		t.Fatalf("rescan: %d %v", n, err)
	}
	if h.hold(clean.ID) != "" || h.hold(infected.ID) != "held" {
		t.Fatalf("after rescan: clean %q, infected %q", h.hold(clean.ID), h.hold(infected.ID))
	}
	h.waitRcpt(clean.ID, "x@remote.test", func(s rcptState) bool { return s.status == "delivered" })
	if n := h.count(`SELECT count(*) FROM outbound_spam WHERE message_id = ? AND decision = '' AND virus = 'Eicar-Test-Signature'
		AND reasons NOT LIKE '%scan-error%'`, infected.ID); n != 1 {
		t.Fatalf("infected entry %d", n)
	}
	if n := h.count(`SELECT count(*) FROM audit_log WHERE action = 'outbound.held_rescan_released' AND target = ?`, fmt.Sprint(clean.ID)); n != 1 {
		t.Fatalf("audit %d", n)
	}
	// Rescanned once: the infected one is no longer a scanner-error hold.
	before := calls
	if n, err := h.q.rescanHeld(ctx); err != nil || n != 0 || calls != before {
		t.Fatalf("second rescan: %d %v, %d scans", n, err, calls-before)
	}
}

func TestHeldMaxDaysSetting(t *testing.T) {
	s := defaultSpamSettings(nil)
	if s.HeldMaxDays != 7 || s.HeldMaxDays*24 <= s.ConsentHours {
		t.Fatalf("default %d days, consent %d h", s.HeldMaxDays, s.ConsentHours)
	}
	s.HeldMaxDays = 0
	if errs := s.normalize(); errs != nil || s.HeldMaxDays != defaultHeldMaxDays {
		t.Fatalf("zero: %v %d", errs, s.HeldMaxDays)
	}
	s.HeldMaxDays = maxHeldDays + 1
	if errs := s.normalize(); errs["heldMaxDays"] == "" {
		t.Fatalf("over the bound: %v", errs)
	}
	env := defaultSpamSettings(func(k string) string {
		if k == "UPLANCEMAIL_OUTBOUND_SPAM_HELD_MAX_DAYS" {
			return "14"
		}
		return ""
	})
	if env.HeldMaxDays != 14 {
		t.Fatalf("env %d", env.HeldMaxDays)
	}
}
