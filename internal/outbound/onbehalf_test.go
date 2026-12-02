package outbound

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// Booking mail (submit.SourceBooking) is system mail on behalf of a user:
// the account's checks apply, it is scanned, its bounces count, and the
// visitor's address is masked once done.
func TestOnBehalfBookingMail(t *testing.T) {
	h := setup(t, nil)
	ctx := context.Background()
	send := func(raw string) (int64, error) {
		var rec submit.Receipt
		err := h.st.Write(ctx, func(tx *store.Tx) error {
			var err error
			rec, err = h.q.SubmitTx(ctx, tx, submit.Submission{Kind: submit.KindSystem, UserID: h.alice.ID, MailFrom: "",
				Rcpts: []string{"visitor@remote.test"}, Message: h.prepare(raw), Source: submit.SourceBooking})
			return err
		})
		h.q.Wake()
		return rec.ID, err
	}
	clean := simpleMsg("noreply@example.test", "visitor@remote.test", "Please confirm")
	id, err := send(clean)
	if err != nil {
		t.Fatal(err)
	}
	var rcpt, status string
	waitFor(t, "booking mail delivered", func() bool {
		h.st.Reader().QueryRowContext(ctx, `SELECT rcpt, status FROM outbound_rcpts WHERE message_id = ?`, id).Scan(&rcpt, &status)
		return status == "delivered"
	})
	if rcpt != "…@remote.test" || len(h.mx.received()) != 1 {
		t.Fatalf("recipient kept: %q", rcpt)
	}

	// Spam is scanned like the user's own mail (held in the background).
	held, err := send(holdMsg("noreply@example.test"))
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "booking spam held", func() bool { return h.hold(held) == "held" })

	// A flagged, suspended or inactive account sends none.
	h.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO outbound_flags (user_id, reason, bounces, sent, flagged_at, cleared_at) VALUES (?, 'bounces', 1, 1, ?, 0)`,
			h.alice.ID, time.Now().UnixMilli())
		return err
	})
	var le *submit.LimitError
	if _, err := send(clean); !errors.As(err, &le) {
		t.Fatalf("flagged: %v", err)
	}
	h.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE outbound_flags SET cleared_at = 1`)
		if err == nil {
			_, err = tx.ExecContext(ctx, `INSERT INTO outbound_spam_suspensions (user_id, reason, suspended_at, cleared_at) VALUES (?, 'test', ?, 0)`,
				h.alice.ID, time.Now().UnixMilli())
		}
		return err
	})
	var se *SpamError
	if _, err := send(clean); !errors.As(err, &se) {
		t.Fatalf("suspended: %v", err)
	}
	h.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE outbound_spam_suspensions SET cleared_at = 1`)
		return err
	})
	suspended := store.UserSuspended
	h.st.UpdateUser(ctx, h.alice.ID, store.UserUpdate{Status: &suspended})
	if _, err := send(clean); !errors.Is(err, submit.ErrSenderRefused) {
		t.Fatalf("inactive account: %v", err)
	}
}

func TestScanText(t *testing.T) {
	h := setup(t, nil)
	ctx := context.Background()
	if refuse, _, err := h.q.ScanText(ctx, h.alice.ID, "Erstgespräch", "Kurz kennenlernen, 30 Minuten."); err != nil || refuse {
		t.Fatalf("plain text refused: %v %v", refuse, err)
	}
	body := "Your PayPal account has been suspended. Verify your account and enter your password: http://198.51.100.7/paypal/login"
	if refuse, reasons, _ := h.q.ScanText(ctx, h.alice.ID, "Konto gesperrt", body); !refuse {
		t.Fatalf("spam text accepted: %v", reasons)
	}
}

// Review N1: booking request mails go to addresses nobody verified. Ten
// bouncing requests must not flag the owner nor use their send quota, the
// owner's own mail still goes out, and the owner gets no failure events.
func TestBookingRequestBouncesDoNotFlagTheOwner(t *testing.T) {
	h := setup(t, nil, apptest.WithEnv("UPLANCEMAIL_OUTBOUND_BOUNCE_MIN", "2"), apptest.WithEnv("UPLANCEMAIL_OUTBOUND_HOLD_FLAGGED", "true"))
	ctx := context.Background()
	sub := h.env.App.Bus.Subscribe(h.alice.ID, 256)
	defer sub.Close()
	for i := 0; i < 10; i++ {
		rcpt := fmt.Sprintf("perm%d@remote.test", i)
		err := h.st.Write(ctx, func(tx *store.Tx) error {
			_, err := h.q.SubmitTx(ctx, tx, submit.Submission{Kind: submit.KindSystem, UserID: h.alice.ID, MailFrom: "",
				Rcpts: []string{rcpt}, Message: h.prepare(simpleMsg("noreply@example.test", rcpt, "Please confirm")), Source: submit.SourceBookingRequest})
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	h.q.Wake()
	waitFor(t, "request bounces recorded", func() bool {
		return h.count(`SELECT count(*) FROM outbound_rcpts WHERE status = 'failed'`) == 10
	})
	if n := h.count(`SELECT count(*) FROM outbound_flags`); n != 0 {
		t.Fatalf("owner flagged by request bounces: %d", n)
	}
	n, err := h.st.CountRateEvents(ctx, submit.BookingBounceBucket(h.alice.ID), time.Now().Add(-time.Hour))
	if err != nil || n != 10 {
		t.Fatalf("booking bounce bucket = %d %v", n, err)
	}
	if n, _ := h.st.CountRateEvents(ctx, sendBucket(h.alice.ID), time.Now().Add(-time.Hour)); n != 0 {
		t.Fatalf("request mails charged to the owner's send limits: %d", n)
	}
	if n := h.count(`SELECT count(*) FROM outbound_rcpts WHERE rcpt LIKE 'perm%'`); n != 0 {
		t.Fatalf("bounced visitor addresses kept: %d", n)
	}
	if _, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, simpleMsg("alice@example.test", "x@remote.test", "hi")); err != nil {
		t.Fatalf("owner's own mail refused: %v", err)
	}
	for {
		select {
		case ev := <-sub.C:
			if ev.Type == EventFailed || ev.Type == EventDelayed {
				t.Fatalf("owner got %s for a request mail", ev.Type)
			}
			continue
		default:
		}
		break
	}
}

// Review N3: a booking mail refused while held keeps no address, and
// remote diagnostics are masked.
func TestBookingMaskOnFailAndDiagnostics(t *testing.T) {
	h := setup(t, nil)
	ctx := context.Background()
	var rec submit.Receipt
	err := h.st.Write(ctx, func(tx *store.Tx) error {
		var err error
		rec, err = h.q.SubmitTx(ctx, tx, submit.Submission{Kind: submit.KindSystem, UserID: h.alice.ID, MailFrom: "",
			Rcpts: []string{"Grace.Hopper@remote.test"}, Message: h.prepare(holdMsg("noreply@example.test")), Source: submit.SourceBooking})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	h.q.Wake()
	waitFor(t, "held", func() bool { return h.hold(rec.ID) == "held" })
	if err := h.st.Write(ctx, func(tx *store.Tx) error {
		return h.q.failQueued(ctx, tx, rec.ID, "550 <grace.hopper@remote.test>: rejected", nil)
	}); err != nil {
		t.Fatal(err)
	}
	var rcpt, diag string
	h.st.Reader().QueryRowContext(ctx, `SELECT rcpt, last_error FROM outbound_rcpts WHERE message_id = ?`, rec.ID).Scan(&rcpt, &diag)
	if rcpt != "…@remote.test" || strings.Contains(strings.ToLower(diag), "grace") {
		t.Fatalf("after the reject: %q %q", rcpt, diag)
	}
	if got := maskAddress("550 5.1.1 <Grace.Hopper@Remote.test>: user grace.hopper unknown", "grace.hopper@remote.test"); strings.Contains(strings.ToLower(got), "grace") {
		t.Fatalf("diagnostic not masked: %q", got)
	}
}
