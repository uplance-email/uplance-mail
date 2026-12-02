package outbound

import (
	"context"
	"errors"
	"testing"
	"time"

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
