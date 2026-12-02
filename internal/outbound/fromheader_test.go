package outbound

import (
	"errors"
	"io"
	"testing"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"

	"uplancemail/internal/apptest"
	"uplancemail/internal/submit"
)

// A second From or Sender header is refused at submission (audit: only the
// first From was checked against the account, and the message went out
// DKIM-signed for the account's domain with both).
func TestSubmitRefusesRepeatedFromOrSender(t *testing.T) {
	h := setup(t, nil)
	head := "To: x@remote.test\r\nSubject: wire\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nPay.\r\n"
	for name, hdr := range map[string]string{
		"foreign second From": "From: Alice <alice@example.test>\r\nFrom: CEO <ceo@bank.test>\r\n",
		"own address twice":   "From: alice@example.test\r\nFrom: Alice <alice@example.test>\r\n",
		"two Sender":          "From: alice@example.test\r\nSender: alice@example.test\r\nSender: alice@example.test\r\n",
		"foreign Sender":      "From: alice@example.test\r\nSender: x@remote.test\r\n",
	} {
		if _, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, hdr+head); !errors.Is(err, submit.ErrSenderRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, "From: Alice <alice@example.test>\r\nSender: alice@example.test\r\n"+head); err != nil {
		t.Errorf("one From and one Sender: %v", err)
	}
}

// The same over SMTP submission: the second From is refused at the end of DATA.
func TestSubmissionSMTPRefusesSecondFrom(t *testing.T) {
	h := setup(t, nil)
	c, err := smtp.DialStartTLS(h.env.App.Addr("submission"), h.env.TLSClientConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Auth(sasl.NewPlainClient("", "alice@example.test", pw)); err != nil {
		t.Fatal(err)
	}
	if err := c.Mail("alice@example.test", nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Rcpt("x@remote.test", nil); err != nil {
		t.Fatal(err)
	}
	w, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(w, "From: Alice <alice@example.test>\r\nFrom: CEO <ceo@bank.test>\r\nTo: x@remote.test\r\nSubject: wire\r\n\r\nPay.\r\n")
	var se *smtp.SMTPError
	if err := w.Close(); !errors.As(err, &se) || se.Code/100 != 5 {
		t.Fatalf("second From over SMTP: %v", err)
	}
}

// A successful AUTH lifts the greeting deadline: the session then outlives
// it (TestSubmissionGreetingUntilAuth has the other side).
func TestSubmissionLoginLiftsGreetingDeadline(t *testing.T) {
	h := setup(t, nil, apptest.WithEnv("UPLANCEMAIL_OUTBOUND_SUBMISSION_GREETING_TIMEOUT", "2s"))
	c, err := smtp.DialStartTLS(h.env.App.Addr("submission"), h.env.TLSClientConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Auth(sasl.NewPlainClient("", "alice@example.test", pw)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2500 * time.Millisecond)
	if err := c.Noop(); err != nil {
		t.Fatalf("logged-in session dropped at the greeting timeout: %v", err)
	}
}
