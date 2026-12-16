package outbound

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"strings"
	"time"

	"github.com/emersion/go-message/textproto"

	"uplancemail/internal/store"
)

// dsnRcpt is one recipient section of a delivery status notification.
type dsnRcpt struct {
	Rcpt        string
	Action      string // "failed" or "delayed"
	Status      string // enhanced status code
	Code        int
	Diag        string
	RemoteMTA   string
	LastAttempt time.Time
	RetryUntil  time.Time // delayed only
}

// buildDSN renders an RFC 3464 report for m about rcpts (all with the same
// action) and stages it in the store.
func (q *Queue) buildDSN(ctx context.Context, m *qmessage, rcpts []dsnRcpt) (*store.Prepared, error) {
	var hdr bytes.Buffer
	if m.BlobID != 0 {
		if f, err := q.st.OpenBlob(ctx, m.BlobID); err == nil {
			h, err := textproto.ReadHeader(bufio.NewReader(io.LimitReader(f, 256<<10)))
			f.Close()
			if err == nil {
				h.Del("Bcc")
				textproto.WriteHeader(&crlfWriter{w: &hdr}, h)
			}
		}
	}
	raw := renderDSN(q.opts.Hostname, m, rcpts, hdr.Bytes(), q.now())
	return q.st.PrepareMessage(ctx, bytes.NewReader(raw))
}

func renderDSN(host string, m *qmessage, rcpts []dsnRcpt, origHeader []byte, now time.Time) []byte {
	var rb [12]byte
	rand.Read(rb[:])
	boundary := "=_dsn_" + hex.EncodeToString(rb[:])
	delayed := rcpts[0].Action == "delayed"
	// RFC 6533: a report about an internationalized recipient is a
	// message/global-delivery-status, which may name it raw ("utf-8"
	// address type); one about ASCII recipients stays as it was.
	global := false
	for _, r := range rcpts {
		global = global || store.UTF8LocalPart(r.Rcpt)
	}
	reportType := "delivery-status"
	if global {
		reportType = "global-delivery-status"
	}

	var b bytes.Buffer
	w := func(format string, args ...any) { fmt.Fprintf(&b, format, args...); b.WriteString("\r\n") }
	subject := "Undelivered Mail Returned to Sender"
	if delayed {
		subject = "Delivery Status Notification (Delay)"
	}
	if m.Subject != "" {
		subject += ": " + m.Subject
	}
	w("From: %s <MAILER-DAEMON@%s>", mime.QEncoding.Encode("utf-8", "Mail Delivery System"), host)
	w("To: <%s>", m.MailFrom)
	w("Subject: %s", mime.QEncoding.Encode("utf-8", oneLineUTF8(subject)))
	w("Date: %s", now.Format(time.RFC1123Z))
	w("Message-ID: <%s>", newMessageID(host))
	// Same guard as the vacation reply (rules/vacation.go): the ID goes into
	// header lines, so it may not carry brackets or line breaks.
	if m.MsgID != "" && !strings.ContainsAny(m.MsgID, "<>\r\n") {
		w("In-Reply-To: <%s>", m.MsgID)
		w("References: <%s>", m.MsgID)
	}
	w("Auto-Submitted: auto-replied")
	w("MIME-Version: 1.0")
	w("Content-Type: multipart/report; report-type=%s;\r\n\tboundary=\"%s\"", reportType, boundary)
	w("")
	w("This is a MIME-encapsulated message.")
	w("")

	// Part 1: for humans.
	w("--%s", boundary)
	w("Content-Type: text/plain; charset=utf-8")
	w("Content-Transfer-Encoding: 8bit")
	w("Content-Description: Notification")
	w("")
	w("This is the mail system at %s.", host)
	w("")
	if delayed {
		w("Your message could not be delivered yet to the recipients below.")
		w("The mail system will keep trying until %s.", rcpts[0].RetryUntil.UTC().Format(time.RFC1123))
		w("You do not need to send it again.")
	} else {
		w("I'm sorry to have to inform you that your message could not")
		w("be delivered to one or more recipients.")
	}
	w("")
	for _, r := range rcpts {
		w("<%s>: %s", r.Rcpt, r.Diag)
	}
	w("")
	if m.Subject != "" {
		w("Subject of your message: %s", oneLineUTF8(m.Subject))
	}
	w("")

	// Part 2: machine-readable status (RFC 3464).
	w("--%s", boundary)
	w("Content-Type: message/%s", reportType)
	w("Content-Description: Delivery report")
	w("")
	w("Reporting-MTA: dns; %s", host)
	w("X-Uplance-Queue-ID: %d", m.ID)
	w("Arrival-Date: %s", m.CreatedAt.Format(time.RFC1123Z))
	for _, r := range rcpts {
		w("")
		addrType := "rfc822"
		if store.UTF8LocalPart(r.Rcpt) {
			addrType = "utf-8"
		}
		w("Final-Recipient: %s; %s", addrType, r.Rcpt)
		w("Action: %s", r.Action)
		w("Status: %s", r.Status)
		if r.RemoteMTA != "" {
			w("Remote-MTA: dns; %s", r.RemoteMTA)
		}
		if r.Code > 0 {
			w("Diagnostic-Code: smtp; %s", r.Diag)
		} else {
			w("Diagnostic-Code: X-Uplance; %s", r.Diag)
		}
		w("Last-Attempt-Date: %s", r.LastAttempt.Format(time.RFC1123Z))
		if !r.RetryUntil.IsZero() {
			w("Will-Retry-Until: %s", r.RetryUntil.Format(time.RFC1123Z))
		}
	}
	w("")

	// Part 3: the original header (not the body: privacy and size).
	if len(origHeader) > 0 {
		w("--%s", boundary)
		if global && !isASCII(string(origHeader)) {
			w("Content-Type: message/global-headers") // RFC 6533 6.3: raw UTF-8 fields
		} else {
			w("Content-Type: text/rfc822-headers")
		}
		w("Content-Description: Undelivered Message Headers")
		w("")
		b.Write(origHeader)
	}
	w("--%s--", boundary)
	return b.Bytes()
}

// oneLineUTF8 collapses whitespace but keeps non-ASCII text.
func oneLineUTF8(s string) string {
	return truncate(strings.Join(strings.Fields(s), " "), 300)
}
