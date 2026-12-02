package jobs

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"strings"
	"time"
	"unicode"

	"uplancemail/internal/submit"
)

// confirmTimeout bounds queueing one confirmation (off the request).
const confirmTimeout = 30 * time.Second

// confirm queues a short plain-text confirmation to the applicant from the
// system sender (noreply@ of store.SystemSenderDomain), off the request: the
// answer of the form neither waits for it nor depends on it. Only a stored
// (first) application gets one; honeypot hits and repeats do not. Besides
// the posting's title it carries only the applicant's name (one line, at
// most MaxName runes), never the message or links, so the form cannot be
// used to send arbitrary text. Without outbound mail or a verified platform
// domain it is skipped with a log line.
func (s *service) confirm(ctx context.Context, to, name, title string) {
	ctx = context.WithoutCancel(ctx)
	domain := s.st.SystemSenderDomain(ctx, s.a.Cfg.PublicURLHost())
	if !s.a.Outbound.Available() || domain == "" {
		s.log.Info("jobs: no system sender, application confirmation skipped")
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(ctx, confirmTimeout)
		defer cancel()
		if err := s.sendConfirmation(ctx, domain, to, name, title); err != nil {
			s.log.Warn("jobs: application confirmation not queued", "err", err)
		}
	}()
}

// confirmationText is the subject and body, German first (du, like the
// /jobs pages), then English.
func confirmationText(name, title string) (string, string) {
	name = safeLine(name, MaxName)
	title = safeLine(title, 200)
	hello, hi := "Hallo,", "Hello,"
	if name != "" {
		hello, hi = "Hallo "+name+",", "Hello "+name+","
	}
	subject := "Deine Bewerbung ist eingegangen / Your application was received"
	body := hello + "\n\n" +
		"vielen Dank für deine Bewerbung als „" + title + "“. Sie ist bei uns eingegangen; unser Team antwortet dir per E-Mail.\n\n" +
		"Wir löschen eine Bewerbung 6 Monate nach einer Absage und jede Bewerbung spätestens 12 Monate nach der letzten Änderung.\n\n" +
		"Diese Nachricht wurde automatisch versandt.\n\n" +
		"----------------------------------------\n\n" +
		hi + "\n\n" +
		"thank you for applying for \"" + title + "\". We have received your application; our team will reply by e-mail.\n\n" +
		"We delete an application 6 months after a rejection and any application at the latest 12 months after its last change.\n\n" +
		"This message was sent automatically.\n\n" +
		"Uplance Mail\n"
	return subject, body
}

// safeLine is s on one line without control characters, at most max runes.
func safeLine(s string, max int) string {
	s = oneLine(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s))
	if r := []rune(s); len(r) > max {
		s = strings.TrimSpace(string(r[:max]))
	}
	return s
}

func (s *service) sendConfirmation(ctx context.Context, domain, to, name, title string) error {
	subject, body := confirmationText(name, title)
	from := "noreply@" + domain
	var rnd [12]byte
	_, _ = rand.Read(rnd[:])
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s <%s>\r\n", mime.QEncoding.Encode("utf-8", "Uplance Mail"), from)
	fmt.Fprintf(&b, "To: <%s>\r\n", to)
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", subject))
	fmt.Fprintf(&b, "Date: %s\r\n", s.now().UTC().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s@%s>\r\n", hex.EncodeToString(rnd[:]), domain)
	b.WriteString("Auto-Submitted: auto-generated\r\nX-Auto-Response-Suppress: All\r\nMIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	qp := quotedprintable.NewWriter(&b)
	_, _ = qp.Write([]byte(strings.ReplaceAll(body, "\n", "\r\n")))
	_ = qp.Close()
	p, err := s.st.PrepareMessage(ctx, &b)
	if err != nil {
		return err
	}
	defer p.Close()
	_, err = s.a.Outbound.Submit(ctx, submit.Submission{Kind: submit.KindSystem, MailFrom: from, Rcpts: []string{to},
		Message: p, Source: "jobs"})
	return err
}
