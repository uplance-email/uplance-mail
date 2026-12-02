package booking

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"strings"
	"time"
	"unicode/utf8"

	_ "time/tzdata" // the visitor's and the page's zones on every platform
)

const brand = "Uplance Mail"

// Languages of the mails.
const (
	langDE = "de"
	langEN = "en"
)

// mailMsg is one generated mail: a plain-text body and an .ics attachment.
type mailMsg struct {
	to      string
	subject string
	body    string
	ics     []byte
	method  string // PUBLISH | CANCEL
}

// senderDomain is the system sender's domain ("" = none: no mail to
// visitors).
func (s *service) senderDomain(ctx context.Context) string {
	return s.st.SystemSenderDomain(ctx, s.a.Cfg.PublicURLHost())
}

// noticeDomain is the domain of the owner's notices (they are filed
// directly, so any name will do).
func (s *service) noticeDomain(ctx context.Context) string {
	if d := s.senderDomain(ctx); d != "" {
		return d
	}
	if s.a.Cfg.Hostname != "" {
		return s.a.Cfg.Hostname
	}
	return "localhost"
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// render builds the RFC 5322 message: multipart/mixed with the text and the
// calendar file.
func (m mailMsg) render(domain string, now time.Time) []byte {
	var b bytes.Buffer
	boundary := "b-" + randHex(12)
	fmt.Fprintf(&b, "From: %s <noreply@%s>\r\n", mime.QEncoding.Encode("utf-8", brand), domain)
	fmt.Fprintf(&b, "To: <%s>\r\n", m.to)
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", m.subject))
	fmt.Fprintf(&b, "Date: %s\r\n", now.UTC().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%s@%s>\r\n", randHex(12), domain)
	b.WriteString("Auto-Submitted: auto-generated\r\nX-Auto-Response-Suppress: All\r\nMIME-Version: 1.0\r\n")
	fmt.Fprintf(&b, "Content-Type: multipart/mixed; boundary=\"%s\"\r\n\r\n", boundary)
	fmt.Fprintf(&b, "--%s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", boundary)
	qp := quotedprintable.NewWriter(&b)
	_, _ = qp.Write([]byte(strings.ReplaceAll(m.body, "\n", "\r\n")))
	_ = qp.Close()
	b.WriteString("\r\n")
	if len(m.ics) > 0 {
		name := "invite.ics"
		if m.method == "CANCEL" {
			name = "cancel.ics"
		}
		fmt.Fprintf(&b, "--%s\r\nContent-Type: text/calendar; charset=utf-8; method=%s; name=\"%s\"\r\n", boundary, m.method, name)
		fmt.Fprintf(&b, "Content-Disposition: attachment; filename=\"%s\"\r\nContent-Transfer-Encoding: base64\r\n\r\n", name)
		enc := base64.StdEncoding.EncodeToString(m.ics)
		for len(enc) > 76 {
			b.WriteString(enc[:76] + "\r\n")
			enc = enc[76:]
		}
		b.WriteString(enc + "\r\n")
	}
	fmt.Fprintf(&b, "--%s--\r\n", boundary)
	return b.Bytes()
}

// ---------------------------------------------------------------- iCalendar

// event is what goes into an .ics file.
type event struct {
	uid         string
	start, end  time.Time
	summary     string
	location    string
	description string
	cancelled   bool
}

// ics is a one-event calendar (METHOD PUBLISH, or CANCEL with the same UID
// and a higher SEQUENCE). Times are UTC; every calendar app converts them.
func (e event) ics(now time.Time) []byte {
	var b strings.Builder
	line := func(s string) { b.WriteString(foldICS(s)) }
	const f = "20060102T150405Z"
	method, status, seq := "PUBLISH", "CONFIRMED", "0"
	if e.cancelled {
		method, status, seq = "CANCEL", "CANCELLED", "1"
	}
	line("BEGIN:VCALENDAR")
	line("VERSION:2.0")
	line("PRODID:-//Uplance Mail//Booking pages//EN")
	line("CALSCALE:GREGORIAN")
	line("METHOD:" + method)
	line("BEGIN:VEVENT")
	line("UID:" + e.uid)
	line("DTSTAMP:" + now.UTC().Format(f))
	line("DTSTART:" + e.start.UTC().Format(f))
	line("DTEND:" + e.end.UTC().Format(f))
	line("SEQUENCE:" + seq)
	line("STATUS:" + status)
	line("SUMMARY:" + escICS(e.summary))
	if e.location != "" {
		line("LOCATION:" + escICS(e.location))
	}
	if e.description != "" {
		line("DESCRIPTION:" + escICS(e.description))
	}
	line("TRANSP:OPAQUE")
	line("END:VEVENT")
	line("END:VCALENDAR")
	return []byte(b.String())
}

// escICS escapes a TEXT value (RFC 5545 3.3.11).
func escICS(s string) string {
	r := strings.NewReplacer(`\`, `\\`, ";", `\;`, ",", `\,`, "\r\n", `\n`, "\n", `\n`, "\r", `\n`)
	return r.Replace(s)
}

// foldICS ends a content line with CRLF, folded at 75 octets without
// splitting a UTF-8 sequence.
func foldICS(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		l := utf8.RuneLen(r)
		if n+l > 75 {
			b.WriteString("\r\n ")
			n = 1
		}
		b.WriteRune(r)
		n += l
	}
	b.WriteString("\r\n")
	return b.String()
}

// ---------------------------------------------------------------- texts

var (
	weekdaysDE = [...]string{"Sonntag", "Montag", "Dienstag", "Mittwoch", "Donnerstag", "Freitag", "Samstag"}
	monthsDE   = [...]string{"Januar", "Februar", "März", "April", "Mai", "Juni", "Juli", "August", "September", "Oktober", "November", "Dezember"}
)

// when is the slot in the zone, e.g. "Dienstag, 3. März 2026, 14:00–14:30 Uhr
// (Europe/Berlin)" or "Tuesday, 3 March 2026, 14:00–14:30 (Europe/Berlin)".
func when(start, end time.Time, zone, lang string) string {
	loc, err := time.LoadLocation(zone)
	if err != nil || zone == "" {
		loc, zone = time.UTC, "UTC"
	}
	s, e := start.In(loc), end.In(loc)
	if lang == langEN {
		return fmt.Sprintf("%s, %d %s %d, %s–%s (%s)", s.Weekday(), s.Day(), s.Month(), s.Year(), s.Format("15:04"), e.Format("15:04"), zone)
	}
	return fmt.Sprintf("%s, %d. %s %d, %s–%s Uhr (%s)", weekdaysDE[s.Weekday()], s.Day(), monthsDE[s.Month()-1], s.Year(),
		s.Format("15:04"), e.Format("15:04"), zone)
}

// shortDate is the date for subjects: "3.3.2026" or "3 Mar 2026".
func shortDate(t time.Time, zone, lang string) string {
	loc, err := time.LoadLocation(zone)
	if err != nil {
		loc = time.UTC
	}
	t = t.In(loc)
	if lang == langEN {
		return t.Format("2 Jan 2006, 15:04")
	}
	return t.Format("2.1.2006, 15:04")
}

// visitorMail is the text of a mail to the visitor: kind "confirm",
// "remind" or "cancel". It carries the page's title and location, the time
// and the cancel link: nothing the visitor typed (the form cannot be used
// to send text to someone else).
func visitorMail(kind, lang string, b *bookingInfo, cancelURL string, byOwner bool) (subject, body string) {
	w := when(b.start, b.end, b.tz, lang)
	date := shortDate(b.start, b.tz, lang)
	var sb strings.Builder
	if lang == langEN {
		switch kind {
		case "confirm":
			subject = "Appointment confirmed: " + b.title + ", " + date
			sb.WriteString("Your appointment is booked.\n\n")
		case "remind":
			subject = "Reminder: " + b.title + ", " + date
			sb.WriteString("A reminder of your appointment.\n\n")
		case "cancel":
			subject = "Appointment cancelled: " + b.title + ", " + date
			if byOwner {
				sb.WriteString("Your appointment was cancelled by the host.\n\n")
			} else {
				sb.WriteString("Your appointment is cancelled.\n\n")
			}
		}
		sb.WriteString(b.title + "\n" + w + "\n")
		if b.location != "" && kind != "cancel" {
			sb.WriteString("Location: " + b.location + "\n")
		}
		switch kind {
		case "confirm":
			sb.WriteString("\nThe attached calendar file adds it to your calendar.\n\nCancel the appointment: " + cancelURL + "\n")
		case "remind":
			sb.WriteString("\nTo cancel, use the link in your confirmation mail.\n")
		case "cancel":
			sb.WriteString("\nThe attached calendar file removes it from your calendar.\n")
		}
		sb.WriteString("\nYou receive this message because this address was entered on a booking page at " + brand +
			". If you did not book anything, cancel with the link in the confirmation. We delete the address after the appointment.\n\n" +
			"This message was sent automatically; replies are not read.\n")
		return subject, sb.String()
	}
	switch kind {
	case "confirm":
		subject = "Termin bestätigt: " + b.title + ", " + date
		sb.WriteString("Ihr Termin ist gebucht.\n\n")
	case "remind":
		subject = "Erinnerung: " + b.title + ", " + date
		sb.WriteString("Wir erinnern Sie an Ihren Termin.\n\n")
	case "cancel":
		subject = "Termin abgesagt: " + b.title + ", " + date
		if byOwner {
			sb.WriteString("Ihr Termin wurde vom Gastgeber abgesagt.\n\n")
		} else {
			sb.WriteString("Ihr Termin ist abgesagt.\n\n")
		}
	}
	sb.WriteString(b.title + "\n" + w + "\n")
	if b.location != "" && kind != "cancel" {
		sb.WriteString("Ort: " + b.location + "\n")
	}
	switch kind {
	case "confirm":
		sb.WriteString("\nMit der Kalenderdatei im Anhang tragen Sie den Termin in Ihren Kalender ein.\n\nTermin absagen: " + cancelURL + "\n")
	case "remind":
		sb.WriteString("\nAbsagen können Sie über den Link in Ihrer Bestätigung.\n")
	case "cancel":
		sb.WriteString("\nMit der Kalenderdatei im Anhang entfernen Sie den Termin aus Ihrem Kalender.\n")
	}
	sb.WriteString("\nSie erhalten diese Nachricht, weil diese Adresse auf einer Buchungsseite bei " + brand +
		" angegeben wurde. Wenn Sie nichts gebucht haben, sagen Sie den Termin über den Link in der Bestätigung ab. Wir löschen die Adresse nach dem Termin.\n\n" +
		"Diese Nachricht wurde automatisch versandt; Antworten werden nicht gelesen.\n")
	return subject, sb.String()
}

// ownerNew is the owner's notice of a new booking (sealed into their inbox).
func ownerNew(lang string, b *bookingInfo, d Details, manageURL string) (subject, body string) {
	w := when(b.start, b.end, b.pageTZ, lang)
	date := shortDate(b.start, b.pageTZ, lang)
	note := strings.TrimSpace(d.Note)
	if lang == langEN {
		subject = "New booking: " + b.title + ", " + date
		body = "Someone booked an appointment on your booking page \"" + b.title + "\".\n\n" + w + "\n" +
			"Name: " + d.Name + "\nE-mail: " + d.Email + "\n"
		if note != "" {
			body += "Note:\n" + note + "\n"
		}
		body += "\nThe attached calendar file adds the appointment to your calendar. Manage your bookings: " + manageURL + "\n\n" +
			"The name, address and note are sealed to your key; the server keeps the address readable only until the appointment is over, for the mails to this person.\n"
		return subject, body
	}
	subject = "Neue Buchung: " + b.title + ", " + date
	body = "Über deine Buchungsseite „" + b.title + "“ wurde ein Termin gebucht.\n\n" + w + "\n" +
		"Name: " + d.Name + "\nE-Mail: " + d.Email + "\n"
	if note != "" {
		body += "Notiz:\n" + note + "\n"
	}
	body += "\nMit der Kalenderdatei im Anhang trägst du den Termin in deinen Kalender ein. Buchungen verwalten: " + manageURL + "\n\n" +
		"Name, Adresse und Notiz sind mit deinem Schlüssel versiegelt; lesbar hält der Server nur die Adresse und nur bis zum Ende des Termins, für die Mails an diese Person.\n"
	return subject, body
}

// ownerCancelled is the owner's notice of a cancellation.
func ownerCancelled(lang string, b *bookingInfo, byOwner bool, manageURL string) (subject, body string) {
	w := when(b.start, b.end, b.pageTZ, lang)
	date := shortDate(b.start, b.pageTZ, lang)
	if lang == langEN {
		subject = "Booking cancelled: " + b.title + ", " + date
		who := "The person who booked it cancelled the appointment."
		if byOwner {
			who = "You cancelled the appointment; the person who booked it was told."
		}
		body = who + "\n\n" + b.title + "\n" + w + "\n\nThe attached calendar file removes it from your calendar. Your bookings: " + manageURL + "\n"
		return subject, body
	}
	subject = "Buchung abgesagt: " + b.title + ", " + date
	who := "Die buchende Person hat den Termin abgesagt."
	if byOwner {
		who = "Du hast den Termin abgesagt; die buchende Person wurde benachrichtigt."
	}
	body = who + "\n\n" + b.title + "\n" + w + "\n\nMit der Kalenderdatei im Anhang entfernst du ihn aus deinem Kalender. Deine Buchungen: " + manageURL + "\n"
	return subject, body
}
