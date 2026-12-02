package mailmsg

import (
	"fmt"
	"strings"
	"testing"
)

func nested(depth int) string {
	var b strings.Builder
	b.WriteString("Subject: nested\r\nContent-Type: multipart/mixed; boundary=\"b0\"\r\n\r\n")
	for i := range depth {
		fmt.Fprintf(&b, "--b%d\r\nContent-Type: multipart/mixed; boundary=\"b%d\"\r\n\r\n", i, i+1)
	}
	fmt.Fprintf(&b, "--b%d\r\nContent-Type: text/plain\r\n\r\ndeepbody marker\r\n--b%d--\r\n", depth, depth)
	for i := depth - 1; i >= 0; i-- {
		fmt.Fprintf(&b, "--b%d--\r\n", i)
	}
	return b.String()
}

// Text below the parsed MIME depth, and inside attached messages, is in
// the search text.
func TestSearchTextDeepAndAttachedMessages(t *testing.T) {
	for _, depth := range []int{5, maxDepth + 1, 60, 2000} {
		m := ParseMeta(strings.NewReader(nested(depth)))
		if !strings.Contains(m.Text, "deepbody marker") {
			t.Errorf("depth %d: text %.120q", depth, m.Text)
		}
		if len(m.Text) > MaxIndexText {
			t.Errorf("depth %d: %d bytes of text", depth, len(m.Text))
		}
	}

	msg := "Subject: outer\r\nContent-Type: message/rfc822\r\n\r\n" +
		"Subject: inner one\r\nContent-Type: message/rfc822\r\n\r\n" +
		"Subject: inner two\r\nContent-Type: text/plain\r\n\r\ndeepest words\r\n"
	m := ParseMeta(strings.NewReader(msg))
	for _, want := range []string{"deepest words", "inner one", "inner two"} {
		if !strings.Contains(m.Text, want) {
			t.Errorf("rfc822: %q not in %q", want, m.Text)
		}
	}
	if !m.HasAttachments {
		t.Error("an attached message is still an attachment")
	}
	fwd := "Subject: fwd\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n" +
		"--x\r\nContent-Type: text/plain\r\n\r\nsee below\r\n" +
		"--x\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename=orig.eml\r\n\r\n" +
		"Subject: original\r\nContent-Type: multipart/alternative; boundary=y\r\n\r\n" +
		"--y\r\nContent-Type: text/plain\r\n\r\nforwarded plain\r\n--y\r\nContent-Type: text/html\r\n\r\n<p>forwarded html</p>\r\n--y--\r\n" +
		"--x--\r\n"
	m = ParseMeta(strings.NewReader(fwd))
	if !strings.Contains(m.Text, "forwarded plain") || !strings.Contains(m.Text, "see below") {
		t.Errorf("forwarded: %q", m.Text)
	}
	if len(m.AttachmentNames) != 1 || m.AttachmentNames[0] != "orig.eml" {
		t.Errorf("attachments %v", m.AttachmentNames)
	}
	// The display body keeps the attached message as an attachment.
	b, err := ParseBody(strings.NewReader(fwd))
	if err != nil || len(b.Attachments) != 1 || strings.Contains(b.Text, "forwarded") {
		t.Errorf("ParseBody: %+v %v", b, err)
	}
	// The part budget still holds: many parts, every one walked once.
	var many strings.Builder
	many.WriteString("Content-Type: multipart/mixed; boundary=m\r\n\r\n")
	for i := range 3 * maxParts {
		fmt.Fprintf(&many, "--m\r\nContent-Type: message/rfc822\r\n\r\nSubject: s%d\r\n\r\nw%d\r\n", i, i)
	}
	many.WriteString("--m--\r\n")
	if m := ParseMeta(strings.NewReader(many.String())); strings.Contains(m.Text, fmt.Sprintf("w%d", maxParts)) {
		t.Error("part budget exceeded")
	}
}

// Invalid UTF-8 (raw Latin-1 headers, Latin-1 bodies labelled UTF-8 or
// with an unknown charset) is read as Windows-1252, not shown as U+FFFD.
func TestEightBitFallback(t *testing.T) {
	latin := func(s string) string {
		b := make([]byte, 0, len(s))
		for _, r := range s {
			b = append(b, byte(r))
		}
		return string(b)
	}
	msg := latin("From: Jürgen Müller <j@example.org>\r\nSubject: Grüße aus Köln \u0080\r\n" + // U+0080: the byte 0x80, € in Windows-1252
		"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\nGrüße, schön\r\n")
	m := ParseMeta(strings.NewReader(msg))
	if m.Subject != "Grüße aus Köln €" {
		t.Errorf("subject %q", m.Subject)
	}
	if len(m.From) != 1 || m.From[0].Name != "Jürgen Müller" || m.From[0].Email != "j@example.org" {
		t.Errorf("from %+v", m.From)
	}
	if !strings.Contains(m.Text, "Grüße, schön") || strings.Contains(m.Text, "�") {
		t.Errorf("text %q", m.Text)
	}
	if !strings.HasPrefix(m.Preview, "Grüße") {
		t.Errorf("preview %q", m.Preview)
	}
	unknown := latin("Subject: x\r\nContent-Type: text/plain; charset=x-nonexistent-42\r\n\r\ncafé\r\n")
	b, err := ParseBody(strings.NewReader(unknown))
	if err != nil || !strings.Contains(b.Text, "café") {
		t.Errorf("unknown charset: %q %v", b.Text, err)
	}
	// Valid UTF-8 is untouched, also next to a stray byte.
	if got := ToUTF8("ok ü \xfc €"); got != "ok ü ü €" {
		t.Errorf("mixed: %q", got)
	}
}
