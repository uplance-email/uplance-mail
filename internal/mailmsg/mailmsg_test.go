package mailmsg

import (
	"io"
	"strings"
	"testing"
)

const multipart = "From: =?utf-8?q?J=C3=BCrgen?= <j@example.org>\r\n" +
	"To: a@casacloner.com, Bob <b@uplance.cloud>\r\n" +
	"Subject: =?utf-8?b?R3LDvMOfZQ==?=\r\n" +
	"Date: Tue, 24 Nov 2026 10:00:00 +0100\r\n" +
	"Message-ID: <m2@example.org>\r\n" +
	"In-Reply-To: <m1@example.org>\r\n" +
	"References: <m0@example.org> <m1@example.org>\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Content-Type: multipart/mixed; boundary=outer\r\n\r\n" +
	"--outer\r\n" +
	"Content-Type: multipart/alternative; boundary=inner\r\n\r\n" +
	"--inner\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nHallo   W=F6rld\r\n" +
	"--inner\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><style>x{}</style><p>Hallo <b>World</b></p></html>\r\n" +
	"--inner--\r\n" +
	"--outer\r\nContent-Type: application/pdf; name=\"r.pdf\"\r\nContent-Disposition: attachment; filename=\"r.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nSGVsbG8=\r\n" +
	"--outer--\r\n"

func TestParseMeta(t *testing.T) {
	m := ParseMeta(strings.NewReader(multipart))
	if m.Subject != "Grüße" || m.MessageID != "m2@example.org" || m.InReplyTo != "m1@example.org" {
		t.Fatalf("headers: %+v", m)
	}
	if len(m.References) != 2 || m.References[0] != "m0@example.org" {
		t.Fatalf("references: %v", m.References)
	}
	if len(m.From) != 1 || m.From[0].Name != "Jürgen" || m.From[0].Email != "j@example.org" || len(m.To) != 2 {
		t.Fatalf("addresses: %+v %+v", m.From, m.To)
	}
	if m.Preview != "Hallo Wörld" || !m.HasAttachments || len(m.AttachmentNames) != 1 || m.Date.IsZero() {
		t.Fatalf("body meta: %+v", m)
	}
}

func TestParseBodyAndPart(t *testing.T) {
	b, err := ParseBody(strings.NewReader(multipart))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(b.Text) != "Hallo   Wörld" || !strings.Contains(b.HTML, "<b>World</b>") {
		t.Fatalf("body: %+v", b)
	}
	if len(b.Attachments) != 1 || b.Attachments[0].ID != "2" || b.Attachments[0].Size != 5 || b.Attachments[0].Filename != "r.pdf" {
		t.Fatalf("attachments: %+v", b.Attachments)
	}
	var got string
	err = ReadPart(strings.NewReader(multipart), "2", func(p Part, body io.Reader) error {
		data, _ := io.ReadAll(body)
		got = string(data)
		return nil
	})
	if err != nil || got != "Hello" {
		t.Fatalf("ReadPart: %q %v", got, err)
	}
	if err := ReadPart(strings.NewReader(multipart), "9", func(Part, io.Reader) error { return nil }); err != ErrPartNotFound {
		t.Fatalf("want ErrPartNotFound, got %v", err)
	}
}

func TestParseGarbage(t *testing.T) {
	for _, in := range []string{"", "no headers at all", "Subject: x\r\n\r\n", "From: <<<\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n"} {
		if m := ParseMeta(strings.NewReader(in)); m == nil {
			t.Fatalf("nil meta for %q", in)
		}
	}
	if _, err := ParseBody(strings.NewReader("Subject: x\r\n\r\nhi")); err != nil {
		t.Fatal(err)
	}
	if got := HTMLToText("<p>a&amp;b</p><script>evil()</script><!-- c -->d"); got != "a&b\nd" {
		t.Fatalf("HTMLToText: %q", got)
	}
	if s, trunc := readCapped(strings.NewReader("aé"), 2); s != "a" || !trunc {
		t.Fatalf("readCapped split a rune: %q %v", s, trunc)
	}
}

func TestHTMLToText(t *testing.T) {
	got := HTMLToText("<HTML><head><title>x</title></head><body><STYLE>p{}</Style><p>Hello&nbsp;<b>World</b></p><!-- c --><script>alert(1)</SCRIPT>bye<br>now</body>")
	if !strings.Contains(got, "Hello World") || strings.Contains(got, "alert") || strings.Contains(got, "p{}") || !strings.Contains(got, "bye\nnow") {
		t.Fatalf("HTMLToText: %q", got)
	}
	// Hostile input must stay linear: many unterminated-looking style blocks.
	big := strings.Repeat("<style></style>", 200000)
	if out := HTMLToText(big); out != "" {
		t.Fatalf("unexpected text %q", out[:20])
	}
}

// A PGP/MIME message does not count as having attachments: its ciphertext
// part is not one the reader would see.
func TestParseMetaPGPMIMENoAttachment(t *testing.T) {
	raw := "From: a@example.org\r\nTo: b@example.org\r\nSubject: ...\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"b1\"\r\n\r\n" +
		"--b1\r\nContent-Type: application/pgp-encrypted\r\nContent-Description: PGP/MIME version identification\r\n\r\nVersion: 1\r\n" +
		"--b1\r\nContent-Type: application/octet-stream; name=\"encrypted.asc\"\r\nContent-Disposition: inline; filename=\"encrypted.asc\"\r\n\r\n" +
		"-----BEGIN PGP MESSAGE-----\r\n\r\nwcBMA0\r\n-----END PGP MESSAGE-----\r\n--b1--\r\n"
	m := ParseMeta(strings.NewReader(raw))
	if m.HasAttachments || len(m.AttachmentNames) != 0 {
		t.Errorf("PGP/MIME counted as attachment: %v %v", m.HasAttachments, m.AttachmentNames)
	}
}
