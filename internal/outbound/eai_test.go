package outbound

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-message/textproto"
	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"

	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// normalizeAddr takes an internationalized address (UTF-8 local part, RFC
// 6531) that can be sent to: the local part as given, the domain as
// A-labels. Local parts that need quoting, hide characters or are too long
// stay refused, ASCII or not.
func TestNormalizeAddrInternational(t *testing.T) {
	idn := func(d string) string {
		t.Helper()
		a, err := store.NormalizeDomain(d)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	for _, tc := range []struct{ in, want string }{
		{"jörg@bücher.example", "jörg@xn--bcher-kva.example"},
		{"Jörg@Remote.TEST", "Jörg@remote.test"},
		{"用户@例子.广告", "用户@" + idn("例子.广告")},
		{"Anna@Bücher.Example", "Anna@xn--bcher-kva.example"},
		{"a\u200db@remote.test", "a\u200db@remote.test"},                                     // ZWJ: some scripts need it
		{strings.Repeat("ö", 32) + "@remote.test", strings.Repeat("ö", 32) + "@remote.test"}, // 64 octets
		{"o'brien+tag@remote.test", "o'brien+tag@remote.test"},
	} {
		if got, err := normalizeAddr(tc.in); err != nil || got != tc.want {
			t.Errorf("normalizeAddr(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
	for _, bad := range []string{
		"a b@remote.test", "j\u00a0rg@remote.test", // spaces, also no-break
		"a\u202eb@remote.test", "a\u200eb@remote.test", // bidi controls
		"a\u0085b@remote.test", "a\x7fb@remote.test", // control characters
		"\xffa@remote.test",                      // not UTF-8
		strings.Repeat("ö", 33) + "@remote.test", // 66 octets
		"\"quoted\"@remote.test", "@remote.test", "jörg@", "jörg",
	} {
		if got, err := normalizeAddr(bad); err == nil {
			t.Errorf("normalizeAddr(%q) = %q, want an error", bad, got)
		}
	}
	if got, err := normalizeRcpts([]string{"<jörg@bücher.example>", "Jörg@Bücher.example", "anna@remote.test"}); err != nil ||
		!slices.Equal(got, []string{"jörg@xn--bcher-kva.example", "anna@remote.test"}) {
		t.Errorf("normalizeRcpts: %q %v", got, err)
	}
	var re *submit.RecipientError
	if _, err := normalizeRcpts([]string{"a\u202eb@remote.test"}); !errors.As(err, &re) || re.Reason != "malformed address" {
		t.Errorf("malformed: %v", err)
	}
}

// Only an address field with a UTF-8 local part makes a message need
// SMTPUTF8; UTF-8 names, IDN domains and a raw UTF-8 subject do not.
func TestHeaderNeedsUTF8(t *testing.T) {
	for _, tc := range []struct {
		hdr  string
		want bool
	}{
		{"From: a@example.test\r\nTo: b@remote.test\r\n", false},
		{"From: a@example.test\r\nTo: Jörg Müller <joerg@remote.test>\r\nSubject: Grüße\r\n", false},
		{"From: a@example.test\r\nTo: =?utf-8?q?J=C3=B6rg?= <joerg@bücher.example>\r\n", false},
		{"From: a@example.test\r\nTo: =?utf-8?q?J=C3=B6rg?= <jörg@remote.test>\r\n", true},
		{"From: a@example.test\r\nTo: x@remote.test\r\nCc: 用户@例子.广告\r\n", true},
		{"From: a@example.test\r\nReply-To: <jörg@remote.test>\r\n", true},
		{"From: a@example.test\r\nTo: Jörg <jörg@remote.test>, (broken\r\n", true}, // unparseable: scanned
		{"From: a@example.test\r\nTo: x@remote.test\r\nX-Note: jörg@remote.test\r\n", false},
	} {
		h, err := textproto.ReadHeader(bufio.NewReader(strings.NewReader(tc.hdr + "\r\n")))
		if err != nil {
			t.Fatal(err)
		}
		if got := headerNeedsUTF8(h); got != tc.want {
			t.Errorf("headerNeedsUTF8(%q) = %v", tc.hdr, got)
		}
	}
}

// A DSN about an internationalized recipient is a global one (RFC 6533);
// one about ASCII recipients stays as it was.
func TestDSNInternational(t *testing.T) {
	m := &qmessage{ID: 7, MailFrom: "alice@example.test", Subject: "grüße", CreatedAt: time.Now()}
	orig := []byte("From: alice@example.test\r\nTo: <jörg@remote.test>\r\n\r\n")
	raw := string(renderDSN("mail.test", m, []dsnRcpt{{Rcpt: "jörg@remote.test", Action: "failed", Status: "5.6.7",
		Diag: "no SMTPUTF8", LastAttempt: time.Now()}}, orig, time.Now()))
	for _, want := range []string{"multipart/report; report-type=global-delivery-status;", "Content-Type: message/global-delivery-status\r\n",
		"Final-Recipient: utf-8; jörg@remote.test\r\n", "Status: 5.6.7\r\n", "<jörg@remote.test>: no SMTPUTF8\r\n",
		"Content-Type: message/global-headers\r\n"} {
		if !strings.Contains(raw, want) {
			t.Errorf("international DSN lacks %q:\n%s", want, raw)
		}
	}
	raw = string(renderDSN("mail.test", m, []dsnRcpt{{Rcpt: "bob@remote.test", Action: "failed", Status: "5.1.1",
		Diag: "no such user", LastAttempt: time.Now()}}, orig, time.Now()))
	for _, want := range []string{"multipart/report; report-type=delivery-status;", "Content-Type: message/delivery-status\r\n",
		"Final-Recipient: rfc822; bob@remote.test\r\n", "Content-Type: text/rfc822-headers\r\n"} {
		if !strings.Contains(raw, want) {
			t.Errorf("ASCII DSN lacks %q:\n%s", want, raw)
		}
	}
}

// useMX points the queue at mx instead of h.mx.
func (h *harness) useMX(mx *fakeMX) {
	h.mx = mx
	h.q.setNet(netDeps{resolver: h.res, dialer: fakeDialer{mx.addr}, fetcher: fakeFetcher{}, allowPrivate: true})
}

// eaiMsg is a message from alice with the given To field.
func eaiMsg(to, subject string) string {
	return "From: Alice <alice@example.test>\r\nTo: " + to + "\r\nSubject: " + subject +
		"\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nGrüße.\r\n"
}

// An MX that offers SMTPUTF8 gets the internationalized recipient raw, in
// a transaction of its own, with SMTPUTF8 on MAIL FROM; the ASCII recipient
// beside it too, since the To field names the international address. Mail
// without one goes out exactly as before.
func TestSendInternationalSMTPUTF8(t *testing.T) {
	h := setup(t, nil)
	h.useMX(startFakeMXWith(t, nil, true))
	rec, err := h.userSubmit("alice@example.test", []string{"jörg@remote.test", "carol@remote.test"},
		eaiMsg("=?utf-8?q?J=C3=B6rg?= <jörg@remote.test>, carol@remote.test", "intl"))
	if err != nil {
		t.Fatal(err)
	}
	h.waitRcpt(rec.ID, "jörg@remote.test", func(s rcptState) bool { return s.status == "delivered" })
	h.waitRcpt(rec.ID, "carol@remote.test", func(s rcptState) bool { return s.status == "delivered" })
	got := h.mx.received()
	if len(got) != 2 {
		t.Fatalf("transactions: %+v", got)
	}
	var rcpts []string
	for _, m := range got {
		if !m.utf8 || len(m.rcpts) != 1 || m.from != "alice@example.test" {
			t.Errorf("transaction: from %q rcpts %q utf8 %v", m.from, m.rcpts, m.utf8)
		}
		if !bytes.Contains(m.data, []byte("<jörg@remote.test>")) {
			t.Errorf("To field not raw UTF-8:\n%s", m.data)
		}
		rcpts = append(rcpts, m.rcpts...)
	}
	slices.Sort(rcpts)
	if !slices.Equal(rcpts, []string{"carol@remote.test", "jörg@remote.test"}) {
		t.Errorf("recipients: %q", rcpts)
	}

	// ASCII only: no SMTPUTF8, even where it is offered.
	if _, err := h.userSubmit("alice@example.test", []string{"dave@remote.test"}, eaiMsg("dave@remote.test", "plain")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "plain delivery", func() bool { return len(h.mx.received()) == 3 })
	if m := h.mx.received()[2]; m.utf8 || !slices.Equal(m.rcpts, []string{"dave@remote.test"}) {
		t.Errorf("ASCII mail: rcpts %q utf8 %v", m.rcpts, m.utf8)
	}
}

// An MX without SMTPUTF8 gets no internationalized mail (no downgrade):
// the recipient fails for good with 5.6.7 (5.6.9 when only an address
// field needs it), the sender gets a DSN, the bounce flag is untouched,
// and the ASCII recipient beside it is delivered in its own transaction.
func TestSendInternationalNoSMTPUTF8(t *testing.T) {
	h := setup(t, nil)
	rec, err := h.userSubmit("alice@example.test", []string{"jörg@remote.test", "carol@remote.test"},
		eaiMsg("carol@remote.test", "envelope"))
	if err != nil {
		t.Fatal(err)
	}
	s := h.waitRcpt(rec.ID, "jörg@remote.test", func(s rcptState) bool { return s.status == "failed" })
	if s.lastStatus != "5.6.7" || !strings.Contains(s.lastError, "does not support international addresses") || s.attempts != 1 {
		t.Errorf("international recipient: %+v", s)
	}
	h.waitRcpt(rec.ID, "carol@remote.test", func(s rcptState) bool { return s.status == "delivered" })
	if got := h.mx.received(); len(got) != 1 || got[0].utf8 || !slices.Equal(got[0].rcpts, []string{"carol@remote.test"}) {
		t.Errorf("received: %+v", got)
	}
	dsn := h.waitDSN(h.alice, "envelope")
	for _, want := range []string{"report-type=global-delivery-status", "Content-Type: message/global-delivery-status",
		"Final-Recipient: utf-8; jörg@remote.test", "Action: failed", "Status: 5.6.7", "Remote-MTA: dns; mx.remote.test",
		"does not support international addresses (SMTPUTF8)"} {
		if !strings.Contains(dsn, want) {
			t.Errorf("DSN lacks %q:\n%s", want, dsn)
		}
	}
	if strings.Contains(dsn, "Final-Recipient: rfc822; carol@") {
		t.Error("DSN lists the delivered recipient")
	}

	// Only the To field names an international address: the copy for the
	// ASCII recipient needs SMTPUTF8 all the same.
	rec, err = h.userSubmit("alice@example.test", []string{"dave@remote.test"}, eaiMsg("jörg@remote.test", "header"))
	if err != nil {
		t.Fatal(err)
	}
	s = h.waitRcpt(rec.ID, "dave@remote.test", func(s rcptState) bool { return s.status == "failed" })
	if s.lastStatus != "5.6.9" || !strings.Contains(s.lastError, "in its address fields") {
		t.Errorf("header only: %+v", s)
	}
	if dsn := h.waitDSN(h.alice, "header"); !strings.Contains(dsn, "Final-Recipient: rfc822; dave@remote.test") ||
		!strings.Contains(dsn, "Status: 5.6.9") {
		t.Errorf("header-only DSN:\n%s", dsn)
	}
	if n := h.count(`SELECT count(*) FROM rate_limit_events WHERE bucket = ?`, bounceBucket(h.alice.ID)); n != 0 {
		t.Errorf("bounce events: %d", n)
	}
	if n := len(h.mx.received()); n != 1 {
		t.Errorf("transactions: %d", n)
	}

	// An international address at one of our domains is unknown, as at
	// RCPT, even under a catch-all: refused up front, and by the queue for
	// mail that skips that check (a system message).
	d, err := h.st.DomainByName(context.Background(), "example.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.st.CreateAddress(context.Background(), store.CreateAddressParams{DomainID: d.ID, Kind: store.AddressCatchAll,
		UserID: h.bob.ID}); err != nil {
		t.Fatal(err)
	}
	var re *submit.RecipientError
	if _, err := h.userSubmit("alice@example.test", []string{"jörg@example.test"}, eaiMsg("jörg@example.test", "local")); !errors.As(err, &re) ||
		re.Reason != "no such user here" {
		t.Errorf("local international recipient: %v", err)
	}
	rec, err = h.submit(submit.Submission{Kind: submit.KindSystem, Rcpts: []string{"jörg@example.test"}, Source: "test"},
		eaiMsg("jörg@example.test", "system"))
	if err != nil {
		t.Fatal(err)
	}
	if s := h.waitRcpt(rec.ID, "jörg@example.test", func(s rcptState) bool { return s.status == "failed" }); s.lastStatus != "5.1.1" {
		t.Errorf("local international recipient of a system message: %+v", s)
	}
	if n := len(h.inbox(h.bob)); n != 0 {
		t.Errorf("the catch-all took it: %d", n)
	}
}

// Submission (587/465) offers SMTPUTF8, so a mail client can send to an
// international address; the Received field says so.
func TestSubmissionInternational(t *testing.T) {
	h := setup(t, nil)
	h.useMX(startFakeMXWith(t, nil, true))
	c, err := smtp.DialStartTLS(h.env.App.Addr("submission"), h.env.TLSClientConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Auth(sasl.NewPlainClient("", "alice@example.test", pw)); err != nil {
		t.Fatal(err)
	}
	if ok, _ := c.Extension("SMTPUTF8"); !ok {
		t.Fatal("SMTPUTF8 not offered on submission")
	}
	// SendMail sets SMTPUTF8 itself for a non-ASCII recipient.
	if err := c.SendMail("alice@example.test", []string{"jörg@remote.test"}, strings.NewReader(eaiMsg("<jörg@remote.test>", "via 587"))); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "remote delivery", func() bool { return len(h.mx.received()) == 1 })
	m := h.mx.received()[0]
	if !m.utf8 || !slices.Equal(m.rcpts, []string{"jörg@remote.test"}) || !bytes.Contains(m.data, []byte(" with UTF8SMTPSA id ")) {
		t.Errorf("received: rcpts %q utf8 %v\n%s", m.rcpts, m.utf8, m.data)
	}
	// The sender is still checked as before.
	if err := c.Mail("jörg@example.test", &smtp.MailOptions{UTF8: true}); err == nil {
		t.Error("foreign international sender accepted")
	}
}

// waitDSN waits for the DSN about the message with subject in u's inbox.
func (h *harness) waitDSN(u *store.User, subject string) string {
	h.t.Helper()
	var dsn *store.Message
	waitFor(h.t, "DSN about "+subject, func() bool {
		for _, m := range h.inbox(u) {
			if strings.HasPrefix(m.Subject, "Undelivered Mail") && strings.HasSuffix(m.Subject, ": "+subject) {
				dsn = m
				return true
			}
		}
		return false
	})
	return h.read(dsn)
}
