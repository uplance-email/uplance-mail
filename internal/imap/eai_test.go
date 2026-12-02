package imap_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/emersion/go-imap/v2"
)

// eaiMail comes from an internationalized address (RFC 6531) with UTF-8
// header fields (RFC 6532).
const eaiMail = "From: Jörg Müller <jörg@bücher.example>\r\n" +
	"To: Alice <alice@example.test>\r\n" +
	"Cc: Anna <anna@bücher.example>\r\n" +
	"Subject: Grüße aus Köln\r\n" +
	"Date: Fri, 27 Nov 2026 10:00:00 +0000\r\n" +
	"Message-ID: <eai@remote.test>\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"Content-Transfer-Encoding: 8bit\r\n" +
	"\r\n" +
	"Grüezi Alice.\r\n"

func non7bit(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

// TestEAIFetch: a message from an internationalized sender, for a client
// that enabled UTF8=ACCEPT (raw UTF-8 everywhere) and for one that did not
// (an all-ASCII ENVELOPE: the internationalized address downgraded per RFC
// 6858, the IDN domain as A-labels, the rest RFC 2047-encoded). The message
// itself (BODY[]) is the same for both. Plain and sealed account.
func TestEAIFetch(t *testing.T) {
	for _, sealed := range []bool{false, true} {
		t.Run(fmt.Sprintf("sealed=%v", sealed), func(t *testing.T) {
			f := setup(t)
			ctx := context.Background()
			if sealed {
				if res, err := f.env.App.Keys.Login(ctx, f.u, pass); err != nil || len(res.Unlocked) == 0 {
					t.Fatalf("key: %+v %v", res, err)
				}
			}
			if err := f.env.SMTPSendUTF8("jörg@bücher.example", []string{alice}, eaiMail); err != nil {
				t.Fatal(err)
			}
			if mb, _ := f.env.App.Store.MailboxByName(ctx, f.u.ID, "INBOX"); mb != nil {
				if m, err := f.env.App.Store.MessageByUID(ctx, mb.ID, 1); err != nil || m.Sealed != sealed {
					t.Fatalf("stored: %+v %v", m, err)
				}
			}

			// Without UTF8=ACCEPT: not one 8-bit octet in the ENVELOPE.
			legacy := f.raw(true)
			legacy.ok("SELECT INBOX")
			env := strings.Join(legacy.ok("FETCH 1 (ENVELOPE)"), "\n")
			if non7bit(env) {
				t.Errorf("8-bit ENVELOPE for a client without UTF8=ACCEPT:\n%s", env)
			}
			for _, want := range []string{`"invalid" "internationalized-address.invalid"`, `"anna" "xn--bcher-kva.example"`, "=?utf-8?q?"} {
				if !strings.Contains(env, want) {
					t.Errorf("legacy ENVELOPE lacks %s:\n%s", want, env)
				}
			}
			// The message is served as stored; the session goes on.
			if body := strings.Join(legacy.ok("FETCH 1 (BODY.PEEK[])"), "\n"); !strings.Contains(body, "From: Jörg Müller <jörg@bücher.example>") {
				t.Errorf("BODY[]:\n%s", body)
			}
			legacy.ok("NOOP")

			// With it: the addresses as sent.
			u8 := f.raw(true)
			if en := u8.ok("ENABLE UTF8=ACCEPT"); !slices.Contains(en, "* ENABLED UTF8=ACCEPT") {
				t.Fatalf("ENABLE: %q", en)
			}
			u8.ok("SELECT INBOX")
			if env := strings.Join(u8.ok("FETCH 1 (ENVELOPE)"), "\n"); !strings.Contains(env, `"jörg" "bücher.example"`) || strings.Contains(env, "internationalized-address") {
				t.Errorf("UTF8=ACCEPT ENVELOPE:\n%s", env)
			}

			// What go-imap clients make of both.
			for _, enable := range []bool{false, true} {
				c, _ := f.dial(true)
				if enable {
					must(c.Enable(imap.CapUTF8Accept).Wait())(t)
				}
				must(c.Select("INBOX", nil).Wait())(t)
				full := &imap.FetchItemBodySection{Peek: true}
				msgs := must(c.Fetch(imap.SeqSetNum(1), &imap.FetchOptions{Envelope: true, BodySection: []*imap.FetchItemBodySection{full}}).Collect())(t)
				if len(msgs) != 1 {
					t.Fatalf("fetched %d", len(msgs))
				}
				e := msgs[0].Envelope
				from := imap.Address{Name: "Jörg Müller (jörg@bücher.example)", Mailbox: "invalid", Host: "internationalized-address.invalid"}
				anna := "anna@xn--bcher-kva.example"
				if enable {
					from, anna = imap.Address{Name: "Jörg Müller", Mailbox: "jörg", Host: "bücher.example"}, "anna@bücher.example"
				}
				if e.Subject != "Grüße aus Köln" || len(e.From) != 1 || e.From[0] != from || len(e.Cc) != 1 || e.Cc[0].Addr() != anna {
					t.Errorf("UTF8=ACCEPT %v: ENVELOPE %+v", enable, e)
				}
				if b := string(msgs[0].FindBodySection(full)); !strings.Contains(b, "Grüezi Alice.") {
					t.Errorf("UTF8=ACCEPT %v: BODY[] %q", enable, b)
				}
			}
		})
	}
}
