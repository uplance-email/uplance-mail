package smtpin_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/emersion/go-smtp"

	"uplancemail/internal/apptest"
	"uplancemail/internal/crypt"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
)

const eaiPass = "correct horse battery staple"

// eaiMessage has raw UTF-8 in its header fields (RFC 6532): an
// internationalized author, an IDN domain and a UTF-8 subject.
const eaiMessage = "From: Jörg Müller <jörg@bücher.example>\r\n" +
	"To: alice@example.test, bob@example.test\r\n" +
	"Cc: 用户 <用户@例子.example>, Anna <anna@bücher.example>\r\n" +
	"Subject: Grüße aus Köln – 日本語\r\n" +
	"Date: Fri, 27 Nov 2026 10:00:00 +0000\r\n" +
	"Message-ID: <eai1@bücher.example>\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"Content-Transfer-Encoding: 8bit\r\n" +
	"\r\n" +
	"Grüezi, the secret quince body.\r\n"

func inboxOf(t *testing.T, env *apptest.Env, ctx context.Context, u *store.User) []*store.Message {
	t.Helper()
	mb, err := env.App.Store.MailboxBySpecialUse(ctx, u.ID, store.SpecialInbox)
	if err != nil {
		t.Fatal(err)
	}
	ms, err := env.App.Store.ListMessages(ctx, store.ListParams{MailboxID: mb.ID})
	if err != nil {
		t.Fatal(err)
	}
	return ms
}

func rawOf(t *testing.T, env *apptest.Env, ctx context.Context, m *store.Message) string {
	t.Helper()
	f, err := env.App.Store.OpenMessage(ctx, m)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b, _ := io.ReadAll(f)
	return string(b)
}

// TestEAIInbound: the MX offers SMTPUTF8 and takes a message from an
// internationalized sender with UTF-8 header fields, for a plain and for a
// keyed (sealed) account. The cached metadata reads as sent; the sealed
// copy holds none of it in plaintext.
func TestEAIInbound(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	alice := env.User("alice@example.test", eaiPass)
	bob := env.User("bob@example.test", eaiPass)
	ctx := context.Background()
	res, err := env.App.Keys.Login(ctx, alice, eaiPass) // alice gets a key, bob does not
	if err != nil {
		t.Fatal(err)
	}
	kr, err := env.App.Keys.Keyring(ctx, alice.ID, res.Unlocked)
	if err != nil {
		t.Fatal(err)
	}

	c, err := smtp.Dial(env.App.SMTPAddr())
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Hello("remote.test"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := c.Extension("SMTPUTF8"); !ok {
		t.Fatal("SMTPUTF8 not offered on the MX")
	}
	c.Close()

	const sender = "jörg@bücher.example"
	if err := env.SMTPSendUTF8(sender, []string{"alice@example.test", "bob@example.test"}, eaiMessage); err != nil {
		t.Fatalf("send: %v", err)
	}

	wantFrom := mailmsg.Address{Name: "Jörg Müller", Email: sender}
	const subject = "Grüße aus Köln – 日本語"

	bm := inboxOf(t, env, ctx, bob)
	if len(bm) != 1 {
		t.Fatalf("bob's inbox: %d", len(bm))
	}
	if bm[0].Sealed || bm[0].Subject != subject || !strings.HasPrefix(bm[0].Preview, "Grüezi") {
		t.Errorf("bob's copy: subject %q preview %q", bm[0].Subject, bm[0].Preview)
	}
	e := bm[0].Envelope()
	if len(e.From) != 1 || e.From[0] != wantFrom {
		t.Errorf("From: %+v", e.From)
	}
	if len(e.Cc) != 2 || e.Cc[0].Email != "用户@例子.example" || e.Cc[0].Name != "用户" || e.Cc[1].Email != "anna@bücher.example" {
		t.Errorf("Cc: %+v", e.Cc)
	}
	if bm[0].MessageID != "eai1@bücher.example" {
		t.Errorf("Message-ID %q", bm[0].MessageID)
	}
	raw := rawOf(t, env, ctx, bm[0])
	for _, want := range []string{"Return-Path: <" + sender + ">\r\n", " with UTF8SMTP id ", "Subject: " + subject + "\r\n"} {
		if !strings.Contains(raw, want) {
			t.Errorf("stored message lacks %q:\n%s", want, raw)
		}
	}

	am := inboxOf(t, env, ctx, alice)
	if len(am) != 1 || !am[0].Sealed || !am[0].Locked || am[0].Subject != "" || am[0].Preview != "" {
		t.Fatalf("alice's copy without keyring: %+v", am)
	}
	blob, err := os.ReadFile(env.App.Store.Blobs().Path(am[0].BlobHash))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"quince", "Grüße", "Köln", "jörg", "bücher", "xn--bcher-kva"} {
		if bytes.Contains(blob, []byte(s)) {
			t.Errorf("sealed blob contains %q", s)
		}
	}
	// Subject and preview are sealed; the addresses stay visible by design
	// (docs/E2EE.md), in their UTF-8 form.
	var col, envJSON string
	env.App.Store.Reader().QueryRow(`SELECT subject || preview, envelope FROM messages WHERE id = ?`, am[0].ID).Scan(&col, &envJSON)
	if col != "" {
		t.Errorf("plaintext subject/preview of the sealed copy: %q", col)
	}
	if !strings.Contains(envJSON, sender) {
		t.Errorf("envelope column: %s", envJSON)
	}
	unlocked := crypt.WithKeyring(ctx, kr)
	am = inboxOf(t, env, unlocked, alice)
	if am[0].Subject != subject || am[0].Locked {
		t.Fatalf("alice's copy with keyring: subject %q locked %v", am[0].Subject, am[0].Locked)
	}
	if e := am[0].Envelope(); len(e.From) != 1 || e.From[0] != wantFrom {
		t.Errorf("sealed From: %+v", e.From)
	}
	if raw := rawOf(t, env, unlocked, am[0]); !strings.Contains(raw, "Return-Path: <"+sender+">") || !strings.Contains(raw, "quince") {
		t.Errorf("decrypted copy:\n%s", raw)
	}
}

// TestEAIEnvelope: IDN sender domains (with and without SMTPUTF8), IDN
// forms of our own domains, and what is refused: a UTF-8 local part at one
// of our domains (also under a catch-all), an envelope sender that is not
// UTF-8, and a forward-only address for an internationalized sender.
func TestEAIEnvelope(t *testing.T) {
	env := apptest.Start(t)
	ctx := context.Background()
	d := env.Domain("example.test")
	bob := env.User("bob@example.test", eaiPass)
	idn := env.Domain("bücher.test")
	if idn.Name != "xn--bcher-kva.test" {
		t.Fatalf("IDN domain stored as %q", idn.Name)
	}
	anna := env.User("anna@bücher.test", eaiPass)
	msg := func(subject string) string {
		return "From: someone@remote.test\r\nTo: bob@example.test\r\nSubject: " + subject + "\r\n\r\nbody\r\n"
	}

	// An IDN sender domain, as U-labels and as A-labels, with and without
	// the SMTPUTF8 parameter (an ASCII local part needs none).
	if err := env.SMTPSendUTF8("info@bücher.example", []string{"bob@example.test"}, msg("idn utf8")); err != nil {
		t.Errorf("U-label sender domain: %v", err)
	}
	if err := env.SMTPSend("info@xn--bcher-kva.example", []string{"bob@example.test"}, msg("idn ascii")); err != nil {
		t.Errorf("A-label sender domain: %v", err)
	}
	if n := len(inboxOf(t, env, ctx, bob)); n != 2 {
		t.Errorf("bob's inbox: %d", n)
	}
	// Our IDN domain in its Unicode form reaches the same mailbox.
	if err := env.SMTPSendUTF8("jörg@bücher.example", []string{"anna@bücher.test"}, msg("to idn")); err != nil {
		t.Errorf("RCPT to a U-label form of our domain: %v", err)
	}
	if err := env.SMTPSend("x@remote.test", []string{"anna@xn--bcher-kva.test"}, msg("to idn ascii")); err != nil {
		t.Errorf("RCPT to the A-label form: %v", err)
	}
	if n := len(inboxOf(t, env, ctx, anna)); n != 2 {
		t.Errorf("anna's inbox: %d", n)
	}

	refused := func(name string, err error, code int, enh smtp.EnhancedCode) {
		t.Helper()
		var se *smtp.SMTPError
		if !errors.As(err, &se) || se.Code != code || se.EnhancedCode != enh {
			t.Errorf("%s: %v, want %d %v", name, err, code, enh)
		}
	}
	// No local part here is UTF-8: unknown, never a crash.
	refused("UTF-8 local part", env.SMTPSendUTF8("jörg@bücher.example", []string{"bøb@example.test"}, msg("x")), 550, smtp.EnhancedCode{5, 1, 1})
	if _, err := env.App.Store.CreateAddress(ctx, store.CreateAddressParams{DomainID: d.ID, LocalPart: "*", Kind: store.AddressCatchAll, UserID: bob.ID}); err != nil {
		t.Fatal(err)
	}
	if err := env.SMTPSend("x@remote.test", []string{"anyone@example.test"}, msg("catch-all")); err != nil {
		t.Fatalf("catch-all: %v", err)
	}
	refused("UTF-8 local part under a catch-all", env.SMTPSendUTF8("jörg@bücher.example", []string{"bøb@example.test"}, msg("x")), 550, smtp.EnhancedCode{5, 1, 1})
	// Not our domain: relaying stays refused.
	refused("foreign UTF-8 recipient", env.SMTPSendUTF8("jörg@bücher.example", []string{"用户@例子.example"}, msg("x")), 550, smtp.EnhancedCode{5, 7, 1})
	// The sender goes into Return-Path as it is: it must be UTF-8.
	refused("Latin-1 sender", env.SMTPSend("j\xf6rg@remote.test", []string{"bob@example.test"}, msg("x")), 501, smtp.EnhancedCode{5, 1, 3})

	// A forward-only alias would need outbound to send for the sender.
	if _, err := env.App.Store.CreateAddress(ctx, store.CreateAddressParams{DomainID: d.ID, LocalPart: "fwd", Kind: store.AddressAlias,
		Forwards: []string{"target@remote.test"}}); err != nil {
		t.Fatal(err)
	}
	refused("forward-only, internationalized sender", env.SMTPSendUTF8("jörg@bücher.example", []string{"fwd@example.test"}, msg("x")), 553, smtp.EnhancedCode{5, 6, 7})
}
