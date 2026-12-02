package inbound

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"

	"uplancemail/internal/store"
)

// TestInboundInternationalSender: SPF, DKIM and DMARC for a sender at an
// IDN domain with a UTF-8 local part and UTF-8 header fields (RFC 6531,
// 6532, 8616): every lookup uses the A-labels, the verdicts align, and a
// forged author at that domain is still refused by its DMARC policy.
func TestInboundInternationalSender(t *testing.T) {
	const alabel = "xn--bcher-kva.example" // bücher.example
	itDNS.mu.Lock()
	itDNS.txt[alabel] = []string{"v=spf1 ip4:127.0.0.1 -all"}
	itDNS.txt["_dmarc."+alabel] = []string{"v=DMARC1; p=reject"}
	itDNS.mu.Unlock()
	e := start(t, nil)

	sign := func(d, msg string) string {
		t.Helper()
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		itDNS.mu.Lock()
		itDNS.txt["sel._domainkey."+alabel] = []string{"v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(pub)}
		itDNS.mu.Unlock()
		var b bytes.Buffer
		if err := dkim.Sign(&b, strings.NewReader(msg), &dkim.SignOptions{Domain: d, Selector: "sel", Signer: priv}); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	msg := func(subject string) string {
		return "From: Jörg Müller <jörg@bücher.example>\r\nTo: Alice <alice@example.test>\r\nSubject: " + subject + "\r\n" +
			"Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\nMessage-ID: <" + subject + "@bücher.example>\r\n" +
			"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\nGrüße.\r\n"
	}

	// d= as A-labels (RFC 8616) and, leniently, as U-labels.
	for i, d := range []string{alabel, "bücher.example"} {
		subject := []string{"Grüße-a", "Grüße-u"}[i]
		if err := e.SMTPSendUTF8("jörg@bücher.example", to, sign(d, msg(subject))); err != nil {
			t.Fatalf("d=%s: %v", d, err)
		}
	}
	inbox := e.stored(t, store.SpecialInbox)
	if len(inbox) != 2 || len(e.stored(t, store.SpecialJunk)) != 0 {
		t.Fatalf("inbox %d", len(inbox))
	}
	for _, m := range inbox {
		for _, want := range []string{"spf=pass smtp.mailfrom=" + alabel + ";", "dkim=pass header.d=" + alabel + " header.s=sel;",
			"dmarc=pass (p=reject) header.from=" + alabel, "Subject: Grüße-", "Return-Path: <jörg@bücher.example>"} {
			if !strings.Contains(m, want) {
				t.Errorf("stored message lacks %q:\n%s", want, m)
			}
		}
	}
	if a, ok := lastAuth.Load().(interface{ Passed() bool }); !ok || !a.Passed() {
		t.Errorf("sender verdict: %+v", lastAuth.Load())
	}

	// The SPF domain is the sender's, whichever form the envelope uses.
	if err := e.SMTPSend("info@"+alabel, to, sign(alabel, msg("ascii-envelope"))); err != nil {
		t.Fatalf("A-label envelope: %v", err)
	}
	// An unauthenticated author at that domain: its p=reject applies.
	forged := msg("forged")
	if c := code(e.SMTPSendUTF8("mallory@elsewhere.example", to, forged)); c != 550 {
		t.Fatalf("forged internationalized author: code %d", c)
	}
}
