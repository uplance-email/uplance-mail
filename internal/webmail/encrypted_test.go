package webmail_test

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"uplancemail/internal/apptest"
	"uplancemail/internal/webmail"
)

// pgpMIME builds an RFC 3156 message around payload (the second part's body).
func pgpMIME(from, to, payload string, extra string) []byte {
	return []byte("From: " + from + "\r\nTo: " + to + "\r\nSubject: ...\r\n" + extra +
		"MIME-Version: 1.0\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"b1\"\r\n\r\n" +
		"This is an OpenPGP/MIME encrypted message (RFC 4880 and 3156)\r\n" +
		"--b1\r\nContent-Type: application/pgp-encrypted\r\nContent-Description: PGP/MIME version identification\r\n\r\nVersion: 1\r\n\r\n" +
		"--b1\r\nContent-Type: application/octet-stream; name=\"encrypted.asc\"\r\nContent-Disposition: inline; filename=\"encrypted.asc\"\r\n\r\n" +
		payload + "\r\n--b1--\r\n")
}

// encryptedArmor encrypts plain to a fresh key, armored.
func encryptedArmor(t *testing.T, plain string) string {
	t.Helper()
	e, err := openpgp.NewEntity("", "", "bob@remote.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	aw, _ := armor.Encode(&out, "PGP MESSAGE", nil)
	w, err := openpgp.Encrypt(aw, []*openpgp.Entity{e}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(plain))
	_ = w.Close()
	_ = aw.Close()
	return out.String()
}

// signedOnlyArmor is a signed (not encrypted) OpenPGP message.
func signedOnlyArmor(t *testing.T, plain string) string {
	t.Helper()
	e, _ := openpgp.NewEntity("", "", "alice@example.test", nil)
	var out bytes.Buffer
	aw, _ := armor.Encode(&out, "PGP MESSAGE", nil)
	w, err := openpgp.Sign(aw, e, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(plain))
	_ = w.Close()
	_ = aw.Close()
	return out.String()
}

func (f *fixture) sendEncrypted(body webmail.EncryptedBody) (int, apptest.APIError) {
	var e apptest.APIError
	return f.c.Do(http.MethodPost, "/api/mail/send-encrypted", body, nil, &e), e
}

func TestSendEncrypted(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	payload := encryptedArmor(t, "Subject: real subject\r\n\r\nsecret text")
	env := webmail.EncryptedEnvelope{From: "alice@example.test", To: []string{"bob@remote.test"}, Bcc: []string{"carl@remote.test"}}

	st, e := f.sendEncrypted(webmail.EncryptedBody{Envelope: env, Message: pgpMIME("Alice <alice@example.test>", "bob@remote.test", payload, "")})
	if st != http.StatusOK {
		t.Fatalf("send: HTTP %d %+v", st, e)
	}
	if len(f.out.subs) != 1 {
		t.Fatalf("submissions: %d", len(f.out.subs))
	}
	sub, raw := f.out.subs[0], f.out.raw[0]
	if strings.Join(sub.Rcpts, ",") != "bob@remote.test,carl@remote.test" && strings.Join(sub.Rcpts, ",") != "carl@remote.test,bob@remote.test" {
		t.Fatalf("rcpts: %v", sub.Rcpts)
	}
	if sub.MailFrom != "alice@example.test" || !strings.Contains(raw, "\r\nDate: ") && !strings.HasPrefix(raw, "Date: ") || !strings.Contains(raw, "Message-ID: <") {
		t.Fatalf("headers not added: %q", raw[:200])
	}
	if strings.Contains(raw, "secret text") || strings.Contains(raw, "real subject") || strings.Contains(raw, "carl@") {
		t.Fatal("plaintext or the Bcc recipient in the message")
	}
	sent := f.list("sent")
	if len(sent) != 1 {
		t.Fatalf("sent copy: %+v", sent)
	}
	if m, err := f.env.App.Store.MessageByID(ctx, f.user.ID, sent[0].ID); err != nil || !m.Sealed {
		t.Fatalf("sent copy not sealed: %v", err)
	}

	// saveSent: false files nothing.
	no := false
	if st, e := f.sendEncrypted(webmail.EncryptedBody{Envelope: env, Message: pgpMIME("alice@example.test", "bob@remote.test", payload, ""), SaveSent: &no}); st != http.StatusOK {
		t.Fatalf("send without copy: HTTP %d %+v", st, e)
	}
	if n := len(f.list("sent")); n != 1 {
		t.Fatalf("sent copies: %d", n)
	}

	// Refused bodies: nothing reaches the queue.
	before := len(f.out.subs)
	for name, msg := range map[string][]byte{
		"plain text":         []byte("From: alice@example.test\r\nTo: bob@remote.test\r\nSubject: hi\r\n\r\nhello\r\n"),
		"not armored":        pgpMIME("alice@example.test", "bob@remote.test", "secret text in the clear", ""),
		"signed, not sealed": pgpMIME("alice@example.test", "bob@remote.test", signedOnlyArmor(t, "secret"), ""),
		"truncated":          pgpMIME("alice@example.test", "bob@remote.test", payload[:len(payload)/2]+"\r\n-----END PGP MESSAGE-----", ""),
		"bcc header":         pgpMIME("alice@example.test", "bob@remote.test", payload, "Bcc: carl@remote.test\r\n"),
		"third part": bytes.Replace(pgpMIME("alice@example.test", "bob@remote.test", payload, ""), []byte("\r\n--b1--"),
			[]byte("\r\n--b1\r\nContent-Type: text/plain\r\n\r\nleak\r\n--b1--"), 1),
	} {
		if st, _ := f.sendEncrypted(webmail.EncryptedBody{Envelope: env, Message: msg}); st != http.StatusBadRequest {
			t.Errorf("%s: HTTP %d", name, st)
		}
	}

	// Sender rules: an address alice may not use, and a From header that is
	// not the envelope sender.
	other := env
	other.From = "mallory@example.test"
	if st, _ := f.sendEncrypted(webmail.EncryptedBody{Envelope: other, Message: pgpMIME("mallory@example.test", "bob@remote.test", payload, "")}); st != http.StatusForbidden {
		t.Errorf("foreign sender: HTTP %d", st)
	}
	if st, _ := f.sendEncrypted(webmail.EncryptedBody{Envelope: env, Message: pgpMIME("mallory@example.test", "bob@remote.test", payload, "")}); st != http.StatusUnprocessableEntity && st != http.StatusBadRequest {
		t.Errorf("From header mismatch: HTTP %d", st)
	}
	if len(f.out.subs) != before {
		t.Fatalf("a refused message was queued")
	}

	// Signed-out: refused.
	if st := f.env.Client().Post("/api/mail/send-encrypted", webmail.EncryptedBody{Envelope: env}, nil); st != http.StatusUnauthorized && st != http.StatusForbidden {
		t.Errorf("anonymous: HTTP %d", st)
	}
}
