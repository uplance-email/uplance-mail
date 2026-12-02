package webmail_test

import (
	"bytes"
	"net/http"
	"testing"

	"uplancemail/internal/webmail"
)

// send-encrypted refuses what would put a second sender or readable text
// next to the encrypted part (audit: a second From, a Sender of another
// account, a second Content-Type and a plaintext epilogue were accepted).
func TestSendEncryptedRefusesSmuggledHeadersAndText(t *testing.T) {
	f := setup(t)
	f.env.User("ceo@example.test", pw)
	payload := encryptedArmor(t, "x")
	envl := webmail.EncryptedEnvelope{From: "alice@example.test", To: []string{"bob@remote.test"}}
	base := pgpMIME("alice@example.test", "bob@remote.test", payload, "")
	cases := map[string][]byte{
		"second From":         pgpMIME("alice@example.test", "bob@remote.test", payload, "From: CEO <ceo@example.test>\r\n"),
		"Sender":              pgpMIME("alice@example.test", "bob@remote.test", payload, "Sender: ceo@example.test\r\n"),
		"second Content-Type": pgpMIME("alice@example.test", "bob@remote.test", payload, "Content-Type: text/html\r\n"),
		"Content-Type in body": bytes.Replace(base, []byte("\r\n\r\nThis is an OpenPGP"),
			[]byte("\r\nContent-Type: text/plain\r\n\r\nThis is an OpenPGP"), 1),
		"epilogue": append(append([]byte{}, base...), []byte("PLAINTEXT EPILOGUE secret\r\n")...),
	}
	for name, m := range cases {
		if st, e := f.sendEncrypted(webmail.EncryptedBody{Envelope: envl, Message: m}); st == http.StatusOK {
			t.Errorf("%s: accepted (%+v)", name, e)
		}
	}
	if len(f.out.subs) != 0 {
		t.Fatalf("%d submissions", len(f.out.subs))
	}
	if st, e := f.sendEncrypted(webmail.EncryptedBody{Envelope: envl, Message: base}); st != http.StatusOK {
		t.Fatalf("plain PGP/MIME: HTTP %d %+v", st, e)
	}
}
