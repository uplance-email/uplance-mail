package delivery_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/crypt"
	"uplancemail/internal/store"
)

// TestDeliverySealsForKeyedRecipient: one message to a keyed and an unkeyed
// user over SMTP. The keyed user's copy is sealed (neither subject nor body
// in the stored blob, nor in the database row), the other one is not.
func TestDeliverySealsForKeyedRecipient(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	const pw = "correct horse battery staple"
	alice := env.User("alice@example.test", pw)
	bob := env.User("bob@example.test", pw)
	ctx := context.Background()
	res, err := env.App.Keys.Login(ctx, alice, pw) // alice gets a key, bob does not
	if err != nil {
		t.Fatal(err)
	}
	kr, err := env.App.Keys.Keyring(ctx, alice.ID, res.Unlocked)
	if err != nil {
		t.Fatal(err)
	}

	const subject, body = "Quarterly gooseberry figures", "the confidential persimmon numbers"
	msg := "From: Carol <carol@remote.test>\r\nTo: alice@example.test, bob@example.test\r\nSubject: " + subject +
		"\r\nDate: Tue, 24 Nov 2026 10:00:00 +0000\r\nMessage-ID: <d1@remote.test>\r\n\r\n" + body + "\r\n"
	if err := env.SMTPSend("carol@remote.test", []string{"alice@example.test", "bob@example.test"}, msg); err != nil {
		t.Fatal(err)
	}

	inbox := func(u *store.User, ctx context.Context) *store.Message {
		t.Helper()
		mb, err := env.App.Store.MailboxBySpecialUse(ctx, u.ID, store.SpecialInbox)
		if err != nil {
			t.Fatal(err)
		}
		ms, err := env.App.Store.ListMessages(ctx, store.ListParams{MailboxID: mb.ID})
		if err != nil || len(ms) != 1 {
			t.Fatalf("inbox of %s: %d messages, %v", u.Email, len(ms), err)
		}
		return ms[0]
	}

	am := inbox(alice, ctx)
	if !am.Sealed || !am.Locked || am.Subject != "" || am.Preview != "" {
		t.Fatalf("alice's copy without keyring: %+v", am)
	}
	raw, err := os.ReadFile(env.App.Store.Blobs().Path(am.BlobHash))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"gooseberry", "persimmon"} {
		if bytes.Contains(raw, []byte(s)) {
			t.Fatalf("stored blob contains %q", s)
		}
	}
	var col string
	env.App.Store.Reader().QueryRow(`SELECT subject || preview FROM messages WHERE id = ?`, am.ID).Scan(&col)
	if col != "" {
		t.Fatalf("plaintext columns: %q", col)
	}

	unlocked := crypt.WithKeyring(ctx, kr)
	am = inbox(alice, unlocked)
	if am.Subject != subject || am.Locked {
		t.Fatalf("alice's copy with keyring: %+v", am)
	}
	f, err := env.App.Store.OpenMessage(unlocked, am)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(f)
	f.Close()
	if !strings.Contains(string(got), body) {
		t.Fatalf("decrypted message: %q", got)
	}

	bm := inbox(bob, ctx)
	if bm.Sealed || bm.Subject != subject || bm.BlobID == am.BlobID {
		t.Fatalf("bob's copy: %+v", bm)
	}
}
