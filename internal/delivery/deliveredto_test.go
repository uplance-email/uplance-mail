package delivery_test

import (
	"context"
	"strconv"
	"strings"
	"testing"

	_ "uplancemail/internal/aliases" // aliases_issued, the hidden check
	"uplancemail/internal/apptest"
	"uplancemail/internal/store"
)

// TestDeliveryRecordsDeliveredTo: every delivered copy records the envelope
// recipient that reached the user (lower case, no +tag), whatever the
// sender wrote into To and Cc. The web client answers from it, so mail to a
// hide-my-email alias is never answered from the account address
// (docs/ARCHITECTURE.md 5b).
func TestDeliveryRecordsDeliveredTo(t *testing.T) {
	env := apptest.Start(t)
	dom := env.Domain("example.test")
	alice := env.User("alice@example.test", "correct horse battery staple")
	ctx := context.Background()
	for _, p := range []store.CreateAddressParams{
		{DomainID: dom.ID, LocalPart: "quiet.river.4821", Kind: store.AddressAlias, UserID: alice.ID},
		{DomainID: dom.ID, Kind: store.AddressCatchAll, UserID: alice.ID},
	} {
		if _, err := env.App.Store.CreateAddress(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	issue(t, env, "quiet.river.4821@example.test")
	inbox, err := env.App.Store.MailboxBySpecialUse(ctx, alice.ID, store.SpecialInbox)
	if err != nil {
		t.Fatal(err)
	}

	// The header names guessed account addresses: it must not matter.
	const hostile = "To: alice@example.test, bob2@example.test, test@example.test\r\nCc: alice@example.test\r\n"
	for i, c := range []struct {
		name string
		rcpt []string
		want string
	}{
		{"plain address", []string{"Alice@Example.TEST"}, "alice@example.test"},
		{"address with a tag", []string{"Alice+News@example.test"}, "alice@example.test"},
		{"alias", []string{"quiet.river.4821@example.test"}, "quiet.river.4821@example.test"},
		{"alias with a tag", []string{"Quiet.River.4821+Shop@example.test"}, "quiet.river.4821@example.test"},
		{"catch-all", []string{"whatever+x@example.test"}, "whatever@example.test"},
		// One copy for both: it records the alias, not the account address,
		// in either envelope order.
		{"account address, then alias", []string{"alice@example.test", "quiet.river.4821@example.test"}, "quiet.river.4821@example.test"},
		{"alias, then account address", []string{"quiet.river.4821@example.test", "alice@example.test"}, "quiet.river.4821@example.test"},
	} {
		t.Run(c.name, func(t *testing.T) {
			msg := "From: Mallory <mallory@remote.test>\r\n" + hostile + "Subject: probe\r\n" +
				"Message-ID: <probe" + string(rune('a'+i)) + "@remote.test>\r\n\r\nhello\r\n"
			if err := env.SMTPSend("mallory@remote.test", c.rcpt, msg); err != nil {
				t.Fatal(err)
			}
			ms, err := env.App.Store.ListMessages(ctx, store.ListParams{MailboxID: inbox.ID})
			if err != nil || len(ms) != i+1 {
				t.Fatalf("inbox: %d messages, %v", len(ms), err)
			}
			var got *store.Message
			for _, m := range ms {
				if got == nil || m.ID > got.ID {
					got = m
				}
			}
			if got.DeliveredTo != c.want {
				t.Fatalf("delivered to %q, want %q", got.DeliveredTo, c.want)
			}
			// It survives a copy (IMAP COPY / MOVE).
			if i == 1 {
				arch, err := env.App.Store.CreateMailbox(ctx, alice.ID, "Kept", "")
				if err != nil {
					t.Fatal(err)
				}
				res, err := env.App.Store.CopyMessages(ctx, inbox.ID, store.UIDSel{UIDs: []uint32{got.UID}}, arch.ID)
				if err != nil || len(res) != 1 {
					t.Fatalf("copy: %v %v", res, err)
				}
				cp, err := env.App.Store.MessageByID(ctx, alice.ID, res[0].DstID)
				if err != nil || cp.DeliveredTo != c.want {
					t.Fatalf("copy delivered to %q (%v)", cp.DeliveredTo, err)
				}
			}
		})
	}

	// No envelope (IMAP APPEND, Sent copies, drafts): no value.
	prep, err := env.App.Store.PrepareMessage(ctx, strings.NewReader("From: alice@example.test\r\nTo: quiet.river.4821@example.test\r\nSubject: x\r\n\r\ny\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	defer prep.Close()
	m, err := env.App.Store.AppendMessage(ctx, store.AppendParams{MailboxID: inbox.ID, Message: prep})
	if err != nil {
		t.Fatal(err)
	}
	if m.DeliveredTo != "" {
		t.Fatalf("appended message delivered to %q", m.DeliveredTo)
	}
}

// issue registers email as a hide-my-email alias (internal/aliases keeps
// every alias it hands out in aliases_issued).
func issue(t *testing.T, env *apptest.Env, email string) {
	t.Helper()
	err := env.App.Store.Write(context.Background(), func(tx *store.Tx) error {
		_, err := tx.ExecContext(context.Background(), `INSERT INTO aliases_issued (email) VALUES (?)`, email)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestDeliveredToOrder: one envelope reaching a user through several of
// their addresses stores one copy, and the address it records never depends
// on the envelope order. A hide-my-email alias always wins (a reply from
// anything else would unmask it); otherwise the mailbox address, then an
// ordinary alias, then a catch-all match.
func TestDeliveredToOrder(t *testing.T) {
	env := apptest.Start(t)
	dom := env.Domain("example.test")
	alice := env.User("alice@example.test", "correct horse battery staple")
	ctx := context.Background()
	for _, p := range []store.CreateAddressParams{
		{DomainID: dom.ID, LocalPart: "quiet.river.4821", Kind: store.AddressAlias, UserID: alice.ID},
		{DomainID: dom.ID, LocalPart: "me", Kind: store.AddressAlias, UserID: alice.ID},
		{DomainID: dom.ID, Kind: store.AddressCatchAll, UserID: alice.ID},
	} {
		if _, err := env.App.Store.CreateAddress(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	issue(t, env, "quiet.river.4821@example.test")
	inbox, err := env.App.Store.MailboxBySpecialUse(ctx, alice.ID, store.SpecialInbox)
	if err != nil {
		t.Fatal(err)
	}
	const (
		hidden   = "quiet.river.4821@example.test"
		ordinary = "me@example.test"
		account  = "alice@example.test"
		guess    = "guess123@example.test"
	)
	n := 0
	check := func(rcpts []string, want string) {
		t.Helper()
		n++
		msg := "From: m@remote.test\r\nTo: " + strings.Join(rcpts, ", ") + "\r\nSubject: p\r\n" +
			"Message-ID: <order" + strconv.Itoa(n) + "@remote.test>\r\n\r\nx\r\n"
		if err := env.SMTPSend("m@remote.test", rcpts, msg); err != nil {
			t.Fatal(err)
		}
		ms, err := env.App.Store.ListMessages(ctx, store.ListParams{MailboxID: inbox.ID})
		if err != nil || len(ms) != n {
			t.Fatalf("%v: inbox has %d messages, want %d (%v)", rcpts, len(ms), n, err)
		}
		var got *store.Message
		for _, m := range ms {
			if got == nil || m.ID > got.ID {
				got = m
			}
		}
		if got.DeliveredTo != want {
			t.Fatalf("%v: delivered to %q, want %q", rcpts, got.DeliveredTo, want)
		}
	}
	perms := func(xs []string) [][]string {
		var out [][]string
		var rec func(pre, rest []string)
		rec = func(pre, rest []string) {
			if len(rest) == 0 {
				out = append(out, append([]string(nil), pre...))
				return
			}
			for i := range rest {
				next := append(append([]string(nil), rest[:i]...), rest[i+1:]...)
				rec(append(pre, rest[i]), next)
			}
		}
		rec(nil, xs)
		return out
	}
	for _, c := range []struct {
		set  []string
		want string
	}{
		{[]string{guess, hidden}, hidden},
		{[]string{ordinary, hidden}, hidden},
		{[]string{account, hidden}, hidden},
		{[]string{"quiet.river.4821+shop@example.test", account}, hidden},
		{[]string{account, ordinary, guess, hidden}, hidden},
		{[]string{account, ordinary, guess}, account},
		{[]string{ordinary, guess}, ordinary},
		{[]string{guess, "zz.other@example.test"}, guess},
	} {
		for _, p := range perms(c.set) {
			check(p, c.want)
		}
	}
}
