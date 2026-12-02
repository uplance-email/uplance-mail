package imap_test

import (
	"context"
	"strings"
	"testing"

	"github.com/emersion/go-imap/v2"

	"uplancemail/internal/store"
)

// A malformed message must not break FETCH for the mailbox: an empty
// multipart used to panic in the BODYSTRUCTURE writer and drop the
// connection, so clients reconnected and failed forever.
func TestFetchMalformedStructure(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	mb, err := f.env.App.Store.MailboxByName(ctx, f.u.ID, "INBOX")
	if err != nil {
		t.Fatal(err)
	}
	head := "From: bob@remote.test\r\nTo: alice@example.test\r\nSubject: broken\r\nMIME-Version: 1.0\r\n"
	raws := []string{
		head + "Content-Type: multipart/mixed\r\n\r\nno boundary here\r\n",
		head + "Content-Type: multipart/mixed; boundary=XYZ\r\n\r\nboundary never present\r\n",
		head + "Content-Type: multipart/mixed; boundary=XYZ\r\n\r\n",
		head + "Content-Type: message/rfc822\r\n\r\n",
	}
	for _, raw := range raws {
		if _, err := f.env.App.Store.AppendRaw(ctx, store.AppendParams{MailboxID: mb.ID}, strings.NewReader(raw)); err != nil {
			t.Fatal(err)
		}
	}
	f.deliver("INBOX", "fine", "a normal message")

	c, _ := f.dial(true)
	must(c.Select("INBOX", nil).Wait())(t)
	all := imap.SeqSetNum(1, 2, 3, 4, 5)
	msgs := must(c.Fetch(all, &imap.FetchOptions{
		Envelope: true, UID: true,
		BodyStructure: &imap.FetchItemBodyStructure{Extended: true},
		BodySection: []*imap.FetchItemBodySection{
			{Part: []int{1}, Peek: true},
			{Part: []int{1}, Specifier: imap.PartSpecifierMIME, Peek: true},
		},
	}).Collect())(t)
	if len(msgs) != 5 {
		t.Fatalf("fetched %d messages", len(msgs))
	}
	for i, m := range msgs[:3] {
		if bs, ok := m.BodyStructure.(*imap.BodyStructureSinglePart); !ok || bs.Type != "text" || bs.Subtype != "plain" {
			t.Errorf("message %d BODYSTRUCTURE = %#v", i+1, m.BodyStructure)
		}
	}
	// The connection survived: a second command still works.
	if _, err := c.Fetch(all, &imap.FetchOptions{BodyStructure: &imap.FetchItemBodyStructure{}}).Collect(); err != nil {
		t.Fatalf("second FETCH: %v", err)
	}
	if err := c.Noop().Wait(); err != nil {
		t.Fatal(err)
	}
}
