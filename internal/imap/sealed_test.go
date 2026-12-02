package imap_test

import (
	"context"
	"strings"
	"testing"

	"github.com/emersion/go-imap/v2"

	"uplancemail/internal/crypt"
	imappkg "uplancemail/internal/imap"
	"uplancemail/internal/store"
)

// TestSealedMailbox: a keyed account's mail is sealed; an app password with
// a key slot unlocks it for the connection (FETCH, ENVELOPE, SEARCH); one
// made before the key existed is refused.
func TestSealedMailbox(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	old, _, err := f.env.App.Auth.CreateAppPassword(ctx, f.u.ID, "old phone")
	if err != nil {
		t.Fatal(err)
	}
	res, err := f.env.App.Keys.Login(ctx, f.u, pass) // makes the account's key
	if err != nil || len(res.Unlocked) == 0 {
		t.Fatalf("key: %+v %v", res, err)
	}
	plain, ap, err := f.env.App.Auth.CreateAppPassword(ctx, f.u.ID, "phone")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.env.App.Keys.AddAppSlot(ctx, f.u.ID, ap.ID, plain, res.Unlocked); err != nil {
		t.Fatal(err)
	}

	m := f.deliver("INBOX", "Sealed hello", "the kumquat body")
	f.deliver("INBOX", "Other mail", "nothing special")
	if !m.Sealed {
		t.Fatal("delivered message is not sealed")
	}
	if got, _ := f.env.App.Store.MessageByID(ctx, f.u.ID, m.ID); !got.Locked || got.Subject != "" {
		t.Fatalf("stored message readable without a session: %+v", got)
	}

	// An app password from before the key has no slot: refused, with a hint.
	c0, _ := f.dial(false)
	if err := c0.Login(alice, old).Wait(); err == nil || !strings.Contains(err.Error(), "AUTHENTICATIONFAILED") ||
		!strings.Contains(err.Error(), "app password") {
		t.Fatalf("login with a slotless app password: %v", err)
	}

	c, _ := f.dial(false)
	if err := c.Login(alice, plain).Wait(); err != nil {
		t.Fatalf("login: %v", err)
	}
	if _, err := c.Select("INBOX", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	full := &imap.FetchItemBodySection{Peek: true}
	msgs := must(c.Fetch(imap.SeqSetNum(1), &imap.FetchOptions{Envelope: true, RFC822Size: true,
		BodySection: []*imap.FetchItemBodySection{full}}).Collect())(t)
	if len(msgs) != 1 {
		t.Fatalf("fetched %d", len(msgs))
	}
	if msgs[0].Envelope.Subject != "Sealed hello" {
		t.Errorf("ENVELOPE subject %q", msgs[0].Envelope.Subject)
	}
	if b := string(msgs[0].FindBodySection(full)); !strings.Contains(b, "the kumquat body") || int64(len(b)) != msgs[0].RFC822Size {
		t.Errorf("BODY[] = %q (size %d)", b, msgs[0].RFC822Size)
	}
	// FLAGS only (no subject decryption) still works.
	if _, err := c.Fetch(imap.SeqSetNum(1, 2), &imap.FetchOptions{Flags: true, UID: true}).Collect(); err != nil {
		t.Fatal(err)
	}

	search := func(c2 *imap.SearchCriteria) []uint32 {
		t.Helper()
		d := must(c.UIDSearch(c2, nil).Wait())(t)
		uids, _ := d.All.(imap.UIDSet).Nums()
		var out []uint32
		for _, u := range uids {
			out = append(out, uint32(u))
		}
		return out
	}
	for _, tc := range []struct {
		name string
		c    *imap.SearchCriteria
		want int
	}{
		{"SUBJECT", &imap.SearchCriteria{Header: []imap.SearchCriteriaHeaderField{{Key: "Subject", Value: "sealed"}}}, 1},
		{"BODY", &imap.SearchCriteria{Body: []string{"kumquat"}}, 1},
		{"TEXT subject", &imap.SearchCriteria{Text: []string{"hello"}}, 1},
		{"TEXT sender", &imap.SearchCriteria{Text: []string{"bob"}}, 2},
		{"BODY none", &imap.SearchCriteria{Body: []string{"papaya"}}, 0},
		{"HEADER", &imap.SearchCriteria{Header: []imap.SearchCriteriaHeaderField{{Key: "Message-ID", Value: "Sealed.hello"}}}, 1},
	} {
		if got := search(tc.c); len(got) != tc.want {
			t.Errorf("SEARCH %s: %v, want %d hits", tc.name, got, tc.want)
		}
	}

	// APPEND from the mail app is sealed too.
	raw := rawMessage("Appended draft", "appended body")
	ac := c.Append("Drafts", int64(len(raw)), nil)
	ac.Write([]byte(raw))
	ac.Close()
	if _, err := ac.Wait(); err != nil {
		t.Fatal(err)
	}
	drafts := mustMailbox(t, f, "Drafts")
	if dm, err := f.env.App.Store.MessageByUID(ctx, drafts.ID, 1); err != nil || !dm.Sealed {
		t.Fatalf("appended draft: %+v %v", dm, err)
	}

	// The account password opens the password slot.
	c2, _ := f.dial(true)
	if _, err := c2.Select("INBOX", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	msgs = must(c2.Fetch(imap.SeqSetNum(1), &imap.FetchOptions{Envelope: true}).Collect())(t)
	if msgs[0].Envelope.Subject != "Sealed hello" {
		t.Errorf("account password: subject %q", msgs[0].Envelope.Subject)
	}
}

// SEARCH HEADER on a field that is not cached decrypts the message: it
// counts against the same budget as body terms (store.SealedSearch).
func TestSealedHeaderSearchBudget(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	res, err := f.env.App.Keys.Login(ctx, f.u, pass)
	if err != nil || len(res.Unlocked) == 0 {
		t.Fatalf("key: %+v %v", res, err)
	}
	kr, err := f.env.App.Keys.Keyring(ctx, f.u.ID, res.Unlocked)
	if err != nil {
		t.Fatal(err)
	}
	m := f.deliver("INBOX", "Sealed hello", "body")
	if !m.Sealed {
		t.Fatal("not sealed")
	}
	ctx = crypt.WithKeyring(ctx, kr)
	a := f.env.App
	if ok, err := imappkg.HeaderSearch(ctx, a, nil, m, "Date", ""); err != nil || !ok {
		t.Fatalf("within the budget: %v %v", ok, err)
	}
	// The last message the budget allows is searched and charged; the next
	// is not decrypted.
	ss := a.Store.NewSealedSearch(ctx)
	for i := 0; i < store.SealedSearchMessages-1; i++ {
		ss.Spend(&store.Message{Size: 1})
	}
	if ok, _ := imappkg.HeaderSearch(ctx, a, ss, m, "Date", ""); !ok {
		t.Fatal("last message of the budget not searched")
	}
	if ok, _ := imappkg.HeaderSearch(ctx, a, ss, m, "Date", ""); ok {
		t.Fatal("budget not charged for the header search")
	}
	// The byte budget counts too.
	ss = a.Store.NewSealedSearch(ctx)
	ss.Spend(&store.Message{Size: store.SealedSearchBytes})
	if ok, _ := imappkg.HeaderSearch(ctx, a, ss, m, "Date", ""); ok {
		t.Fatal("over the byte budget")
	}
}
