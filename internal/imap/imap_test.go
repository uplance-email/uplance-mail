package imap_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"

	"uplancemail/internal/app"
	"uplancemail/internal/apptest"
	imappkg "uplancemail/internal/imap"
	"uplancemail/internal/store"
)

const (
	alice = "alice@example.test"
	pass  = "correct horse battery staple"
)

type fixture struct {
	t   *testing.T
	env *apptest.Env
	u   *store.User
}

func setup(t *testing.T, opts ...apptest.Option) *fixture {
	t.Helper()
	env := apptest.Start(t, opts...)
	env.Domain("example.test")
	u := env.User(alice, pass)
	return &fixture{t: t, env: env, u: u}
}

// updates collects unilateral server data for one client.
type updates struct {
	exists  chan uint32
	expunge chan uint32
	fetch   chan *imapclient.FetchMessageBuffer
}

func (f *fixture) dial(login bool) (*imapclient.Client, *updates) {
	f.t.Helper()
	up := &updates{exists: make(chan uint32, 100), expunge: make(chan uint32, 100), fetch: make(chan *imapclient.FetchMessageBuffer, 100)}
	opts := &imapclient.Options{
		TLSConfig: f.env.TLSClientConfig(),
		UnilateralDataHandler: &imapclient.UnilateralDataHandler{
			Expunge: func(seq uint32) { up.expunge <- seq },
			Mailbox: func(d *imapclient.UnilateralDataMailbox) {
				if d.NumMessages != nil {
					up.exists <- *d.NumMessages
				}
			},
			Fetch: func(msg *imapclient.FetchMessageData) {
				buf, err := msg.Collect()
				if err == nil {
					up.fetch <- buf
				}
			},
		},
	}
	c, err := imapclient.DialTLS(f.env.App.Addr(app.ListenIMAPS), opts)
	if err != nil {
		f.t.Fatalf("dial: %v", err)
	}
	f.t.Cleanup(func() { c.Close() })
	if login {
		if err := c.Login(alice, pass).Wait(); err != nil {
			f.t.Fatalf("login: %v", err)
		}
	}
	return c, up
}

func (f *fixture) deliver(mailbox, subject, body string) *store.Message {
	f.t.Helper()
	ctx := context.Background()
	mb, err := f.env.App.Store.MailboxByName(ctx, f.u.ID, mailbox)
	if err != nil {
		f.t.Fatal(err)
	}
	m, err := f.env.App.Store.AppendRaw(ctx, store.AppendParams{MailboxID: mb.ID}, strings.NewReader(rawMessage(subject, body)))
	if err != nil {
		f.t.Fatal(err)
	}
	return m
}

func rawMessage(subject, body string) string {
	return "From: Bob Example <bob@remote.test>\r\n" +
		"To: Alice <alice@example.test>\r\n" +
		"Subject: " + subject + "\r\n" +
		"Date: Tue, 03 Nov 2026 10:00:00 +0000\r\n" +
		"Message-ID: <" + strings.ReplaceAll(subject, " ", ".") + "@remote.test>\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"\r\n" + body + "\r\n"
}

func must[T any](v T, err error) func(t *testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func wait[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
	panic("unreachable")
}

// ---------------------------------------------------------------- tests

func TestLoginAndCapabilities(t *testing.T) {
	f := setup(t)
	c, _ := f.dial(false)
	if err := c.Login(alice, "wrong password").Wait(); err == nil {
		t.Fatal("login with a wrong password succeeded")
	}
	if err := c.Login(alice, pass).Wait(); err != nil {
		t.Fatalf("login: %v", err)
	}
	caps := must(c.Capability().Wait())(t)
	for _, want := range []imap.Cap{imap.CapIMAP4rev1, imap.CapIMAP4rev2, imap.CapIdle, imap.CapMove, imap.CapUIDPlus,
		imap.CapSpecialUse, imap.CapNamespace, imap.CapListStatus, imap.CapESearch, imap.CapLiteralPlus, imap.CapEnable} {
		if !caps.Has(want) {
			t.Errorf("capability %s missing (have %v)", want, caps)
		}
	}
	ns := must(c.Namespace().Wait())(t)
	if len(ns.Personal) != 1 || ns.Personal[0].Delim != '/' {
		t.Errorf("namespace = %+v", ns)
	}

	// App passwords work too, via AUTHENTICATE PLAIN.
	plain, _, err := f.env.App.Auth.CreateAppPassword(context.Background(), f.u.ID, "phone")
	if err != nil {
		t.Fatal(err)
	}
	c2, _ := f.dial(false)
	if err := c2.Login(alice, plain).Wait(); err != nil {
		t.Fatalf("login with app password: %v", err)
	}
}

func TestPlaintextRefusedBeforeTLS(t *testing.T) {
	f := setup(t, apptest.WithEnv("UPLANCEMAIL_IMAP_PLAINTEXT_AUTH", "0"))
	addr := f.env.App.Addr(app.ListenIMAP)
	c, err := imapclient.DialInsecure(addr, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Login(alice, pass).Wait(); err == nil {
		t.Fatal("plaintext LOGIN accepted before STARTTLS")
	}
	c2, err := imapclient.DialStartTLS(addr, &imapclient.Options{TLSConfig: f.env.TLSClientConfig()})
	if err != nil {
		t.Fatalf("STARTTLS: %v", err)
	}
	defer c2.Close()
	if err := c2.Login(alice, pass).Wait(); err != nil {
		t.Fatalf("login after STARTTLS: %v", err)
	}
}

func TestMailboxManagement(t *testing.T) {
	f := setup(t)
	c, _ := f.dial(true)

	list := must(c.List("", "*", nil).Collect())(t)
	attrs := map[string][]imap.MailboxAttr{}
	for _, l := range list {
		attrs[l.Mailbox] = l.Attrs
	}
	for name, attr := range map[string]imap.MailboxAttr{"Sent": imap.MailboxAttrSent, "Drafts": imap.MailboxAttrDrafts,
		"Junk": imap.MailboxAttrJunk, "Trash": imap.MailboxAttrTrash, "Archive": imap.MailboxAttrArchive} {
		if !slices.Contains(attrs[name], attr) {
			t.Errorf("%s attrs = %v, want %s", name, attrs[name], attr)
		}
	}
	if _, ok := attrs["INBOX"]; !ok {
		t.Fatalf("INBOX not listed: %v", attrs)
	}

	// CREATE with hierarchy creates the parent.
	if err := c.Create("Work/2026", nil).Wait(); err != nil {
		t.Fatalf("create: %v", err)
	}
	list = must(c.List("", "Work*", nil).Collect())(t)
	if len(list) != 2 || !slices.Contains(list[0].Attrs, imap.MailboxAttrHasChildren) {
		t.Fatalf("LIST Work* = %+v", list)
	}
	if err := c.Create("Work", nil).Wait(); err == nil {
		t.Error("creating an existing mailbox succeeded")
	}
	if err := c.Rename("Work", "Jobs", nil).Wait(); err != nil {
		t.Fatalf("rename: %v", err)
	}
	list = must(c.List("", "Jobs/%", nil).Collect())(t)
	if len(list) != 1 || list[0].Mailbox != "Jobs/2026" {
		t.Fatalf("after rename: %+v", list)
	}
	if err := c.Delete("Jobs/2026").Wait(); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := c.Delete("Sent").Wait(); err == nil {
		t.Error("deleting a special-use mailbox succeeded")
	}

	// Subscriptions.
	if err := c.Unsubscribe("Jobs").Wait(); err != nil {
		t.Fatal(err)
	}
	sub := must(c.List("", "*", &imap.ListOptions{SelectSubscribed: true}).Collect())(t)
	for _, l := range sub {
		if l.Mailbox == "Jobs" {
			t.Errorf("unsubscribed mailbox listed: %+v", l)
		}
	}

	// STATUS and LIST-STATUS.
	f.deliver("INBOX", "one", "hello")
	f.deliver("INBOX", "two", "world")
	st := must(c.Status("INBOX", &imap.StatusOptions{NumMessages: true, NumUnseen: true, UIDNext: true, UIDValidity: true, Size: true}).Wait())(t)
	if *st.NumMessages != 2 || *st.NumUnseen != 2 || st.UIDNext != 3 || st.UIDValidity == 0 || *st.Size == 0 {
		t.Errorf("STATUS = %+v", st)
	}
	ls := must(c.List("", "INBOX", &imap.ListOptions{ReturnStatus: &imap.StatusOptions{NumMessages: true}}).Collect())(t)
	if len(ls) != 1 || ls[0].Status == nil || *ls[0].Status.NumMessages != 2 {
		t.Errorf("LIST-STATUS = %+v", ls)
	}

	// CREATE-SPECIAL-USE refuses a second \Sent.
	if err := c.Create("Sent2", &imap.CreateOptions{SpecialUse: []imap.MailboxAttr{imap.MailboxAttrSent}}).Wait(); err == nil {
		t.Error("second \\Sent mailbox created")
	}
}

func TestFetchStoreSearch(t *testing.T) {
	f := setup(t)
	c, _ := f.dial(true)

	// APPEND with flags and internal date (as clients do for Sent/Drafts).
	date := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	msg := rawMessage("Quarterly report", "The numbers are attached. Pineapple.")
	ac := c.Append("Drafts", int64(len(msg)), &imap.AppendOptions{Flags: []imap.Flag{imap.FlagDraft, imap.FlagSeen, "$Label1"}, Time: date})
	if _, err := ac.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	if err := ac.Close(); err != nil {
		t.Fatal(err)
	}
	ad := must(ac.Wait())(t)
	if ad.UID != 1 || ad.UIDValidity == 0 {
		t.Errorf("APPENDUID = %+v", ad)
	}
	nc := c.Append("Nope", 1, nil)
	nc.Write([]byte("x"))
	nc.Close()
	if _, err := nc.Wait(); err == nil || !strings.Contains(err.Error(), "TRYCREATE") {
		t.Errorf("append to missing mailbox: %v", err)
	}

	f.deliver("INBOX", "hello there", "first body mango")
	f.deliver("INBOX", "second mail", "second body pineapple")
	f.deliver("INBOX", "third mail", "third body")

	sel := must(c.Select("INBOX", nil).Wait())(t)
	if sel.NumMessages != 3 {
		t.Fatalf("EXISTS = %d", sel.NumMessages)
	}

	msgs := must(c.Fetch(imap.SeqSetNum(1, 2, 3), &imap.FetchOptions{
		Flags: true, Envelope: true, RFC822Size: true, InternalDate: true, UID: true,
		BodyStructure: &imap.FetchItemBodyStructure{Extended: true},
	}).Collect())(t)
	if len(msgs) != 3 {
		t.Fatalf("fetched %d messages", len(msgs))
	}
	m := msgs[0]
	if m.Envelope.Subject != "hello there" || len(m.Envelope.From) != 1 || m.Envelope.From[0].Addr() != "bob@remote.test" ||
		m.Envelope.MessageID != "hello.there@remote.test" || m.RFC822Size == 0 || m.UID != 1 {
		t.Errorf("message 1 = %+v / %+v", m, m.Envelope)
	}
	if bs, ok := m.BodyStructure.(*imap.BodyStructureSinglePart); !ok || bs.Type != "text" || bs.Subtype != "plain" {
		t.Errorf("BODYSTRUCTURE = %#v", m.BodyStructure)
	}
	if len(m.Flags) != 0 {
		t.Errorf("flags = %v, want none", m.Flags)
	}

	// Body sections: PEEK keeps \Seen off; partial; header fields.
	full := &imap.FetchItemBodySection{Peek: true}
	part := &imap.FetchItemBodySection{Peek: true, Partial: &imap.SectionPartial{Offset: 0, Size: 10}}
	hdr := &imap.FetchItemBodySection{Peek: true, Specifier: imap.PartSpecifierHeader, HeaderFields: []string{"Subject"}}
	text := &imap.FetchItemBodySection{Peek: true, Specifier: imap.PartSpecifierText}
	msgs = must(c.Fetch(imap.SeqSetNum(1), &imap.FetchOptions{BodySection: []*imap.FetchItemBodySection{full, part, hdr, text}}).Collect())(t)
	got := msgs[0]
	if b := string(got.FindBodySection(full)); !strings.Contains(b, "first body mango") || int64(len(b)) != m.RFC822Size {
		t.Errorf("BODY[] = %q", b)
	}
	if b := string(got.FindBodySection(part)); b != "From: Bob " {
		t.Errorf("BODY[]<0.10> = %q", b)
	}
	if b := string(got.FindBodySection(hdr)); b != "Subject: hello there\r\n\r\n" {
		t.Errorf("BODY[HEADER.FIELDS (Subject)] = %q", b)
	}
	if b := string(got.FindBodySection(text)); b != "first body mango\r\n" {
		t.Errorf("BODY[TEXT] = %q", b)
	}
	// Non-peek BODY[] sets \Seen and reports it.
	msgs = must(c.Fetch(imap.SeqSetNum(1), &imap.FetchOptions{BodySection: []*imap.FetchItemBodySection{{}}}).Collect())(t)
	if !slices.Contains(msgs[0].Flags, imap.FlagSeen) {
		t.Errorf("BODY[] did not set \\Seen: %v", msgs[0].Flags)
	}

	// STORE flags and keywords.
	stored := must(c.Store(imap.SeqSetNum(2), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Flags: []imap.Flag{imap.FlagFlagged, "$Important"}}, nil).Collect())(t)
	if len(stored) != 1 || !slices.Contains(stored[0].Flags, imap.FlagFlagged) || !slices.Contains(stored[0].Flags, "$Important") {
		t.Errorf("STORE response = %+v", stored)
	}
	if err := c.Store(imap.SeqSetNum(2), &imap.StoreFlags{Op: imap.StoreFlagsDel, Silent: true, Flags: []imap.Flag{"$Important"}}, nil).Close(); err != nil {
		t.Fatal(err)
	}
	sm, _ := f.env.App.Store.MessageByUID(context.Background(), mustMailbox(t, f, "INBOX").ID, 2)
	if !sm.Flags.Has(store.FlagFlagged) || len(sm.Keywords) != 0 {
		t.Errorf("stored flags = %v %v", sm.Flags, sm.Keywords)
	}

	// SEARCH.
	search := func(c2 *imap.SearchCriteria, uid bool) []uint32 {
		t.Helper()
		var cmd *imapclient.SearchCommand
		if uid {
			cmd = c.UIDSearch(c2, nil)
		} else {
			cmd = c.Search(c2, nil)
		}
		d := must(cmd.Wait())(t)
		var out []uint32
		switch all := d.All.(type) {
		case imap.SeqSet:
			out, _ = all.Nums()
		case imap.UIDSet:
			uids, _ := all.Nums()
			for _, u := range uids {
				out = append(out, uint32(u))
			}
		}
		return out
	}
	for name, tc := range map[string]struct {
		c    imap.SearchCriteria
		uid  bool
		want []uint32
	}{
		"all":         {imap.SearchCriteria{}, false, []uint32{1, 2, 3}},
		"flagged":     {imap.SearchCriteria{Flag: []imap.Flag{imap.FlagFlagged}}, false, []uint32{2}},
		"unseen":      {imap.SearchCriteria{NotFlag: []imap.Flag{imap.FlagSeen}}, true, []uint32{2, 3}},
		"subject":     {imap.SearchCriteria{Header: []imap.SearchCriteriaHeaderField{{Key: "Subject", Value: "MAIL"}}}, false, []uint32{2, 3}},
		"from":        {imap.SearchCriteria{Header: []imap.SearchCriteriaHeaderField{{Key: "From", Value: "bob@remote"}}}, false, []uint32{1, 2, 3}},
		"other hdr":   {imap.SearchCriteria{Header: []imap.SearchCriteriaHeaderField{{Key: "MIME-Version", Value: ""}}}, false, []uint32{1, 2, 3}},
		"body":        {imap.SearchCriteria{Body: []string{"pineapple"}}, false, []uint32{2}},
		"text":        {imap.SearchCriteria{Text: []string{"mango"}}, true, []uint32{1}},
		"or":          {imap.SearchCriteria{Or: [][2]imap.SearchCriteria{{{Body: []string{"mango"}}, {Flag: []imap.Flag{imap.FlagFlagged}}}}}, false, []uint32{1, 2}},
		"not":         {imap.SearchCriteria{Not: []imap.SearchCriteria{{Flag: []imap.Flag{imap.FlagFlagged}}}}, false, []uint32{1, 3}},
		"larger":      {imap.SearchCriteria{Larger: 1 << 20}, false, nil},
		"uid range":   {imap.SearchCriteria{UID: []imap.UIDSet{{{Start: 2, Stop: 0}}}}, true, []uint32{2, 3}},
		"since":       {imap.SearchCriteria{Since: time.Now().Add(-48 * time.Hour)}, false, []uint32{1, 2, 3}},
		"sent before": {imap.SearchCriteria{SentBefore: time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC)}, false, nil},
	} {
		if got := search(&tc.c, tc.uid); !slices.Equal(got, tc.want) {
			t.Errorf("search %s = %v, want %v", name, got, tc.want)
		}
	}

	// EXAMINE is read-only: no implicit \Seen, no STORE.
	must(c.Select("Drafts", &imap.SelectOptions{ReadOnly: true}).Wait())(t)
	if err := c.Store(imap.SeqSetNum(1), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Flags: []imap.Flag{imap.FlagFlagged}}, nil).Close(); err == nil {
		t.Error("STORE in EXAMINE succeeded")
	}
	d := must(c.Fetch(imap.SeqSetNum(1), &imap.FetchOptions{Flags: true, InternalDate: true}).Collect())(t)
	if !d[0].InternalDate.Equal(date) || !slices.Contains(d[0].Flags, imap.FlagDraft) || !slices.Contains(d[0].Flags, "$Label1") {
		t.Errorf("appended draft = %+v", d[0])
	}
}

func mustMailbox(t *testing.T, f *fixture, name string) *store.Mailbox {
	t.Helper()
	mb, err := f.env.App.Store.MailboxByName(context.Background(), f.u.ID, name)
	if err != nil {
		t.Fatal(err)
	}
	return mb
}

func TestCopyMoveExpunge(t *testing.T) {
	f := setup(t)
	for i := 1; i <= 5; i++ {
		f.deliver("INBOX", fmt.Sprintf("msg %d", i), "body")
	}
	c, _ := f.dial(true)
	other, oup := f.dial(true)
	must(c.Select("INBOX", nil).Wait())(t)
	must(other.Select("INBOX", nil).Wait())(t)

	cd := must(c.Copy(imap.SeqSetNum(1, 2), "Archive").Wait())(t)
	if cd.UIDValidity == 0 || cd.SourceUIDs.String() != "1:2" || cd.DestUIDs.String() != "1:2" {
		t.Errorf("COPYUID = %+v", cd)
	}
	if err := func() error { _, err := c.Copy(imap.SeqSetNum(1), "Missing").Wait(); return err }(); err == nil ||
		!strings.Contains(err.Error(), "TRYCREATE") {
		t.Errorf("copy to missing mailbox: %v", err)
	}

	// MOVE 2 and 4 (UIDs 2, 4) to Trash.
	md := must(c.Move(imap.SeqSetNum(2, 4), "Trash").Wait())(t)
	if md.SourceUIDs.String() != "2,4" || md.DestUIDs.String() != "1:2" {
		t.Errorf("MOVE COPYUID = %+v", md)
	}
	if c.Mailbox().NumMessages != 3 {
		t.Errorf("after MOVE NumMessages = %d", c.Mailbox().NumMessages)
	}
	msgs := must(c.Fetch(imap.SeqSetNum(1, 2, 3), &imap.FetchOptions{UID: true}).Collect())(t)
	var uids []imap.UID
	for _, m := range msgs {
		uids = append(uids, m.UID)
	}
	if !slices.Equal(uids, []imap.UID{1, 3, 5}) {
		t.Errorf("UIDs after MOVE = %v", uids)
	}

	// The other session learns about the moves on its next command.
	if err := other.Noop().Wait(); err != nil {
		t.Fatal(err)
	}
	var seqs []uint32
	for len(seqs) < 2 {
		seqs = append(seqs, wait(t, oup.expunge, "EXPUNGE in other session"))
	}
	if !slices.Equal(seqs, []uint32{4, 2}) {
		t.Errorf("other session EXPUNGEs = %v, want [4 2]", seqs)
	}

	// \Deleted + EXPUNGE (seq 3 = UID 5) and UID EXPUNGE leaves others alone.
	if err := c.Store(imap.SeqSetNum(1, 3), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagDeleted}}, nil).Close(); err != nil {
		t.Fatal(err)
	}
	gone := must(c.UIDExpunge(imap.UIDSetNum(5)).Collect())(t)
	if !slices.Equal(gone, []uint32{3}) {
		t.Errorf("UID EXPUNGE 5 = %v", gone)
	}
	gone = must(c.Expunge().Collect())(t)
	if !slices.Equal(gone, []uint32{1}) {
		t.Errorf("EXPUNGE = %v", gone)
	}
	if n := must(c.Status("Archive", &imap.StatusOptions{NumMessages: true}).Wait())(t).NumMessages; *n != 2 {
		t.Errorf("Archive has %d messages", *n)
	}
	if err := other.Noop().Wait(); err != nil {
		t.Fatal(err)
	}
	if left := must(other.Fetch(imap.SeqSet{{Start: 1, Stop: 0}}, &imap.FetchOptions{UID: true}).Collect())(t); len(left) != 1 || left[0].UID != 3 {
		t.Errorf("other session view after expunges: %+v", left)
	}
}

func TestIdleNotifications(t *testing.T) {
	f := setup(t)
	f.deliver("INBOX", "existing", "body")
	c, up := f.dial(true)
	must(c.Select("INBOX", nil).Wait())(t)
	idle, err := c.Idle()
	if err != nil {
		t.Fatal(err)
	}

	// New delivery through SMTP.
	if err := f.env.SMTPSend("bob@remote.test", []string{alice}, rawMessage("pushed", "hi")); err != nil {
		t.Fatalf("smtp: %v", err)
	}
	if n := wait(t, up.exists, "EXISTS after delivery"); n != 2 {
		t.Errorf("EXISTS %d, want 2", n)
	}

	// A flag change from another session.
	other, _ := f.dial(true)
	must(other.Select("INBOX", nil).Wait())(t)
	if err := other.Store(imap.SeqSetNum(1), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Flags: []imap.Flag{imap.FlagFlagged}}, nil).Close(); err != nil {
		t.Fatal(err)
	}
	fm := wait(t, up.fetch, "FETCH FLAGS")
	if fm.SeqNum != 1 || !slices.Contains(fm.Flags, imap.FlagFlagged) {
		t.Errorf("FETCH update = %+v", fm)
	}

	// An expunge from the web/store side.
	mb := mustMailbox(t, f, "INBOX")
	if _, _, err := f.env.App.Store.Expunge(context.Background(), store.ExpungeParams{MailboxID: mb.ID, Sel: store.UIDSel{UIDs: []uint32{1}}}); err != nil {
		t.Fatal(err)
	}
	if seq := wait(t, up.expunge, "EXPUNGE"); seq != 1 {
		t.Errorf("EXPUNGE %d, want 1", seq)
	}

	if err := idle.Close(); err != nil {
		t.Fatal(err)
	}
	if err := idle.Wait(); err != nil {
		t.Fatal(err)
	}
	msgs := must(c.Fetch(imap.SeqSetNum(1), &imap.FetchOptions{Envelope: true}).Collect())(t)
	if len(msgs) != 1 || msgs[0].Envelope.Subject != "pushed" {
		t.Errorf("after IDLE: %+v", msgs)
	}
}

func TestAppendQuota(t *testing.T) {
	f := setup(t)
	q := int64(600)
	if err := f.env.App.Store.UpdateUser(context.Background(), f.u.ID, store.UserUpdate{QuotaBytes: &q}); err != nil {
		t.Fatal(err)
	}
	c, _ := f.dial(true)
	appendMsg := func(body string) error {
		msg := rawMessage("q", body)
		ac := c.Append("Sent", int64(len(msg)), nil)
		ac.Write([]byte(msg))
		ac.Close()
		_, err := ac.Wait()
		return err
	}
	if err := appendMsg("small"); err != nil {
		t.Fatalf("first append: %v", err)
	}
	err := appendMsg(strings.Repeat("x", 500))
	if err == nil || !strings.Contains(err.Error(), "OVERQUOTA") {
		t.Fatalf("append over quota: %v", err)
	}
}

func TestPerIPConnectionLimit(t *testing.T) {
	f := setup(t, apptest.WithEnv("UPLANCEMAIL_IMAP_MAX_CONN_PER_IP", "1"))
	first, _ := f.dial(true)
	c, err := imapclient.DialTLS(f.env.App.Addr(app.ListenIMAPS), &imapclient.Options{TLSConfig: f.env.TLSClientConfig()})
	if err == nil {
		err = c.Login(alice, pass).Wait()
		c.Close()
	}
	if err == nil {
		t.Fatal("second connection from the same address was accepted")
	}
	first.Close()
	<-first.Closed()
	time.Sleep(100 * time.Millisecond) // let the server notice the close
	f.dial(true)
}

func TestCredentialChangeEndsSessions(t *testing.T) {
	t.Cleanup(imappkg.SetAuthRecheck(50 * time.Millisecond))
	f := setup(t)
	busy, _ := f.dial(true)
	must(busy.Select("INBOX", nil).Wait())(t)
	idler, _ := f.dial(true)
	must(idler.Select("INBOX", nil).Wait())(t)
	idle, err := idler.Idle()
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()

	if err := f.env.App.Auth.SetPassword(context.Background(), f.u.ID, "a different long password", ""); err != nil {
		t.Fatal(err)
	}
	if err := busy.Noop().Wait(); err == nil {
		if _, err := busy.List("", "*", nil).Collect(); err == nil {
			t.Fatal("commands still work after the password changed")
		}
	}
	for name, c := range map[string]*imapclient.Client{"busy": busy, "idle": idler} {
		select {
		case <-c.Closed():
		case <-time.After(5 * time.Second):
			t.Fatalf("%s connection not closed after the password change", name)
		}
	}

	// A suspended account cannot log in again, even with the right password.
	suspended := store.UserSuspended
	if err := f.env.App.Store.UpdateUser(context.Background(), f.u.ID, store.UserUpdate{Status: &suspended}); err != nil {
		t.Fatal(err)
	}
	c, _ := f.dial(false)
	if err := c.Login(alice, "a different long password").Wait(); err == nil {
		t.Fatal("suspended user logged in")
	}
}
