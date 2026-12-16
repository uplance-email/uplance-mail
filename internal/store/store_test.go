package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"uplancemail/internal/events"
)

func TestMain(m *testing.M) {
	// A feature-owned migration set, to exercise the registry.
	RegisterMigrations("testfeat", fstest.MapFS{
		"0001_init.sql": {Data: []byte("CREATE TABLE testfeat_items (id INTEGER PRIMARY KEY, blob_id INTEGER REFERENCES blobs (id));\r\n")},
		"0002_more.sql": {Data: []byte("ALTER TABLE testfeat_items ADD COLUMN note TEXT NOT NULL DEFAULT '';")},
	})
	os.Exit(m.Run())
}

type fixture struct {
	*testing.T
	s    *Store
	bus  *events.Bus
	user *User
	dir  string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	bus := events.New()
	// A spool of its own, outside the data directory as in production (RAM):
	// the default one (os.TempDir) is shared by every test and dev run, and
	// GCBlobs would count their old leftovers.
	s, err := Open(ctx, Options{Dir: dir, Bus: bus, SpoolDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if _, err := s.CreateDomain(ctx, CreateDomainParams{Name: "Example.ORG", Kind: DomainPlatform, Verified: true}); err != nil {
		t.Fatal(err)
	}
	u, err := s.CreateUser(ctx, CreateUserParams{Email: "Alice@example.org", PasswordHash: "x", AllowV1: true})
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{T: t, s: s, bus: bus, user: u, dir: dir}
}

func rawMsg(id, refs, subject, body string) string {
	h := "From: Bob <bob@remote.test>\r\nTo: alice@example.org\r\nSubject: " + subject + "\r\n" +
		"Date: Tue, 24 Nov 2026 10:00:00 +0000\r\nMessage-ID: <" + id + ">\r\n"
	if refs != "" {
		h += "References: " + refs + "\r\n"
	}
	return h + "\r\n" + body + "\r\n"
}

func (f *fixture) mailbox(role string) *Mailbox {
	f.Helper()
	mb, err := f.s.MailboxBySpecialUse(context.Background(), f.user.ID, role)
	if err != nil {
		f.Fatal(err)
	}
	return mb
}

func (f *fixture) append(mailboxID int64, raw string, flags Flags) *Message {
	f.Helper()
	m, err := f.s.AppendRaw(context.Background(), AppendParams{MailboxID: mailboxID, Flags: flags}, strings.NewReader(raw))
	if err != nil {
		f.Fatal(err)
	}
	return m
}

func (f *fixture) used() int64 {
	f.Helper()
	u, err := f.s.UserByID(context.Background(), f.user.ID)
	if err != nil {
		f.Fatal(err)
	}
	return u.UsedBytes
}

func (f *fixture) count(query string, args ...any) int {
	f.Helper()
	var n int
	if err := f.s.Reader().QueryRow(query, args...).Scan(&n); err != nil {
		f.Fatal(err)
	}
	return n
}

func TestOpenMigrateReopen(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	for i := 0; i < 2; i++ { // second open must be a no-op
		s, err := Open(ctx, Options{Dir: dir})
		if err != nil {
			t.Fatalf("open #%d: %v", i, err)
		}
		var n int
		if err := s.Reader().QueryRow(`SELECT count(*) FROM schema_migrations WHERE owner = 'testfeat'`).Scan(&n); err != nil || n != 2 {
			t.Fatalf("feature migrations applied: %d %v", n, err)
		}
		if _, err := s.Reader().Exec(`DELETE FROM users`); err == nil {
			t.Fatal("reader pool must be read-only")
		}
		s.Close()
	}
}

func TestMigrationChecks(t *testing.T) {
	if _, err := loadMigrations("x", fstest.MapFS{"1_bad.sql": {Data: []byte("")}}); err == nil {
		t.Fatal("bad file name accepted")
	}
	a, _ := loadMigrations("x", fstest.MapFS{"0001_a.sql": {Data: []byte("SELECT 1;\r\n")}})
	b, _ := loadMigrations("x", fstest.MapFS{"0001_a.sql": {Data: []byte("SELECT 1;\n")}})
	if a[0].checksum != b[0].checksum {
		t.Fatal("checksum must ignore CRLF")
	}
	// A modified, already applied migration must be refused.
	ctx := context.Background()
	dir := t.TempDir()
	s, err := Open(ctx, Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.w.Exec(`UPDATE schema_migrations SET checksum = 'tampered' WHERE owner = 'core' AND version = 1`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := Open(ctx, Options{Dir: dir}); err == nil || !strings.Contains(err.Error(), "modified") {
		t.Fatalf("want modified-migration error, got %v", err)
	}
}

func TestUsersDomainsMailboxes(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if f.user.Email != "alice@example.org" {
		t.Fatalf("email not canonicalized: %q", f.user.Email)
	}
	if _, err := f.s.CreateUser(ctx, CreateUserParams{Email: "alice@example.org", PasswordHash: "x", AllowV1: true}); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate user: %v", err)
	}
	if _, err := f.s.CreateUser(ctx, CreateUserParams{Email: "x@nowhere.test", PasswordHash: "x", AllowV1: true}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown domain: %v", err)
	}
	if _, err := f.s.CreateDomain(ctx, CreateDomainParams{Name: "example.org", Kind: DomainPlatform}); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate domain: %v", err)
	}
	mbs, err := f.s.ListMailboxes(ctx, f.user.ID)
	if err != nil || len(mbs) != len(DefaultMailboxes) || mbs[0].Name != "INBOX" {
		t.Fatalf("default mailboxes: %v %v", mbs, err)
	}
	seen := map[uint32]bool{}
	for _, mb := range mbs {
		if seen[mb.UIDValidity] || mb.UIDNext != 1 || mb.HighestModSeq != 1 {
			t.Fatalf("mailbox init state wrong: %+v", mb)
		}
		seen[mb.UIDValidity] = true
	}
	if mb, err := f.s.MailboxByName(ctx, f.user.ID, "inbox"); err != nil || mb.SpecialUse != SpecialInbox {
		t.Fatalf("INBOX must be case-insensitive: %v", err)
	}

	// Rename moves children; delete + recreate yields a larger UIDVALIDITY.
	a, _ := f.s.CreateMailbox(ctx, f.user.ID, "Work", "")
	if _, err := f.s.CreateMailbox(ctx, f.user.ID, "Work/2026", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.CreateMailbox(ctx, f.user.ID, "Work", ""); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate mailbox: %v", err)
	}
	if err := f.s.RenameMailbox(ctx, f.user.ID, a.ID, "Job"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.MailboxByName(ctx, f.user.ID, "Job/2026"); err != nil {
		t.Fatalf("child not renamed: %v", err)
	}
	if err := f.s.DeleteMailbox(ctx, f.user.ID, a.ID); err != nil {
		t.Fatal(err)
	}
	b, err := f.s.CreateMailbox(ctx, f.user.ID, "Job", "")
	if err != nil || b.UIDValidity <= a.UIDValidity {
		t.Fatalf("UIDVALIDITY must grow on re-creation: %d -> %d (%v)", a.UIDValidity, b.UIDValidity, err)
	}
	if err := f.s.DeleteMailbox(ctx, f.user.ID, f.mailbox(SpecialInbox).ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("INBOX deletion must be refused: %v", err)
	}
	if _, err := f.s.MailboxByID(ctx, f.user.ID+1, b.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("mailbox lookups must be scoped to the user: %v", err)
	}
}

func TestAppendUIDModSeq(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	inbox := f.mailbox(SpecialInbox)
	sub := f.bus.Subscribe(f.user.ID, 16)
	defer sub.Close()

	var lastUID uint32
	var lastMod uint64 = inbox.HighestModSeq
	var size int64
	for i := 1; i <= 5; i++ {
		m := f.append(inbox.ID, rawMsg(fmt.Sprintf("m%d@x", i), "", "Hello", fmt.Sprintf("body %d", i)), 0)
		if m.UID != lastUID+1 {
			t.Fatalf("UID not consecutive: %d after %d", m.UID, lastUID)
		}
		if m.ModSeq <= lastMod {
			t.Fatalf("MODSEQ not increasing: %d after %d", m.ModSeq, lastMod)
		}
		lastUID, lastMod = m.UID, m.ModSeq
		size += m.Size
		if m.Subject != "Hello" || m.FromAddr != "bob@remote.test" || m.FromName != "Bob" || m.SentAt.IsZero() ||
			!strings.HasPrefix(m.Preview, "body") || len(m.Envelope().To) != 1 {
			t.Fatalf("cached headers wrong: %+v", m)
		}
	}
	mb, _ := f.s.MailboxByID(ctx, f.user.ID, inbox.ID)
	if mb.UIDNext != 6 || mb.HighestModSeq != lastMod || mb.Total != 5 || mb.Unseen != 5 {
		t.Fatalf("mailbox counters: %+v", mb)
	}
	if got := f.used(); got != size {
		t.Fatalf("used_bytes = %d, want %d", got, size)
	}
	ev := <-sub.C
	if ev.Type != events.MessageAdded || ev.MailboxID != inbox.ID || ev.UID != 1 || ev.MessageID == 0 {
		t.Fatalf("event: %+v", ev)
	}

	// Flag changes bump MODSEQ once per call and maintain the unseen counter.
	res, err := f.s.StoreFlags(ctx, StoreFlagsParams{MailboxID: inbox.ID, Sel: UIDSel{UIDs: []uint32{1, 2, 99}}, Op: FlagsAdd,
		Flags: FlagSeen, Keywords: []string{"$Forwarded"}})
	if err != nil || len(res.Changed) != 2 || res.ModSeq != lastMod+1 || res.Changed[0].ModSeq != res.ModSeq {
		t.Fatalf("StoreFlags: %+v %v", res, err)
	}
	again, _ := f.s.StoreFlags(ctx, StoreFlagsParams{MailboxID: inbox.ID, Sel: UIDSel{UIDs: []uint32{1, 2}}, Op: FlagsAdd, Flags: FlagSeen})
	if len(again.Changed) != 0 || again.ModSeq != res.ModSeq {
		t.Fatalf("no-op store must not bump MODSEQ: %+v", again)
	}
	cond, _ := f.s.StoreFlags(ctx, StoreFlagsParams{MailboxID: inbox.ID, Sel: UIDSel{All: true}, Op: FlagsAdd, Flags: FlagFlagged,
		UnchangedSince: lastMod})
	if len(cond.Failed) != 2 || len(cond.Changed) != 3 {
		t.Fatalf("UNCHANGEDSINCE: %+v", cond)
	}
	if none, _ := f.s.StoreFlags(ctx, StoreFlagsParams{MailboxID: inbox.ID, Op: FlagsAdd, Flags: FlagDeleted}); len(none.Changed) != 0 {
		t.Fatal("zero UIDSel must select nothing")
	}
	mb, _ = f.s.MailboxByID(ctx, f.user.ID, inbox.ID)
	if mb.Unseen != 3 || mb.HighestModSeq != cond.ModSeq {
		t.Fatalf("after flags: %+v", mb)
	}
	m1, _ := f.s.MessageByUID(ctx, inbox.ID, 1)
	if !m1.Flags.Has(FlagSeen) || len(m1.Keywords) != 1 || m1.Keywords[0] != "$Forwarded" {
		t.Fatalf("flags not stored: %+v", m1)
	}
	changed, _ := f.s.ChangedSince(ctx, inbox.ID, lastMod)
	if len(changed) != 5 {
		t.Fatalf("ChangedSince: %d", len(changed))
	}
	if _, err := f.s.StoreFlags(ctx, StoreFlagsParams{MailboxID: inbox.ID, Sel: UIDSel{All: true}, Keywords: []string{"bad kw"}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid keyword accepted: %v", err)
	}

	// Pagination, newest first.
	page1, _ := f.s.ListMessages(ctx, ListParams{MailboxID: inbox.ID, Limit: 2})
	c, err := ParseCursor(CursorOf(page1[1]).String())
	if err != nil {
		t.Fatal(err)
	}
	page2, _ := f.s.ListMessages(ctx, ListParams{MailboxID: inbox.ID, Limit: 10, After: &c})
	if len(page1) != 2 || page1[0].UID != 5 || len(page2) != 3 || page2[0].UID != 3 {
		t.Fatalf("pagination: %d %d", len(page1), len(page2))
	}
	if msgs, _ := f.s.MessagesByUID(ctx, inbox.ID, 2, 4, 0); len(msgs) != 3 || msgs[0].UID != 2 {
		t.Fatalf("MessagesByUID: %d", len(msgs))
	}
}

func TestCopyMoveExpunge(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	inbox, archive, trash := f.mailbox(SpecialInbox), f.mailbox(SpecialArchive), f.mailbox(SpecialTrash)
	for i := 1; i <= 3; i++ {
		f.append(inbox.ID, rawMsg(fmt.Sprintf("c%d@x", i), "", "S", fmt.Sprintf("unique-%d", i)), FlagSeen)
	}
	m2, _ := f.s.MessageByUID(ctx, inbox.ID, 2)
	one := f.used() / 3

	// COPY: same blob, new rows, fresh UIDs in source order, flags kept.
	f.append(archive.ID, rawMsg("pre@x", "", "S", "pre"), 0) // so dst UIDs differ from src UIDs
	base := f.used()
	res, err := f.s.CopyMessages(ctx, inbox.ID, UIDSel{UIDs: []uint32{3, 2, 42}}, archive.ID)
	if err != nil || len(res) != 2 || res[0] != (CopyResult{SrcUID: 2, DstUID: 2, DstID: res[0].DstID}) || res[1].DstUID != 3 {
		t.Fatalf("copy: %+v %v", res, err)
	}
	cp, _ := f.s.MessageByID(ctx, f.user.ID, res[0].DstID)
	if cp.BlobID != m2.BlobID || cp.MailboxID != archive.ID || !cp.Flags.Has(FlagSeen) || cp.ThreadID != m2.ThreadID ||
		!cp.InternalDate.Equal(m2.InternalDate) {
		t.Fatalf("copy row: %+v", cp)
	}
	if n := f.count(`SELECT refcount FROM blobs WHERE id = ?`, m2.BlobID); n != 2 {
		t.Fatalf("refcount = %d, want 2", n)
	}
	if n := f.count(`SELECT count(*) FROM blobs`); n != 4 {
		t.Fatalf("blobs = %d, want 4 (copy must not duplicate)", n)
	}
	if got := f.used(); got != base+2*one {
		t.Fatalf("quota after copy: %d, want %d", got, base+2*one)
	}

	// EXPUNGE with OnlyDeleted touches only \Deleted messages.
	if _, err := f.s.StoreFlags(ctx, StoreFlagsParams{MailboxID: inbox.ID, Sel: UIDSel{UIDs: []uint32{2}}, Op: FlagsAdd, Flags: FlagDeleted}); err != nil {
		t.Fatal(err)
	}
	before, _ := f.s.MailboxByID(ctx, f.user.ID, inbox.ID)
	uids, modseq, err := f.s.Expunge(ctx, ExpungeParams{MailboxID: inbox.ID, Sel: UIDSel{All: true}, OnlyDeleted: true})
	if err != nil || len(uids) != 1 || uids[0] != 2 || modseq != before.HighestModSeq+1 {
		t.Fatalf("expunge: %v %d %v", uids, modseq, err)
	}
	if gone, _ := f.s.ExpungedSince(ctx, inbox.ID, before.HighestModSeq); len(gone) != 1 || gone[0] != 2 {
		t.Fatalf("tombstones: %v", gone)
	}
	if !f.s.Blobs().Exists(m2.BlobHash) {
		t.Fatal("blob removed while the copy still references it")
	}
	// UIDs are never reused.
	if m := f.append(inbox.ID, rawMsg("c4@x", "", "S", "unique-4"), 0); m.UID != 4 {
		t.Fatalf("UID reused: %d", m.UID)
	}

	// MOVE: copy + expunge atomically.
	mv, err := f.s.MoveMessages(ctx, archive.ID, UIDSel{UIDs: []uint32{2}}, trash.ID)
	if err != nil || len(mv) != 1 || mv[0].DstUID != 1 {
		t.Fatalf("move: %+v %v", mv, err)
	}
	if _, err := f.s.MessageByUID(ctx, archive.ID, 2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("source still present after move: %v", err)
	}
	// Dropping the last reference deletes row, FTS entry and file.
	if hits, _ := f.s.SearchMessages(ctx, SearchParams{UserID: f.user.ID, Query: "unique-2"}); len(hits) != 1 {
		t.Fatalf("search before final expunge: %d hits", len(hits))
	}
	if _, _, err := f.s.Expunge(ctx, ExpungeParams{MailboxID: trash.ID, Sel: UIDSel{All: true}}); err != nil {
		t.Fatal(err)
	}
	if f.s.Blobs().Exists(m2.BlobHash) || f.count(`SELECT count(*) FROM blobs WHERE id = ?`, m2.BlobID) != 0 {
		t.Fatal("unreferenced blob not removed")
	}
	if hits, _ := f.s.SearchMessages(ctx, SearchParams{UserID: f.user.ID, Query: "unique-2"}); len(hits) != 0 {
		t.Fatalf("expunged message still searchable: %d hits", len(hits))
	}
	// Counters and usage must equal a recount.
	for _, mb := range []*Mailbox{inbox, archive, trash} {
		got, _ := f.s.MailboxByID(ctx, f.user.ID, mb.ID)
		total := f.count(`SELECT count(*) FROM messages WHERE mailbox_id = ?`, mb.ID)
		unseen := f.count(`SELECT count(*) FROM messages WHERE mailbox_id = ? AND flags & 1 = 0`, mb.ID)
		if got.Total != total || got.Unseen != unseen {
			t.Fatalf("%s counters %d/%d, recount %d/%d", mb.Name, got.Total, got.Unseen, total, unseen)
		}
	}
	if got, want := f.used(), int64(f.count(`SELECT COALESCE(sum(size), 0) FROM messages`)); got != want {
		t.Fatalf("used_bytes %d, recount %d", got, want)
	}
}

func TestQuota(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	inbox, archive := f.mailbox(SpecialInbox), f.mailbox(SpecialArchive)
	first := f.append(inbox.ID, rawMsg("q1@x", "", "S", "one"), 0)
	quota := first.Size + first.Size/2 // room for one message, not two
	if err := f.s.UpdateUser(ctx, f.user.ID, UserUpdate{QuotaBytes: &quota}); err != nil {
		t.Fatal(err)
	}
	_, err := f.s.AppendRaw(ctx, AppendParams{MailboxID: inbox.ID}, strings.NewReader(rawMsg("q2@x", "", "S", "two")))
	if !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("want ErrQuotaExceeded, got %v", err)
	}
	mb, _ := f.s.MailboxByID(ctx, f.user.ID, inbox.ID)
	if mb.UIDNext != 2 || mb.Total != 1 || f.used() != first.Size || f.count(`SELECT count(*) FROM blobs`) != 1 {
		t.Fatalf("rejected append left state behind: %+v used=%d", mb, f.used())
	}
	if n, _ := f.s.GCBlobs(ctx); n != 0 {
		t.Fatalf("rejected append left %d files behind", n)
	}
	if _, err := f.s.CopyMessages(ctx, inbox.ID, UIDSel{All: true}, archive.ID); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("copy over quota: %v", err)
	}
	if _, err := f.s.MoveMessages(ctx, inbox.ID, UIDSel{All: true}, archive.ID); err != nil {
		t.Fatalf("move must work at quota: %v", err)
	}
	if _, err := f.s.AppendRaw(ctx, AppendParams{MailboxID: inbox.ID, IgnoreQuota: true}, strings.NewReader(rawMsg("q3@x", "", "S", "three"))); err != nil {
		t.Fatalf("IgnoreQuota: %v", err)
	}
	// Size limit. A spool of its own like newFixture's: the default one is
	// shared with every other test process.
	s2, err := Open(ctx, Options{Dir: t.TempDir(), SpoolDir: t.TempDir(), MaxMessageBytes: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if _, err := s2.PrepareMessage(ctx, strings.NewReader("Subject: way too long\r\n\r\n")); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
}

func TestThreads(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	inbox, sent := f.mailbox(SpecialInbox), f.mailbox(SpecialSent)
	a := f.append(inbox.ID, rawMsg("a@x", "", "Topic", "a"), 0)
	b := f.append(sent.ID, rawMsg("b@x", "<a@x>", "Re: Topic", "b"), 0)
	other := f.append(inbox.ID, rawMsg("o@x", "", "Other", "o"), 0)
	if a.ThreadID != b.ThreadID || other.ThreadID == a.ThreadID {
		t.Fatalf("threads: a=%d b=%d other=%d", a.ThreadID, b.ThreadID, other.ThreadID)
	}
	// d references a message we never saw; e connects d's thread with a's.
	d := f.append(inbox.ID, rawMsg("d@x", "<missing@x>", "Re: Topic", "d"), 0)
	if d.ThreadID == a.ThreadID {
		t.Fatal("d should start its own thread")
	}
	e := f.append(inbox.ID, rawMsg("e@x", "<missing@x> <b@x>", "Re: Topic", "e"), 0)
	msgs, _ := f.s.ThreadMessages(ctx, f.user.ID, e.ThreadID)
	if len(msgs) != 4 {
		t.Fatalf("merged thread has %d messages, want 4", len(msgs))
	}
	if f.count(`SELECT count(*) FROM threads`) != 2 {
		t.Fatalf("threads table: %d rows, want 2", f.count(`SELECT count(*) FROM threads`))
	}
	// Removing the last message of a thread removes the thread and its refs.
	if _, _, err := f.s.Expunge(ctx, ExpungeParams{MailboxID: inbox.ID, Sel: UIDSel{UIDs: []uint32{other.UID}}}); err != nil {
		t.Fatal(err)
	}
	if f.count(`SELECT count(*) FROM threads`) != 1 || f.count(`SELECT count(*) FROM thread_refs WHERE ref = 'o@x'`) != 0 {
		t.Fatal("empty thread not cleaned up")
	}
}

func TestSearch(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	inbox := f.mailbox(SpecialInbox)
	f.append(inbox.ID, rawMsg("s1@x", "", "Invoice November", "Please find the Rechnung attached"), 0)
	f.append(inbox.ID, rawMsg("s2@x", "", "Lunch", "pizza tomorrow?"), 0)
	for q, want := range map[string]int{"rechn": 1, "invoice november": 1, "bob": 2, "pizza invoice": 0, `"; DROP`: 0, "": 0} {
		hits, err := f.s.SearchMessages(ctx, SearchParams{UserID: f.user.ID, Query: q})
		if err != nil || len(hits) != want {
			t.Fatalf("search %q: %d hits, want %d (%v)", q, len(hits), want, err)
		}
	}
	if hits, _ := f.s.SearchMessages(ctx, SearchParams{UserID: f.user.ID + 1, Query: "pizza"}); len(hits) != 0 {
		t.Fatal("search leaked across users")
	}
}

func TestDeleteCascades(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	box, _ := f.s.CreateMailbox(ctx, f.user.ID, "Temp", "")
	m := f.append(box.ID, rawMsg("d1@x", "", "S", "only here"), 0)
	keep := f.append(f.mailbox(SpecialInbox).ID, rawMsg("d2@x", "", "S", "stays"), 0)
	if err := f.s.DeleteMailbox(ctx, f.user.ID, box.ID); err != nil {
		t.Fatal(err)
	}
	if f.s.Blobs().Exists(m.BlobHash) || f.used() != keep.Size {
		t.Fatalf("mailbox delete did not release blob/quota (used=%d)", f.used())
	}
	if err := f.s.DeleteUser(ctx, f.user.ID); err != nil {
		t.Fatal(err)
	}
	for _, tbl := range []string{"messages", "mailboxes", "blobs", "threads", "thread_refs", "addresses", "message_fts"} {
		if n := f.count(`SELECT count(*) FROM ` + tbl); n != 0 {
			t.Fatalf("%s: %d rows left after user deletion", tbl, n)
		}
	}
	if f.s.Blobs().Exists(keep.BlobHash) {
		t.Fatal("blob file left after user deletion")
	}
}

func TestBlobRetainAndGC(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	prep, err := f.s.PrepareMessage(ctx, strings.NewReader(rawMsg("r@x", "", "S", "queued")))
	if err != nil {
		t.Fatal(err)
	}
	defer prep.Close()
	var blobID int64
	// A feature table holding a blob reference, written atomically with it.
	err = f.s.Write(ctx, func(tx *Tx) error {
		if blobID, err = tx.RetainBlob(ctx, prep); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO testfeat_items (blob_id) VALUES (?)`, blobID)
		return err
	})
	if err != nil || !f.s.Blobs().Exists(prep.Hash) {
		t.Fatalf("retain: %v", err)
	}
	if rc, err := f.s.OpenBlob(ctx, blobID); err != nil {
		t.Fatal(err)
	} else {
		rc.Close()
	}
	// A rolled-back write leaves at most an orphan file, which GC removes.
	orphan, _ := f.s.PrepareMessage(ctx, strings.NewReader("Subject: orphan\r\n\r\nx"))
	defer orphan.Close()
	boom := errors.New("boom")
	if err := f.s.Write(ctx, func(tx *Tx) error {
		if _, err := tx.RetainBlob(ctx, orphan); err != nil {
			return err
		}
		return boom
	}); err != boom {
		t.Fatalf("Write must return fn's error unchanged, got %v", err)
	}
	if n, err := f.s.GCBlobs(ctx); err != nil || n != 1 || f.s.Blobs().Exists(orphan.Hash) {
		t.Fatalf("GC removed %d (%v)", n, err)
	}
	if err := f.s.Write(ctx, func(tx *Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM testfeat_items`); err != nil {
			return err
		}
		return tx.ReleaseBlob(ctx, blobID)
	}); err != nil {
		t.Fatal(err)
	}
	if f.s.Blobs().Exists(prep.Hash) {
		t.Fatal("released blob still on disk")
	}
}

func TestLookupAddress(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	dom, _ := f.s.DomainByName(ctx, "example.org")
	check := func(email string, wantLocal bool, wantUser int64, wantErr error) {
		t.Helper()
		a, local, err := f.s.LookupAddress(ctx, email)
		if !errors.Is(err, wantErr) || local != wantLocal || (err == nil && a.UserID != wantUser) {
			t.Fatalf("LookupAddress(%s) = %+v, %v, %v", email, a, local, err)
		}
	}
	check("ALICE@Example.org", true, f.user.ID, nil)
	check("alice+news@example.org", true, f.user.ID, nil)
	check("nobody@example.org", true, 0, ErrNotFound)
	check("alice@elsewhere.test", false, 0, ErrNotFound)
	check("garbage", false, 0, ErrNotFound)

	// "+" is subaddressing: a new "alice+news" would take over the mail that
	// LookupAddress just delivered to alice. Mail to alice+tag keeps working.
	if _, err := f.s.CreateAddress(ctx, CreateAddressParams{DomainID: dom.ID, LocalPart: "alice+news", Kind: AddressAlias,
		Forwards: []string{"x@remote.test"}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("alias with plus: %v", err)
	}
	if _, err := f.s.CreateUser(ctx, CreateUserParams{Email: "alice+news@example.org", PasswordHash: "x", AllowV1: true}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("user with plus: %v", err)
	}
	check("alice+news@example.org", true, f.user.ID, nil)
	if ValidNewLocalPart("a+b") || !ValidNewLocalPart("a.b") || BaseLocalPart("a+b") != "a" {
		t.Fatal("ValidNewLocalPart / BaseLocalPart")
	}
	if _, err := f.s.CreateAddress(ctx, CreateAddressParams{DomainID: dom.ID, LocalPart: "sales", Kind: AddressAlias}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("alias without destination: %v", err)
	}
	al, err := f.s.CreateAddress(ctx, CreateAddressParams{DomainID: dom.ID, LocalPart: "Sales", Kind: AddressAlias,
		UserID: f.user.ID, Forwards: []string{"Ext@Remote.Test", "ext@remote.test"}})
	if err != nil || len(al.Forwards) != 1 || al.Email() != "sales@example.org" {
		t.Fatalf("alias: %+v %v", al, err)
	}
	if _, err := f.s.CreateAddress(ctx, CreateAddressParams{DomainID: dom.ID, Kind: AddressCatchAll, Forwards: []string{"x@remote.test"}}); err != nil {
		t.Fatal(err)
	}
	a, _, err := f.s.LookupAddress(ctx, "whoever@example.org")
	if err != nil || a.Kind != AddressCatchAll || a.UserID != 0 || len(a.Forwards) != 1 {
		t.Fatalf("catch-all: %+v %v", a, err)
	}
	if err := f.s.SetAddressEnabled(ctx, al.ID, false); err != nil {
		t.Fatal(err)
	}
	if a, _, _ := f.s.LookupAddress(ctx, "sales@example.org"); a == nil || a.Kind != AddressCatchAll {
		t.Fatal("disabled alias should fall through to the catch-all")
	}
	// Unverified domains receive nothing.
	if err := f.s.SetDomainVerified(ctx, dom.ID, false); err != nil {
		t.Fatal(err)
	}
	check("alice@example.org", false, 0, ErrNotFound)
	if u, err := f.s.UserByEmail(ctx, "Alice@EXAMPLE.org"); err != nil || u.ID != f.user.ID {
		t.Fatalf("UserByEmail: %v", err)
	}
}

func TestSessionsSettingsAudit(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	now := time.Now()
	if err := f.s.CreateSession(ctx, &Session{ID: "live", UserID: f.user.ID, CSRFToken: "c", CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastSeenAt: now}); err != nil {
		t.Fatal(err)
	}
	f.s.CreateSession(ctx, &Session{ID: "dead", UserID: f.user.ID, CSRFToken: "c", CreatedAt: now, ExpiresAt: now.Add(-time.Hour), LastSeenAt: now})
	if _, err := f.s.SessionByID(ctx, "live"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.SessionByID(ctx, "dead"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired session returned: %v", err)
	}
	if err := f.s.Prune(ctx); err != nil || f.count(`SELECT count(*) FROM sessions`) != 1 {
		t.Fatalf("prune: %v", err)
	}
	if _, ok, _ := f.s.GetSetting(ctx, "core.x"); ok {
		t.Fatal("unset setting reported as set")
	}
	f.s.SetSetting(ctx, "core.x", "1")
	f.s.SetSetting(ctx, "core.x", "2")
	if v, ok, _ := f.s.GetSetting(ctx, "core.x"); !ok || v != "2" {
		t.Fatalf("setting = %q", v)
	}
	if err := f.s.Audit(ctx, AuditEntry{UserID: f.user.ID, Actor: "web", Action: "auth.login", Detail: map[string]any{"ok": true}}); err != nil {
		t.Fatal(err)
	}
	if log, _ := f.s.ListAudit(ctx, 0, 10); len(log) != 1 || log[0].Detail["ok"] != true {
		t.Fatalf("audit: %+v", log)
	}
	f.s.RecordRateEvent(ctx, "b")
	if n, _ := f.s.CountRateEvents(ctx, "b", now.Add(-time.Minute)); n != 1 {
		t.Fatalf("rate events: %d", n)
	}
}
