package imap_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"

	"uplancemail/internal/app"
	"uplancemail/internal/store"
)

// ---------------------------------------------------------------- raw protocol helper

// rawConn speaks IMAP line by line, for tests which pin exact responses
// (and for QRESYNC, which imapclient does not implement).
type rawConn struct {
	t   *testing.T
	c   net.Conn
	r   *bufio.Reader
	tag int
}

func (f *fixture) raw(login bool) *rawConn {
	f.t.Helper()
	c, err := tls.Dial("tcp", f.env.App.Addr(app.ListenIMAPS), f.env.TLSClientConfig())
	if err != nil {
		f.t.Fatalf("dial: %v", err)
	}
	f.t.Cleanup(func() { c.Close() })
	rc := &rawConn{t: f.t, c: c, r: bufio.NewReader(c)}
	if line := rc.line(); !strings.HasPrefix(line, "* OK ") {
		f.t.Fatalf("greeting = %q", line)
	}
	if login {
		rc.ok(`LOGIN %s "%s"`, alice, pass)
	}
	return rc
}

func (rc *rawConn) line() string {
	rc.t.Helper()
	rc.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	s, err := rc.r.ReadString('\n')
	if err != nil {
		rc.t.Fatalf("read: %v (got %q)", err, s)
	}
	return strings.TrimRight(s, "\r\n")
}

func (rc *rawConn) send(format string, args ...any) {
	rc.t.Helper()
	if _, err := fmt.Fprintf(rc.c, format+"\r\n", args...); err != nil {
		rc.t.Fatalf("write: %v", err)
	}
}

// cmd runs a command and returns the untagged responses and the tagged
// status line without its tag.
func (rc *rawConn) cmd(format string, args ...any) (untagged []string, status string) {
	rc.t.Helper()
	rc.tag++
	tag := fmt.Sprintf("a%d", rc.tag)
	rc.send(tag+" "+format, args...)
	for {
		line := rc.line()
		if rest, ok := strings.CutPrefix(line, tag+" "); ok {
			return untagged, rest
		}
		untagged = append(untagged, line)
	}
}

// ok runs a command which must succeed and returns its untagged responses.
func (rc *rawConn) ok(format string, args ...any) []string {
	rc.t.Helper()
	untagged, status := rc.cmd(format, args...)
	if !strings.HasPrefix(status, "OK") {
		rc.t.Fatalf("%s: %s (after %q)", fmt.Sprintf(format, args...), status, untagged)
	}
	return untagged
}

// expect runs a command and compares all of its responses.
func (rc *rawConn) expect(command string, want ...string) {
	rc.t.Helper()
	untagged, status := rc.cmd("%s", command)
	got := append(untagged, status)
	if !slices.Equal(got, want) {
		rc.t.Errorf("%s\n got: %s\nwant: %s", command, strings.Join(got, "\n      "), strings.Join(want, "\n      "))
	}
}

func hasLine(lines []string, want string) bool { return slices.Contains(lines, want) }

func (f *fixture) highestModSeq(mailbox string) uint64 {
	f.t.Helper()
	return mustMailbox(f.t, f, mailbox).HighestModSeq
}

// modSeq is the current MODSEQ of a message.
func (f *fixture) modSeq(mailbox string, uid uint32) uint64 {
	f.t.Helper()
	m, err := f.env.App.Store.MessageByUID(context.Background(), mustMailbox(f.t, f, mailbox).ID, uid)
	if err != nil {
		f.t.Fatal(err)
	}
	return m.ModSeq
}

func (f *fixture) setQuota(bytes int64) {
	f.t.Helper()
	if err := f.env.App.Store.UpdateUser(context.Background(), f.u.ID, store.UserUpdate{QuotaBytes: &bytes}); err != nil {
		f.t.Fatal(err)
	}
}

// pruneTombstones drops a mailbox's expunge tombstones, as the store does
// for those older than its retention.
func (f *fixture) pruneTombstones(mailbox string) {
	f.t.Helper()
	ctx := context.Background()
	id := mustMailbox(f.t, f, mailbox).ID
	err := f.env.App.Store.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM expunged WHERE mailbox_id = ?`, id)
		return err
	})
	if err != nil {
		f.t.Fatal(err)
	}
}

// ---------------------------------------------------------------- capabilities

func TestCondStoreQuotaCapabilities(t *testing.T) {
	f := setup(t)
	rc := f.raw(false)
	extra := []string{"CONDSTORE", "QRESYNC", "QUOTA", "QUOTA=RES-STORAGE"}
	caps := func() []string {
		t.Helper()
		lines := rc.ok("CAPABILITY")
		if len(lines) != 1 || !strings.HasPrefix(lines[0], "* CAPABILITY ") {
			t.Fatalf("CAPABILITY = %q", lines)
		}
		return strings.Fields(lines[0])[2:]
	}
	before := caps()
	for _, c := range extra {
		if slices.Contains(before, c) {
			t.Errorf("%s advertised before login: %v", c, before)
		}
	}
	rc.ok(`LOGIN %s "%s"`, alice, pass)
	after := caps()
	for _, c := range append([]string{"IMAP4rev1", "IMAP4rev2", "IDLE", "MOVE", "UIDPLUS", "ENABLE", "ESEARCH", "LIST-STATUS", "SPECIAL-USE"}, extra...) {
		if !slices.Contains(after, c) {
			t.Errorf("%s missing after login: %v", c, after)
		}
	}
	if slices.Contains(after, "QUOTASET") {
		t.Errorf("QUOTASET advertised: %v", after)
	}

	rc.expect("ENABLE CONDSTORE", "* ENABLED CONDSTORE", "OK ENABLE completed")
	rc.expect("ENABLE QRESYNC", "* ENABLED QRESYNC", "OK ENABLE completed")
	rc.expect("ENABLE X-UNKNOWN", "* ENABLED", "OK ENABLE completed")
}

// ---------------------------------------------------------------- CONDSTORE

func TestCondStoreProtocol(t *testing.T) {
	f := setup(t)
	for i := 1; i <= 3; i++ {
		f.deliver("INBOX", fmt.Sprintf("msg %d", i), "body")
	}
	h := f.highestModSeq("INBOX")
	uv := mustMailbox(t, f, "INBOX").UIDValidity
	draftsModSeq := f.highestModSeq("Drafts")
	rc := f.raw(true)

	// HIGHESTMODSEQ comes with every SELECT; MODSEQ is not volunteered
	// before a CONDSTORE enabling command.
	rc.expect("SELECT INBOX",
		"* 3 EXISTS",
		"* 0 RECENT",
		"* OK [UNSEEN 1] First unseen message",
		fmt.Sprintf("* OK [UIDVALIDITY %d] UIDs valid", uv),
		"* OK [UIDNEXT 4] Predicted next UID",
		`* FLAGS (\Seen \Answered \Flagged \Deleted \Draft $Forwarded $Junk $NotJunk $MDNSent)`,
		`* OK [PERMANENTFLAGS (\Seen \Answered \Flagged \Deleted \Draft $Forwarded $Junk $NotJunk $MDNSent \*)] Permanent flags`,
		fmt.Sprintf("* OK [HIGHESTMODSEQ %d] Highest", h),
		"OK [READ-WRITE] SELECT completed")
	rc.expect("FETCH 1 (FLAGS)", "* 1 FETCH (UID 1 FLAGS ())", "OK FETCH completed")
	rc.expect(`STORE 3 +FLAGS ($Label1)`, "* 3 FETCH (UID 3 FLAGS ($Label1))", "OK STORE completed")
	rc.expect(`STORE 3 -FLAGS.SILENT ($Label1)`, "OK STORE completed")
	h += 2

	// The first enabling command in the selected state reports HIGHESTMODSEQ.
	rc.expect("STATUS Drafts (MESSAGES HIGHESTMODSEQ)",
		fmt.Sprintf("* OK [HIGHESTMODSEQ %d] Highest", h),
		fmt.Sprintf(`* STATUS "Drafts" (MESSAGES 0 HIGHESTMODSEQ %d)`, draftsModSeq),
		"OK STATUS completed")
	rc.expect("FETCH 1:2 (FLAGS MODSEQ)",
		fmt.Sprintf("* 1 FETCH (UID 1 FLAGS () MODSEQ (%d))", f.modSeq("INBOX", 1)),
		fmt.Sprintf("* 2 FETCH (UID 2 FLAGS () MODSEQ (%d))", f.modSeq("INBOX", 2)),
		"OK FETCH completed")

	// STORE reports the new MODSEQ, .SILENT included.
	rc.expect(`STORE 1 +FLAGS (\Seen)`,
		fmt.Sprintf(`* 1 FETCH (UID 1 FLAGS (\Seen) MODSEQ (%d))`, h+1),
		"OK STORE completed")
	rc.expect(`STORE 2 +FLAGS.SILENT (\Flagged)`,
		fmt.Sprintf("* 2 FETCH (UID 2 MODSEQ (%d))", h+2),
		"OK STORE completed")
	rc.expect(`STORE 2 +FLAGS.SILENT (\Flagged)`, "OK STORE completed") // nothing changed

	// FETCH CHANGEDSINCE implies MODSEQ.
	rc.expect(fmt.Sprintf("UID FETCH 1:* (FLAGS) (CHANGEDSINCE %d)", h),
		fmt.Sprintf(`* 1 FETCH (UID 1 FLAGS (\Seen) MODSEQ (%d))`, h+1),
		fmt.Sprintf(`* 2 FETCH (UID 2 FLAGS (\Flagged) MODSEQ (%d))`, h+2),
		"OK UID FETCH completed")
	rc.expect(fmt.Sprintf("FETCH 1:3 FLAGS (CHANGEDSINCE %d)", h+1),
		fmt.Sprintf(`* 2 FETCH (UID 2 FLAGS (\Flagged) MODSEQ (%d))`, h+2),
		"OK FETCH completed")
	rc.expect(fmt.Sprintf("UID FETCH 1:* (FLAGS) (CHANGEDSINCE %d)", h+2), "OK UID FETCH completed")

	// STORE UNCHANGEDSINCE: messages changed since then are left alone and
	// listed in MODIFIED.
	rc.expect(fmt.Sprintf(`STORE 1:3 (UNCHANGEDSINCE %d) +FLAGS (\Answered)`, h),
		fmt.Sprintf(`* 1 FETCH (UID 1 FLAGS (\Seen) MODSEQ (%d))`, h+1),
		fmt.Sprintf(`* 2 FETCH (UID 2 FLAGS (\Flagged) MODSEQ (%d))`, h+2),
		fmt.Sprintf(`* 3 FETCH (UID 3 FLAGS (\Answered) MODSEQ (%d))`, h+3),
		"OK [MODIFIED 1:2] Conditional STORE failed")
	rc.expect(fmt.Sprintf(`UID STORE 2:3 (UNCHANGEDSINCE %d) +FLAGS.SILENT ($Later)`, h+2),
		fmt.Sprintf("* 2 FETCH (UID 2 MODSEQ (%d))", h+4),
		"OK [MODIFIED 3] Conditional STORE failed")
	rc.expect(fmt.Sprintf(`STORE 1:3 (UNCHANGEDSINCE %d) +FLAGS.SILENT ($All)`, h+4),
		fmt.Sprintf("* 1 FETCH (UID 1 MODSEQ (%d))", h+5),
		fmt.Sprintf("* 2 FETCH (UID 2 MODSEQ (%d))", h+5),
		fmt.Sprintf("* 3 FETCH (UID 3 MODSEQ (%d))", h+5),
		"OK STORE completed")
	// No message passes UNCHANGEDSINCE 0.
	rc.expect(`UID STORE 1:3 (UNCHANGEDSINCE 0) +FLAGS.SILENT (\Deleted)`, "OK [MODIFIED 1:3] Conditional STORE failed")
	if got := f.highestModSeq("INBOX"); got != h+5 {
		t.Errorf("HIGHESTMODSEQ = %d, want %d", got, h+5)
	}

	// SEARCH MODSEQ returns the highest MODSEQ of its results.
	rc.expect(fmt.Sprintf("SEARCH MODSEQ %d", h+5), fmt.Sprintf("* SEARCH 1 2 3 (MODSEQ %d)", h+5), "OK SEARCH completed")
	rc.expect(fmt.Sprintf(`SEARCH MODSEQ "/flags/\\Answered" all %d`, h+6), "* SEARCH", "OK SEARCH completed")
	rc.expect(fmt.Sprintf(`UID SEARCH SEEN MODSEQ "/flags/\\Seen" priv %d`, h+1), fmt.Sprintf("* SEARCH 1 (MODSEQ %d)", h+5), "OK UID SEARCH completed")
	rc.tag = 99
	rc.expect("UID SEARCH RETURN (MIN COUNT) MODSEQ 1",
		fmt.Sprintf(`* ESEARCH (TAG "a100") UID MIN 1 COUNT 3 MODSEQ %d`, h+5),
		"OK UID SEARCH completed")
	rc.expect(fmt.Sprintf("SEARCH RETURN (ALL) MODSEQ %d", h+6), `* ESEARCH (TAG "a101")`, "OK SEARCH completed")

	// LIST-STATUS knows HIGHESTMODSEQ as well.
	rc.expect(`LIST "" INBOX RETURN (STATUS (MESSAGES HIGHESTMODSEQ))`,
		`* LIST (\HasNoChildren) "/" INBOX`,
		fmt.Sprintf("* STATUS INBOX (MESSAGES 3 HIGHESTMODSEQ %d)", h+5),
		"OK LIST completed")

	// SELECT (CONDSTORE) and EXAMINE.
	rc.expect("EXAMINE INBOX (CONDSTORE)",
		"* OK [CLOSED] Previous mailbox is now closed",
		"* 3 EXISTS",
		"* 0 RECENT",
		"* OK [UNSEEN 2] First unseen message",
		fmt.Sprintf("* OK [UIDVALIDITY %d] UIDs valid", uv),
		"* OK [UIDNEXT 4] Predicted next UID",
		`* FLAGS (\Seen \Answered \Flagged \Deleted \Draft $Forwarded $Junk $NotJunk $MDNSent)`,
		`* OK [PERMANENTFLAGS ()] Permanent flags`,
		fmt.Sprintf("* OK [HIGHESTMODSEQ %d] Highest", h+5),
		"OK [READ-ONLY] EXAMINE completed")

	// Syntax errors stay errors.
	for _, bad := range []string{
		"FETCH 1 (FLAGS) (CHANGEDSINCE)",
		"FETCH 1 (FLAGS) (NONSENSE 1)",
		"STORE 1 (UNCHANGEDSINCE) +FLAGS (\\Seen)",
		"STORE 1 (NONSENSE 1) +FLAGS (\\Seen)",
		"SEARCH MODSEQ",
		"SELECT INBOX (NONSENSE)",
		"FETCH 1 (FLAGS) (CHANGEDSINCE 1 VANISHED)", // needs QRESYNC and UID FETCH
	} {
		if _, status := rc.cmd("%s", bad); !strings.HasPrefix(status, "BAD") {
			t.Errorf("%s: %s, want BAD", bad, status)
		}
	}
	rc.expect("NOOP", "OK NOOP completed")
}

func TestCondStoreClient(t *testing.T) {
	f := setup(t)
	for i := 1; i <= 3; i++ {
		f.deliver("INBOX", fmt.Sprintf("msg %d", i), "body")
	}
	c, _ := f.dial(true)
	sel := must(c.Select("INBOX", &imap.SelectOptions{CondStore: true}).Wait())(t)
	h := f.highestModSeq("INBOX")
	if sel.HighestModSeq != h || h == 0 {
		t.Fatalf("SELECT HIGHESTMODSEQ = %d, want %d", sel.HighestModSeq, h)
	}
	st := must(c.Status("INBOX", &imap.StatusOptions{NumMessages: true, HighestModSeq: true}).Wait())(t)
	if st.HighestModSeq != h || *st.NumMessages != 3 {
		t.Errorf("STATUS = %+v", st)
	}

	msgs := must(c.Fetch(imap.SeqSetNum(1, 2, 3), &imap.FetchOptions{Flags: true, ModSeq: true}).Collect())(t)
	if len(msgs) != 3 || msgs[0].ModSeq == 0 || msgs[2].ModSeq != h {
		t.Fatalf("FETCH MODSEQ = %+v", msgs)
	}

	// A plain STORE reports the new MODSEQ once CONDSTORE is in use.
	stored := must(c.Store(imap.SeqSetNum(2), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Flags: []imap.Flag{imap.FlagSeen}}, nil).Collect())(t)
	if len(stored) != 1 || stored[0].ModSeq != h+1 || !slices.Contains(stored[0].Flags, imap.FlagSeen) {
		t.Fatalf("STORE = %+v", stored)
	}

	changed := must(c.Fetch(imap.UIDSet{{Start: 1, Stop: 0}}, &imap.FetchOptions{Flags: true, ChangedSince: h}).Collect())(t)
	if len(changed) != 1 || changed[0].UID != 2 || changed[0].ModSeq != h+1 {
		t.Fatalf("FETCH CHANGEDSINCE = %+v", changed)
	}

	// Conditional STORE: message 2 changed after h, so only 1 and 3 are stored.
	stored = must(c.Store(imap.SeqSetNum(1, 2, 3), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagFlagged}},
		&imap.StoreOptions{UnchangedSince: h}).Collect())(t)
	if len(stored) != 2 || stored[0].UID != 1 || stored[1].UID != 3 || stored[0].ModSeq != h+2 {
		t.Fatalf("conditional STORE = %+v", stored)
	}
	ctx := context.Background()
	inbox := mustMailbox(t, f, "INBOX")
	for uid, flagged := range map[uint32]bool{1: true, 2: false, 3: true} {
		m, err := f.env.App.Store.MessageByUID(ctx, inbox.ID, uid)
		if err != nil || m.Flags.Has(store.FlagFlagged) != flagged {
			t.Errorf("uid %d: flags %v err %v, want flagged=%v", uid, m.Flags, err, flagged)
		}
	}

	found := must(c.UIDSearch(&imap.SearchCriteria{ModSeq: &imap.SearchCriteriaModSeq{ModSeq: h + 1}}, nil).Wait())(t)
	if uids := found.AllUIDs(); !slices.Equal(uids, []imap.UID{1, 2, 3}) || found.ModSeq != h+2 {
		t.Errorf("SEARCH MODSEQ = %v, MODSEQ %d (want 1 2 3, %d)", uids, found.ModSeq, h+2)
	}
	found = must(c.UIDSearch(&imap.SearchCriteria{ModSeq: &imap.SearchCriteriaModSeq{ModSeq: h + 2}}, nil).Wait())(t)
	if uids := found.AllUIDs(); !slices.Equal(uids, []imap.UID{1, 3}) {
		t.Errorf("SEARCH MODSEQ %d = %v", h+2, uids)
	}

	// An implicit \Seen from a body fetch carries its MODSEQ too.
	body := must(c.Fetch(imap.SeqSetNum(3), &imap.FetchOptions{BodySection: []*imap.FetchItemBodySection{{}}}).Collect())(t)
	if len(body) != 1 || !slices.Contains(body[0].Flags, imap.FlagSeen) || body[0].ModSeq != h+3 {
		t.Errorf("body FETCH = flags %v MODSEQ %d, want \\Seen and %d", body[0].Flags, body[0].ModSeq, h+3)
	}
}

// Changes made in one session reach another one with their MODSEQ, during
// IDLE and after a command.
func TestCondStoreTwoSessions(t *testing.T) {
	f := setup(t)
	f.deliver("INBOX", "one", "body")
	f.deliver("INBOX", "two", "body")

	watcher, up := f.dial(true)
	must(watcher.Select("INBOX", &imap.SelectOptions{CondStore: true}).Wait())(t)
	plain, plainUp := f.dial(true) // never enables CONDSTORE
	must(plain.Select("INBOX", nil).Wait())(t)
	actor, _ := f.dial(true)
	must(actor.Select("INBOX", nil).Wait())(t)

	idle := must(watcher.Idle())(t)
	plainIdle := must(plain.Idle())(t)
	if err := actor.Store(imap.SeqSetNum(2), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagFlagged}}, nil).Close(); err != nil {
		t.Fatal(err)
	}
	h := f.highestModSeq("INBOX")
	got := wait(t, up.fetch, "FETCH with MODSEQ during IDLE")
	if got.SeqNum != 2 || got.UID != 2 || got.ModSeq != h || !slices.Contains(got.Flags, imap.FlagFlagged) {
		t.Errorf("IDLE update = seq %d uid %d modseq %d flags %v, want 2 2 %d \\Flagged", got.SeqNum, got.UID, got.ModSeq, got.Flags, h)
	}
	got = wait(t, plainUp.fetch, "FETCH without MODSEQ during IDLE")
	if got.UID != 2 || got.ModSeq != 0 || !slices.Contains(got.Flags, imap.FlagFlagged) {
		t.Errorf("update without CONDSTORE = uid %d modseq %d flags %v", got.UID, got.ModSeq, got.Flags)
	}
	if err := idle.Close(); err != nil {
		t.Fatal(err)
	}
	if err := plainIdle.Close(); err != nil {
		t.Fatal(err)
	}

	// Outside IDLE the update follows the next command; webmail-style
	// changes through the store count as well.
	inbox := mustMailbox(t, f, "INBOX")
	res, err := f.env.App.Store.StoreFlags(context.Background(), store.StoreFlagsParams{MailboxID: inbox.ID,
		Sel: store.UIDSel{UIDs: []uint32{1}}, Op: store.FlagsAdd, Flags: store.FlagSeen})
	if err != nil {
		t.Fatal(err)
	}
	if err := watcher.Noop().Wait(); err != nil {
		t.Fatal(err)
	}
	got = wait(t, up.fetch, "FETCH with MODSEQ after NOOP")
	if got.UID != 1 || got.ModSeq != res.ModSeq || !slices.Contains(got.Flags, imap.FlagSeen) {
		t.Errorf("NOOP update = uid %d modseq %d flags %v, want 1 %d \\Seen", got.UID, got.ModSeq, got.Flags, res.ModSeq)
	}

	// The watcher's own changes are not echoed back.
	if err := watcher.Store(imap.SeqSetNum(1), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Flags: []imap.Flag{imap.FlagAnswered}}, nil).Close(); err != nil {
		t.Fatal(err)
	}
	if err := watcher.Noop().Wait(); err != nil {
		t.Fatal(err)
	}
	select {
	case extra := <-up.fetch:
		t.Errorf("own change echoed: %+v", extra)
	case <-time.After(200 * time.Millisecond):
	}
}

// ---------------------------------------------------------------- QRESYNC

func TestQResyncProtocol(t *testing.T) {
	f := setup(t)
	for i := 1; i <= 6; i++ {
		f.deliver("INBOX", fmt.Sprintf("msg %d", i), "body")
	}
	h0 := f.highestModSeq("INBOX")
	uv := mustMailbox(t, f, "INBOX").UIDValidity

	// The QRESYNC parameter needs ENABLE QRESYNC first.
	a := f.raw(true)
	if _, status := a.cmd("SELECT INBOX (QRESYNC (%d %d))", uv, h0); !strings.HasPrefix(status, "BAD") {
		t.Fatalf("QRESYNC without ENABLE: %s", status)
	}
	a.ok("SELECT INBOX")
	if _, status := a.cmd("UID FETCH 1:* (FLAGS) (CHANGEDSINCE %d VANISHED)", h0); !strings.HasPrefix(status, "BAD") {
		t.Fatalf("VANISHED without ENABLE: %s", status)
	}
	// Enabling in the selected state reports HIGHESTMODSEQ.
	a.expect("ENABLE QRESYNC", "* ENABLED QRESYNC", fmt.Sprintf("* OK [HIGHESTMODSEQ %d] Highest", h0), "OK ENABLE completed")

	// Expunges are VANISHED now, and the tagged OK carries HIGHESTMODSEQ.
	a.expect(`STORE 1 +FLAGS (\Seen)`, fmt.Sprintf(`* 1 FETCH (UID 1 FLAGS (\Seen) MODSEQ (%d))`, h0+1), "OK STORE completed")
	a.expect(`UID STORE 2,4 +FLAGS.SILENT (\Deleted)`,
		fmt.Sprintf("* 2 FETCH (UID 2 MODSEQ (%d))", h0+2),
		fmt.Sprintf("* 4 FETCH (UID 4 MODSEQ (%d))", h0+2),
		"OK UID STORE completed")
	a.expect("EXPUNGE", "* VANISHED 2,4", fmt.Sprintf("OK [HIGHESTMODSEQ %d] EXPUNGE completed", h0+3))
	a.expect("EXPUNGE", "OK EXPUNGE completed") // nothing expunged, nothing to report
	if got := f.highestModSeq("INBOX"); got != h0+3 {
		t.Fatalf("HIGHESTMODSEQ = %d, want %d", got, h0+3)
	}
	a.expect("UID MOVE 6 Trash",
		fmt.Sprintf("* OK [COPYUID %d 6 1] COPY completed", mustMailbox(t, f, "Trash").UIDValidity),
		"* VANISHED 6",
		fmt.Sprintf("OK [HIGHESTMODSEQ %d] UID MOVE completed", h0+4))
	h := h0 + 4 // the mailbox now holds UIDs 1, 3, 5

	// A client which cached the state at h0 (UIDs 1:6) resynchronises.
	b := f.raw(true)
	b.expect("ENABLE QRESYNC", "* ENABLED QRESYNC", "OK ENABLE completed")
	b.expect(fmt.Sprintf("SELECT INBOX (QRESYNC (%d %d))", uv, h0),
		"* 3 EXISTS",
		"* 0 RECENT",
		"* OK [UNSEEN 2] First unseen message",
		fmt.Sprintf("* OK [UIDVALIDITY %d] UIDs valid", uv),
		"* OK [UIDNEXT 7] Predicted next UID",
		`* FLAGS (\Seen \Answered \Flagged \Deleted \Draft $Forwarded $Junk $NotJunk $MDNSent)`,
		`* OK [PERMANENTFLAGS (\Seen \Answered \Flagged \Deleted \Draft $Forwarded $Junk $NotJunk $MDNSent \*)] Permanent flags`,
		fmt.Sprintf("* OK [HIGHESTMODSEQ %d] Highest", h),
		"* VANISHED (EARLIER) 2,4,6",
		fmt.Sprintf(`* 1 FETCH (UID 1 FLAGS (\Seen) MODSEQ (%d))`, h0+1),
		"OK [READ-WRITE] SELECT completed")

	tail := func(lines []string) []string { // what follows HIGHESTMODSEQ
		t.Helper()
		i := slices.Index(lines, fmt.Sprintf("* OK [HIGHESTMODSEQ %d] Highest", h))
		if i < 0 {
			t.Fatalf("no HIGHESTMODSEQ in %q", lines)
		}
		return lines[i+1:]
	}
	resync := func(param string, want ...string) {
		t.Helper()
		got := tail(b.ok("EXAMINE INBOX (QRESYNC (%s))", param))
		if !slices.Equal(got, want) {
			t.Errorf("QRESYNC (%s)\n got: %q\nwant: %q", param, got, want)
		}
	}
	seen1 := fmt.Sprintf(`* 1 FETCH (UID 1 FLAGS (\Seen) MODSEQ (%d))`, h0+1)
	// Known UIDs limit both answers.
	resync(fmt.Sprintf("%d %d 2:5", uv, h0), "* VANISHED (EARLIER) 2,4")
	resync(fmt.Sprintf("%d %d 1,6", uv, h0), "* VANISHED (EARLIER) 6", seen1)
	// A later MODSEQ: only what happened after it.
	resync(fmt.Sprintf("%d %d", uv, h0+1), "* VANISHED (EARLIER) 2,4,6")
	resync(fmt.Sprintf("%d %d", uv, h0+3), "* VANISHED (EARLIER) 6")
	resync(fmt.Sprintf("%d %d", uv, h))
	// Sequence match data is accepted, with and without known UIDs.
	resync(fmt.Sprintf("%d %d 1:6 (1,3 1,3)", uv, h0), "* VANISHED (EARLIER) 2,4,6", seen1)
	resync(fmt.Sprintf("%d %d (1:2 1:2)", uv, h0+3), "* VANISHED (EARLIER) 6")
	// Another UIDVALIDITY: the cache is void, nothing is resynchronised.
	resync(fmt.Sprintf("%d %d", uv+1, h0))
	for _, bad := range []string{"1", fmt.Sprintf("%d", uv), fmt.Sprintf("%d %d 1:*", uv, h0), fmt.Sprintf("%d %d (1:2)", uv, h0), fmt.Sprintf("%d x", uv)} {
		if _, status := b.cmd("SELECT INBOX (QRESYNC (%s))", bad); !strings.HasPrefix(status, "BAD") {
			t.Errorf("QRESYNC (%s): %s, want BAD", bad, status)
		}
	}

	// UID FETCH (CHANGEDSINCE n VANISHED).
	b.ok("SELECT INBOX")
	b.expect(fmt.Sprintf("UID FETCH 1:* (FLAGS) (CHANGEDSINCE %d VANISHED)", h0),
		"* VANISHED (EARLIER) 2,4,6",
		seen1,
		"OK UID FETCH completed")
	b.expect(fmt.Sprintf("UID FETCH 3:5 (FLAGS) (CHANGEDSINCE %d VANISHED)", h0),
		"* VANISHED (EARLIER) 4",
		"OK UID FETCH completed")
	b.expect(fmt.Sprintf("UID FETCH 1:* (FLAGS) (CHANGEDSINCE %d VANISHED)", h), "OK UID FETCH completed")
	for _, bad := range []string{
		fmt.Sprintf("FETCH 1:* (FLAGS) (CHANGEDSINCE %d VANISHED)", h0),
		"UID FETCH 1:* (FLAGS) (VANISHED)",
	} {
		if _, status := b.cmd("%s", bad); !strings.HasPrefix(status, "BAD") {
			t.Errorf("%s: %s, want BAD", bad, status)
		}
	}

	// CLOSE expunges silently.
	b.expect(`STORE 1 +FLAGS.SILENT (\Deleted)`, fmt.Sprintf("* 1 FETCH (UID 1 MODSEQ (%d))", h+1), "OK STORE completed")
	b.expect("CLOSE", "OK CLOSE completed")
	// ... and the other session hears of it as VANISHED after its next command.
	a.expect("NOOP", "* VANISHED 1", "OK NOOP completed")
}

// When the tombstones no longer reach back to the client's MODSEQ, the
// server cannot tell what was expunged since, so it reports every UID which
// is gone.
func TestQResyncTombstoneRetention(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	for i := 1; i <= 6; i++ {
		f.deliver("INBOX", fmt.Sprintf("msg %d", i), "body")
	}
	inbox := mustMailbox(t, f, "INBOX")
	expunge := func(uid uint32) {
		t.Helper()
		if _, _, err := f.env.App.Store.Expunge(ctx, store.ExpungeParams{MailboxID: inbox.ID, Sel: store.UIDSel{UIDs: []uint32{uid}}}); err != nil {
			t.Fatal(err)
		}
	}
	expunge(1)
	h1 := f.highestModSeq("INBOX") // the client's cache: UIDs 2:6 at h1
	expunge(4)
	res, err := f.env.App.Store.StoreFlags(ctx, store.StoreFlagsParams{MailboxID: inbox.ID, Sel: store.UIDSel{UIDs: []uint32{5}},
		Op: store.FlagsAdd, Flags: store.FlagFlagged})
	if err != nil {
		t.Fatal(err)
	}
	h := f.highestModSeq("INBOX")
	flagged5 := fmt.Sprintf(`* 3 FETCH (UID 5 FLAGS (\Flagged) MODSEQ (%d))`, res.ModSeq)

	rc := f.raw(true)
	rc.ok("ENABLE QRESYNC")
	resync := func(param string, want ...string) {
		t.Helper()
		lines := rc.ok("SELECT INBOX (QRESYNC (%d %s))", inbox.UIDValidity, param)
		i := slices.Index(lines, fmt.Sprintf("* OK [HIGHESTMODSEQ %d] Highest", h))
		if i < 0 {
			t.Fatalf("no HIGHESTMODSEQ in %q", lines)
		}
		if got := lines[i+1:]; !slices.Equal(got, want) {
			t.Errorf("QRESYNC (%s)\n got: %q\nwant: %q", param, got, want)
		}
	}
	fetchVanished := func(set string, since uint64, want ...string) {
		t.Helper()
		lines := rc.ok("UID FETCH %s (UID) (CHANGEDSINCE %d VANISHED)", set, since)
		var got []string
		for _, l := range lines {
			if strings.HasPrefix(l, "* VANISHED") {
				got = append(got, l)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("UID FETCH %s CHANGEDSINCE %d VANISHED\n got: %q\nwant: %q", set, since, got, want)
		}
	}

	// With the tombstones: exactly what was expunged after h1.
	resync(fmt.Sprintf("%d", h1), "* VANISHED (EARLIER) 4", flagged5)
	fetchVanished("1:*", h1, "* VANISHED (EARLIER) 4")
	// Before the oldest tombstone nothing proves they are complete.
	resync(fmt.Sprintf("%d", h1-1), "* VANISHED (EARLIER) 1,4", flagged5)

	f.pruneTombstones("INBOX")
	// Without them: every UID below UIDNEXT which no longer exists ...
	resync(fmt.Sprintf("%d", h1), "* VANISHED (EARLIER) 1,4", flagged5)
	fetchVanished("1:*", h1, "* VANISHED (EARLIER) 1,4")
	fetchVanished("2:3", h1)
	// ... within the UIDs the client says it knows ...
	resync(fmt.Sprintf("%d 2:6", h1), "* VANISHED (EARLIER) 4", flagged5)
	resync(fmt.Sprintf("%d 5:6", h1), flagged5)
	// ... and above the last sequence number which still has its UID.
	resync(fmt.Sprintf("%d (1:2 2:3)", h1), "* VANISHED (EARLIER) 4", flagged5)
	resync(fmt.Sprintf("%d 1:6 (1:5 2:6)", h1), "* VANISHED (EARLIER) 4", flagged5) // 3 -> 4 no longer holds
	resync(fmt.Sprintf("%d (1:4 2:3,5:6)", h1), flagged5)                           // a client which never had UID 4
	resync(fmt.Sprintf("%d 1:6 (1 1)", h1), "* VANISHED (EARLIER) 1,4", flagged5)
	// Nothing happened after h: no fallback needed, nothing to report.
	resync(fmt.Sprintf("%d", h))
	fetchVanished("1:*", h)
	// A MODSEQ the mailbox never had voids the cache: everything is resent.
	resync(fmt.Sprintf("%d", h+100),
		"* VANISHED (EARLIER) 1,4",
		fmt.Sprintf("* 1 FETCH (UID 2 FLAGS () MODSEQ (%d))", f.modSeq("INBOX", 2)),
		fmt.Sprintf("* 2 FETCH (UID 3 FLAGS () MODSEQ (%d))", f.modSeq("INBOX", 3)),
		flagged5,
		fmt.Sprintf("* 4 FETCH (UID 6 FLAGS () MODSEQ (%d))", f.modSeq("INBOX", 6)))

	// New expunges are tracked again and anchor later resyncs.
	expunge(6)
	h2 := f.highestModSeq("INBOX")
	h = h2
	resync(fmt.Sprintf("%d", h2-1), "* VANISHED (EARLIER) 1,4,6") // older than the only tombstone: all gaps
	expunge(2)
	h = f.highestModSeq("INBOX")
	resync(fmt.Sprintf("%d", h2), "* VANISHED (EARLIER) 2")
}

// A QRESYNC client is told about expunges by another session as VANISHED,
// and after reconnecting it catches up with VANISHED (EARLIER) and the
// changed flags.
func TestQResyncReconnectTwoSessions(t *testing.T) {
	f := setup(t)
	for i := 1; i <= 5; i++ {
		f.deliver("INBOX", fmt.Sprintf("msg %d", i), "body")
	}
	uv := mustMailbox(t, f, "INBOX").UIDValidity

	other, _ := f.dial(true) // a second client, without QRESYNC
	must(other.Select("INBOX", nil).Wait())(t)
	expungeUID := func(uid imap.UID) {
		t.Helper()
		if err := other.Store(imap.UIDSetNum(uid), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagDeleted}}, nil).Close(); err != nil {
			t.Fatal(err)
		}
		if err := other.UIDExpunge(imap.UIDSetNum(uid)).Close(); err != nil {
			t.Fatal(err)
		}
	}

	rc := f.raw(true)
	rc.ok("ENABLE QRESYNC")
	rc.ok("SELECT INBOX")
	rc.send("i1 IDLE")
	if line := rc.line(); !strings.HasPrefix(line, "+ ") {
		t.Fatalf("IDLE: %q", line)
	}
	expungeUID(2)
	// The \Deleted flag and the expunge may arrive as one or two updates.
	for {
		line := rc.line()
		if line == "* VANISHED 2" {
			break
		}
		if !strings.HasPrefix(line, `* 2 FETCH (UID 2 FLAGS (\Deleted) MODSEQ (`) {
			t.Fatalf("IDLE update = %q", line)
		}
	}
	rc.send("DONE")
	if line := rc.line(); line != "i1 OK IDLE completed" {
		t.Fatalf("IDLE end: %q", line)
	}
	cached := f.highestModSeq("INBOX") // everything up to here was reported
	rc.c.Close()

	// While the client is away: two more expunges, a flag change, a new message.
	expungeUID(4)
	expungeUID(5)
	if err := other.Store(imap.UIDSetNum(3), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagFlagged}}, nil).Close(); err != nil {
		t.Fatal(err)
	}
	flagModSeq := f.highestModSeq("INBOX")
	f.deliver("INBOX", "msg 6", "body")
	h := f.highestModSeq("INBOX")

	rc = f.raw(true)
	rc.ok("ENABLE QRESYNC")
	lines := rc.ok("SELECT INBOX (QRESYNC (%d %d 1,3:5))", uv, cached)
	i := slices.Index(lines, fmt.Sprintf("* OK [HIGHESTMODSEQ %d] Highest", h))
	if i < 0 || !hasLine(lines, "* 3 EXISTS") {
		t.Fatalf("SELECT = %q", lines)
	}
	want := []string{"* VANISHED (EARLIER) 4:5", fmt.Sprintf(`* 2 FETCH (UID 3 FLAGS (\Flagged) MODSEQ (%d))`, flagModSeq)}
	if got := lines[i+1:]; !slices.Equal(got, want) {
		t.Errorf("resync\n got: %q\nwant: %q", got, want)
	}
	// Without known UIDs the new message is part of the changes.
	lines = rc.ok("SELECT INBOX (QRESYNC (%d %d))", uv, cached)
	want = append(want, fmt.Sprintf("* 3 FETCH (UID 6 FLAGS () MODSEQ (%d))", h))
	if got := lines[slices.Index(lines, fmt.Sprintf("* OK [HIGHESTMODSEQ %d] Highest", h))+1:]; !slices.Equal(got, want) {
		t.Errorf("resync without known UIDs\n got: %q\nwant: %q", got, want)
	}

	// The client without QRESYNC still gets plain EXPUNGE responses.
	third, up := f.dial(true)
	must(third.Select("INBOX", nil).Wait())(t)
	expungeUID(1)
	if err := third.Noop().Wait(); err != nil {
		t.Fatal(err)
	}
	if seq := wait(t, up.expunge, "EXPUNGE without QRESYNC"); seq != 1 {
		t.Errorf("EXPUNGE %d, want 1", seq)
	}
	rc.expect("NOOP", "* VANISHED 1", "OK NOOP completed")
}

// ---------------------------------------------------------------- QUOTA

func TestQuotaProtocol(t *testing.T) {
	f := setup(t)
	f.setQuota(0)
	rc := f.raw(true)
	if u, err := f.env.App.Store.UserByID(context.Background(), f.u.ID); err != nil || u.QuotaBytes != 0 {
		t.Skipf("cannot make the account unlimited (quota %d, err %v)", u.QuotaBytes, err)
	}
	// No limit: the root exists but has no limited resource.
	rc.expect("GETQUOTAROOT INBOX", `* QUOTAROOT INBOX ""`, `* QUOTA "" ()`, "OK GETQUOTAROOT completed")
	rc.expect(`GETQUOTA ""`, `* QUOTA "" ()`, "OK GETQUOTA completed")

	f.setQuota(10 << 20)
	rc.expect(`GETQUOTA ""`, `* QUOTA "" (STORAGE 0 10240)`, "OK GETQUOTA completed")
	f.deliver("INBOX", "one", strings.Repeat("x", 3000))
	u, err := f.env.App.Store.UserByID(context.Background(), f.u.ID)
	if err != nil || u.UsedBytes < 3000 {
		t.Fatalf("used bytes = %d, err %v", u.UsedBytes, err)
	}
	usage := (u.UsedBytes + 1023) / 1024 // KiB, rounded up
	quota := fmt.Sprintf(`* QUOTA "" (STORAGE %d 10240)`, usage)
	rc.expect("GETQUOTAROOT Sent", `* QUOTAROOT "Sent" ""`, quota, "OK GETQUOTAROOT completed")
	rc.ok("SELECT INBOX") // also valid in the selected state
	rc.expect(`GETQUOTAROOT "INBOX"`, `* QUOTAROOT INBOX ""`, quota, "OK GETQUOTAROOT completed")
	rc.expect(`GETQUOTA ""`, quota, "OK GETQUOTA completed")

	rc.expect(`GETQUOTA "other"`, "NO [NONEXISTENT] No such quota root")
	rc.expect("GETQUOTAROOT Nope", "NO [NONEXISTENT] No such mailbox")
	rc.expect(`SETQUOTA "" (STORAGE 512)`, "NO [NOPERM] Quotas cannot be changed over IMAP")
	if _, status := rc.cmd("GETQUOTA"); !strings.HasPrefix(status, "BAD") {
		t.Errorf("GETQUOTA without a root: %s", status)
	}
	rc.expect("NOOP", "OK NOOP completed")
}

func TestQuotaClient(t *testing.T) {
	f := setup(t)
	f.setQuota(64 << 10)
	f.deliver("INBOX", "one", strings.Repeat("x", 5000))
	c, _ := f.dial(true)

	roots := must(c.GetQuotaRoot("INBOX").Wait())(t)
	if len(roots) != 1 || roots[0].Root != "" {
		t.Fatalf("GETQUOTAROOT = %+v", roots)
	}
	u, err := f.env.App.Store.UserByID(context.Background(), f.u.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := imapclient.QuotaResourceData{Usage: (u.UsedBytes + 1023) / 1024, Limit: 64}
	if got := roots[0].Resources[imap.QuotaResourceStorage]; got != want || want.Usage < 5 || len(roots[0].Resources) != 1 {
		t.Errorf("GETQUOTAROOT resources = %+v, want STORAGE %+v", roots[0].Resources, want)
	}
	data := must(c.GetQuota("").Wait())(t)
	if got := data.Resources[imap.QuotaResourceStorage]; got != want {
		t.Errorf("GETQUOTA = %+v, want STORAGE %+v", data.Resources, want)
	}
	if _, err := c.GetQuota("nope").Wait(); err == nil {
		t.Error("GETQUOTA for an unknown root succeeded")
	}

	// APPEND over quota is still refused with OVERQUOTA.
	msg := rawMessage("big", strings.Repeat("x", 100<<10))
	ac := c.Append("INBOX", int64(len(msg)), nil)
	ac.Write([]byte(msg))
	ac.Close()
	if _, err := ac.Wait(); err == nil || !strings.Contains(err.Error(), "OVERQUOTA") {
		t.Errorf("append over quota: %v", err)
	}
}
