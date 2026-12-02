package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/crypt"
)

// giveKey makes a key for the fixture's user, as the keyring service would,
// and returns the unlocked keyring.
func (f *fixture) giveKey() *crypt.Keyring {
	f.Helper()
	ctx := context.Background()
	ak := crypt.NewAK()
	nk, err := crypt.GenerateKey(f.user.ID, 1, "Alice", f.user.Email, ak, time.Now())
	if err != nil {
		f.Fatal(err)
	}
	if err := f.s.Write(ctx, func(tx *Tx) error {
		return tx.InsertUserKey(ctx, &UserKey{UserID: f.user.ID, Generation: 1, Fingerprint: nk.Fingerprint,
			Public: nk.Public, SealedPrivate: nk.SealedPrivate})
	}); err != nil {
		f.Fatal(err)
	}
	ent, err := crypt.OpenPrivate(f.user.ID, 1, nk.Fingerprint, ak, nk.SealedPrivate)
	if err != nil {
		f.Fatal(err)
	}
	return crypt.NewKeyring(f.user.ID, ent)
}

// filesContaining lists files under dir whose bytes contain s.
func filesContaining(t *testing.T, dir, s string) []string {
	t.Helper()
	var out []string
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if b, err := os.ReadFile(p); err == nil && bytes.Contains(b, []byte(s)) {
			out = append(out, p)
		}
		return nil
	})
	return out
}

func TestSealedAppendAndRead(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	inbox := f.mailbox(SpecialInbox)
	kr := f.giveKey()
	unlocked := crypt.WithKeyring(ctx, kr)

	raw := rawMsg("s1@remote.test", "", "Quokkasubject here", "the zebracorn body text")
	m := f.append(inbox.ID, raw, 0)
	if !m.Sealed || m.Subject != "Quokkasubject here" {
		t.Fatalf("append result: sealed %v subject %q", m.Sealed, m.Subject)
	}
	if m.Size != int64(len(raw)) {
		t.Fatalf("size %d, want plaintext size %d", m.Size, len(raw))
	}

	// Columns: no plaintext subject or preview, sealed meta, ciphertext size.
	var subject, preview string
	var encMeta []byte
	var sealed bool
	var blobSize int64
	if err := f.s.Reader().QueryRow(`SELECT m.subject, m.preview, m.enc_meta, b.sealed, b.size FROM messages m
		JOIN blobs b ON b.id = m.blob_id WHERE m.id = ?`, m.ID).Scan(&subject, &preview, &encMeta, &sealed, &blobSize); err != nil {
		t.Fatal(err)
	}
	if subject != "" || preview != "" || len(encMeta) == 0 || !sealed || blobSize == m.Size {
		t.Fatalf("row: subject %q preview %q meta %d sealed %v blob size %d", subject, preview, len(encMeta), sealed, blobSize)
	}
	// Nothing on the data volume holds the plaintext: blob, staging, database.
	for _, s := range []string{"zebracorn", "Quokkasubject"} {
		if hits := filesContaining(t, f.dir, s); len(hits) > 0 {
			t.Fatalf("%q found in %v", s, hits)
		}
	}
	// The index has the sender, not the subject or body.
	var n int
	f.s.Reader().QueryRow(`SELECT COUNT(*) FROM message_fts WHERE message_fts MATCH 'quokkasubject OR zebracorn'`).Scan(&n)
	if n != 0 {
		t.Fatalf("subject/body indexed for a sealed message")
	}
	f.s.Reader().QueryRow(`SELECT COUNT(*) FROM message_fts WHERE rowid = ? AND message_fts MATCH 'sender : bob'`, m.BlobID).Scan(&n)
	if n != 1 {
		t.Fatalf("sender not indexed")
	}

	// Reads without the keyring: locked; with it: the subject is back.
	got, err := f.s.MessageByID(ctx, f.user.ID, m.ID)
	if err != nil || !got.Locked || got.Subject != "" {
		t.Fatalf("locked read: %+v %v", got, err)
	}
	if _, err := f.s.OpenMessage(ctx, got); !errors.Is(err, crypt.ErrLocked) {
		t.Fatalf("open without keyring: %v", err)
	}
	if _, err := f.s.OpenBlob(ctx, got.BlobID); err == nil {
		t.Fatal("OpenBlob opened a sealed blob")
	}
	list, err := f.s.ListMessages(unlocked, ListParams{MailboxID: inbox.ID})
	if err != nil || len(list) != 1 || list[0].Locked || list[0].Subject != "Quokkasubject here" || !strings.Contains(list[0].Preview, "zebracorn") {
		t.Fatalf("unlocked list: %+v %v", list, err)
	}
	rm, err := f.s.OpenMessage(unlocked, list[0])
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(rm)
	rm.Close()
	if string(body) != raw || rm.Size() != int64(len(raw)) {
		t.Fatalf("decrypted %q (size %d)", body, rm.Size())
	}
	// A keyring of another user does not count.
	other := crypt.WithKeyring(ctx, crypt.NewKeyring(f.user.ID+1))
	if got, _ := f.s.MessageByID(other, f.user.ID, m.ID); !got.Locked {
		t.Fatal("foreign keyring unlocked the message")
	}

	// Copies keep the sealed meta.
	arch := f.mailbox(SpecialArchive)
	if _, err := f.s.CopyMessages(ctx, inbox.ID, UIDSel{All: true}, arch.ID); err != nil {
		t.Fatal(err)
	}
	if cp, _ := f.s.ListMessages(unlocked, ListParams{MailboxID: arch.ID}); len(cp) != 1 || cp[0].Subject != "Quokkasubject here" {
		t.Fatalf("copy: %+v", cp)
	}

	// Search: sender terms work without the keyring, subject and body need it.
	search := func(ctx context.Context, q string) int {
		hits, err := f.s.SearchMessages(ctx, SearchParams{UserID: f.user.ID, Query: q, MailboxID: inbox.ID})
		if err != nil {
			t.Fatal(err)
		}
		return len(hits)
	}
	for _, c := range []struct {
		ctx  context.Context
		q    string
		want int
	}{
		{ctx, "bob", 1}, {ctx, "quokka", 0}, {ctx, "zebracorn", 0},
		{unlocked, "quokka", 1}, {unlocked, "zebrac", 1}, {unlocked, "bob zebracorn", 1}, {unlocked, "nothere", 0},
	} {
		if got := search(c.ctx, c.q); got != c.want {
			t.Errorf("search %q (keyring %v): %d hits, want %d", c.q, c.ctx != ctx, got, c.want)
		}
	}
}

func TestAppendGuard(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	inbox := f.mailbox(SpecialInbox)
	p, err := f.s.PrepareMessage(ctx, strings.NewReader(rawMsg("g1@x", "", "Guarded", "body")))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	// No key yet: SealFor is a no-op and plaintext is fine.
	if sp, err := f.s.SealFor(ctx, p, f.user.ID); err != nil || sp != p {
		t.Fatalf("SealFor without key: %v %v", sp == p, err)
	}
	f.giveKey()
	err = f.s.Write(ctx, func(tx *Tx) error {
		_, err := tx.AppendMessage(ctx, AppendParams{MailboxID: inbox.ID, Message: p})
		return err
	})
	if !errors.Is(err, ErrNotSealed) {
		t.Fatalf("plaintext append for a keyed user: %v", err)
	}
	sp, err := f.s.SealFor(ctx, p, f.user.ID)
	if err != nil || sp == p || !sp.Sealed || sp.Meta.Subject != "Guarded" || sp.Size != p.Size {
		t.Fatalf("SealFor: %+v %v", sp, err)
	}
	defer sp.Close()
	// Sealed for alice, so not for anyone else.
	bob, err := f.s.CreateUser(ctx, CreateUserParams{Email: "bob@example.org", PasswordHash: "x", AllowV1: true})
	if err != nil {
		t.Fatal(err)
	}
	bobInbox, _ := f.s.MailboxBySpecialUse(ctx, bob.ID, SpecialInbox)
	if _, err := f.s.AppendMessage(ctx, AppendParams{MailboxID: bobInbox.ID, Message: sp}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("sealed append to another user: %v", err)
	}
	// The same sealed message twice for alice shares one blob.
	m1, err := f.s.AppendMessage(ctx, AppendParams{MailboxID: inbox.ID, Message: sp})
	if err != nil {
		t.Fatal(err)
	}
	m2, err := f.s.AppendMessage(ctx, AppendParams{MailboxID: f.mailbox(SpecialArchive).ID, Message: sp})
	if err != nil || m1.BlobID != m2.BlobID {
		t.Fatalf("second append: %v (blobs %d %d)", err, m1.BlobID, m2.BlobID)
	}
	// Bob without a key still gets plaintext through the same Prepared.
	if m, err := f.s.AppendMessage(ctx, AppendParams{MailboxID: bobInbox.ID, Message: p}); err != nil || m.Sealed {
		t.Fatalf("plaintext append for bob: %v", err)
	}
}

func TestSealExisting(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	inbox := f.mailbox(SpecialInbox)
	arch := f.mailbox(SpecialArchive)
	a := f.append(inbox.ID, rawMsg("e1@x", "", "Old one", "first wombatword"), FlagSeen)
	f.append(inbox.ID, rawMsg("e2@x", "", "Old two", "second"), 0)
	if _, err := f.s.CopyMessages(ctx, inbox.ID, UIDSel{UIDs: []uint32{a.UID}}, arch.ID); err != nil {
		t.Fatal(err)
	}
	before, _ := f.s.MessagesByUID(ctx, inbox.ID, 1, 0, 0)
	mbBefore, _ := f.s.MailboxByID(ctx, f.user.ID, inbox.ID)

	// No key: nothing to do.
	if users, _ := f.s.UsersToSeal(ctx); len(users) != 0 {
		t.Fatalf("users to seal without key: %v", users)
	}
	kr := f.giveKey()
	unlocked := crypt.WithKeyring(ctx, kr)
	users, err := f.s.UsersToSeal(ctx)
	if err != nil || len(users) != 1 || users[0] != f.user.ID {
		t.Fatalf("users to seal: %v %v", users, err)
	}
	blobs, err := f.s.PlainBlobs(ctx, f.user.ID, 10)
	if err != nil || len(blobs) != 2 {
		t.Fatalf("plain blobs: %v %v", blobs, err)
	}
	swapped := 0
	for _, id := range blobs {
		n, err := f.s.SealExisting(ctx, f.user.ID, id)
		if err != nil {
			t.Fatal(err)
		}
		swapped += n
	}
	if swapped != 3 { // the copy in Archive shares a's blob
		t.Fatalf("swapped %d messages, want 3", swapped)
	}
	if plain, total, _ := f.s.SealProgress(ctx, f.user.ID); plain != 0 || total != 3 {
		t.Fatalf("progress: %d of %d plain", plain, total)
	}
	// Mail apps see no change: same UIDs, flags, MODSEQs and HIGHESTMODSEQ.
	after, _ := f.s.MessagesByUID(unlocked, inbox.ID, 1, 0, 0)
	mbAfter, _ := f.s.MailboxByID(ctx, f.user.ID, inbox.ID)
	if len(after) != len(before) || mbAfter.HighestModSeq != mbBefore.HighestModSeq {
		t.Fatalf("mailbox changed: %d/%d messages, modseq %d -> %d", len(before), len(after), mbBefore.HighestModSeq, mbAfter.HighestModSeq)
	}
	for i := range after {
		b, x := before[i], after[i]
		if !x.Sealed || x.UID != b.UID || x.ModSeq != b.ModSeq || x.Flags != b.Flags || x.Size != b.Size || x.Subject != b.Subject || x.BlobID == b.BlobID {
			t.Fatalf("message %d: before %+v after %+v", i, b, x)
		}
		if f.s.Blobs().Exists(b.BlobHash) {
			t.Fatalf("plaintext blob %s still on disk", b.BlobHash)
		}
	}
	var rows int
	f.s.Reader().QueryRow(`SELECT COUNT(*) FROM blobs WHERE sealed = 0`).Scan(&rows)
	if rows != 0 {
		t.Fatalf("%d plaintext blob rows left", rows)
	}
	f.s.Reader().QueryRow(`SELECT COUNT(*) FROM message_fts WHERE message_fts MATCH 'wombatword'`).Scan(&rows)
	if rows != 0 {
		t.Fatal("old body still indexed")
	}
	if err := f.s.Compact(ctx); err != nil {
		t.Fatal(err)
	}
	if hits := filesContaining(t, f.dir, "wombatword"); len(hits) > 0 {
		t.Fatalf("plaintext left in %v", hits)
	}
	// Idempotent: nothing left, nothing swapped.
	if n, err := f.s.SealExisting(ctx, f.user.ID, blobs[0]); err != nil || n != 0 {
		t.Fatalf("second run: %d %v", n, err)
	}
}

func TestSpoolDir(t *testing.T) {
	ctx := context.Background()
	dir, spool := t.TempDir(), t.TempDir()
	s, err := Open(ctx, Options{Dir: dir, SpoolDir: spool})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p, err := s.PrepareMessage(ctx, strings.NewReader(rawMsg("sp@x", "", "Spooled", "spooledbody")))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if hits := filesContaining(t, dir, "spooledbody"); len(hits) > 0 {
		t.Fatalf("plaintext staged on the data volume: %v", hits)
	}
	if hits := filesContaining(t, spool, "spooledbody"); len(hits) != 1 {
		t.Fatalf("not in the spool: %v", hits)
	}
}

// checkpoint moves the WAL into the database file, so the test looks at what
// the file itself keeps.
func (f *fixture) checkpoint() {
	f.Helper()
	var busy, n1, n2 int
	if err := f.s.w.QueryRowContext(context.Background(), `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &n1, &n2); err != nil || busy != 0 {
		f.Fatalf("checkpoint: busy %d, %v", busy, err)
	}
}

// The index is contentless_delete: a deleted row's words stay in its
// segments (behind a tombstone) until Compact merges them away. This pins
// that Compact removes them from the file, after an expunge and after
// sealing existing mail, and keeps the live rows.
func TestCompactRemovesDeletedWords(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	inbox := f.mailbox(SpecialInbox)
	var uids []uint32
	for i := 0; i < 3; i++ {
		m := f.append(inbox.ID, rawMsg(fmt.Sprintf("d%d@x", i), "", "Gone", "filler words\r\n\r\nlater xylophonicword text"), 0)
		uids = append(uids, m.UID)
	}
	f.append(inbox.ID, rawMsg("keep@x", "", "Kept", "filler words\r\n\r\nlater quasarmelonword text"), 0)
	if err := f.s.Write(ctx, func(tx *Tx) error {
		_, _, err := tx.Expunge(ctx, ExpungeParams{MailboxID: inbox.ID, Sel: UIDSel{UIDs: uids}})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Compact(ctx); err != nil {
		t.Fatal(err)
	}
	if got := filesContaining(t, f.dir, "xylophonicword"); len(got) > 0 {
		t.Fatalf("deleted words still in %v", got)
	}
	if ms, err := f.s.SearchMessages(ctx, SearchParams{UserID: f.user.ID, Query: "quasarmelonword"}); err != nil || len(ms) != 1 {
		t.Fatalf("search after compact: %d %v", len(ms), err)
	}

	// Sealing: the plaintext rows go, and Compact leaves no body word.
	f.giveKey()
	blobs, err := f.s.PlainBlobs(ctx, f.user.ID, 10)
	if err != nil || len(blobs) != 1 {
		t.Fatalf("plain blobs %v %v", blobs, err)
	}
	if _, err := f.s.SealExisting(ctx, f.user.ID, blobs[0]); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Compact(ctx); err != nil {
		t.Fatal(err)
	}
	if got := filesContaining(t, f.dir, "quasarmelonword"); len(got) > 0 {
		t.Fatalf("body words of sealed mail still in %v", got)
	}
}

// A blob only the outbound queue (RetainBlob) holds is not indexed, so the
// plaintext of a keyed user's outgoing mail never reaches the database; a
// mailbox append of the same bytes (an unkeyed local recipient) indexes it.
func TestRetainedBlobNotIndexed(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.giveKey()
	raw := rawMsg("q1@x", "", "Secret plan", "outgoing marmalizerword body")
	p, err := f.s.PrepareMessage(ctx, strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	var id int64
	if err := f.s.Write(ctx, func(tx *Tx) error { var err error; id, err = tx.RetainBlob(ctx, p); return err }); err != nil {
		t.Fatal(err)
	}
	f.checkpoint()
	var fts bool
	if err := f.s.Reader().QueryRow(`SELECT fts FROM blobs WHERE id = ?`, id).Scan(&fts); err != nil || fts {
		t.Fatalf("queue blob fts = %v, %v", fts, err)
	}
	for _, path := range filesContaining(t, f.dir, "marmalizerword") {
		if !strings.Contains(filepath.ToSlash(path), "/blobs/") {
			t.Fatalf("outgoing words in %s", path)
		}
	}

	// An unkeyed local user receives the same bytes: now it is indexed.
	other, err := f.s.CreateUser(ctx, CreateUserParams{Email: "carol@example.org", PasswordHash: "x", AllowV1: true})
	if err != nil {
		t.Fatal(err)
	}
	inbox, err := f.s.MailboxBySpecialUse(ctx, other.ID, SpecialInbox)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.AppendMessage(ctx, AppendParams{MailboxID: inbox.ID, Message: p}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Reader().QueryRow(`SELECT fts FROM blobs WHERE id = ?`, id).Scan(&fts); err != nil || !fts {
		t.Fatalf("appended blob fts = %v, %v", fts, err)
	}
	if ms, err := f.s.SearchMessages(ctx, SearchParams{UserID: other.ID, Query: "marmalizerword"}); err != nil || len(ms) != 1 {
		t.Fatalf("search: %d %v", len(ms), err)
	}
	// Released by the queue and expunged by the user: the row goes, and its
	// index entry with the next compaction.
	if err := f.s.Write(ctx, func(tx *Tx) error {
		if err := tx.ReleaseBlob(ctx, id); err != nil {
			return err
		}
		_, _, err := tx.Expunge(ctx, ExpungeParams{MailboxID: inbox.ID, Sel: UIDSel{UIDs: []uint32{1}}})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Compact(ctx); err != nil {
		t.Fatal(err)
	}
	if got := filesContaining(t, f.dir, "marmalizerword"); len(got) > 0 {
		t.Fatalf("words left in %v", got)
	}
}
