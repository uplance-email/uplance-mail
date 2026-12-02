package sealer

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/crypt"
	"uplancemail/internal/store"
)

func TestRunOnceSealsBacklog(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, store.Options{Dir: t.TempDir(), SpoolDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.CreateDomain(ctx, store.CreateDomainParams{Name: "example.org", Kind: store.DomainPlatform, Verified: true}); err != nil {
		t.Fatal(err)
	}
	u, err := st.CreateUser(ctx, store.CreateUserParams{Email: "alice@example.org", PasswordHash: "x", AllowV1: true})
	if err != nil {
		t.Fatal(err)
	}
	inbox, _ := st.MailboxBySpecialUse(ctx, u.ID, store.SpecialInbox)
	const n = BatchSize + 5 // more than one round
	for i := 0; i < n; i++ {
		raw := fmt.Sprintf("From: bob@remote.test\r\nSubject: Old %d\r\nMessage-ID: <%d@x>\r\n\r\nbody %d\r\n", i, i, i)
		if _, err := st.AppendRaw(ctx, store.AppendParams{MailboxID: inbox.ID}, strings.NewReader(raw)); err != nil {
			t.Fatal(err)
		}
	}

	s := New(st, nil)
	s.Pause = 0
	if got, err := s.RunOnce(ctx); err != nil || got != 0 {
		t.Fatalf("without a key: sealed %d, %v", got, err)
	}

	ak := crypt.NewAK()
	nk, err := crypt.GenerateKey(u.ID, 1, "Alice", u.Email, ak, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Write(ctx, func(tx *store.Tx) error {
		return tx.InsertUserKey(ctx, &store.UserKey{UserID: u.ID, Generation: 1, Fingerprint: nk.Fingerprint,
			Public: nk.Public, SealedPrivate: nk.SealedPrivate})
	}); err != nil {
		t.Fatal(err)
	}

	total := 0
	for round := 0; round < 5; round++ {
		got, err := s.RunOnce(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if got == 0 {
			break
		}
		if got > BatchSize {
			t.Fatalf("round sealed %d, more than a batch", got)
		}
		total += got
	}
	if total != n {
		t.Fatalf("sealed %d, want %d", total, n)
	}
	if plain, all, _ := st.SealProgress(ctx, u.ID); plain != 0 || all != n {
		t.Fatalf("progress: %d plain of %d", plain, all)
	}
	if v, ok, _ := st.GetSetting(ctx, SettingCompactPending); ok || v != "" {
		t.Fatal("database not compacted after the backlog was done")
	}
	if v, _, _ := st.GetSetting(ctx, SettingCompactLast); v == "" {
		t.Fatal("no compaction time recorded")
	}

	ent, err := crypt.OpenPrivate(u.ID, 1, nk.Fingerprint, ak, nk.SealedPrivate)
	if err != nil {
		t.Fatal(err)
	}
	unlocked := crypt.WithKeyring(ctx, crypt.NewKeyring(u.ID, ent))
	ms, err := st.ListMessages(unlocked, store.ListParams{MailboxID: inbox.ID, Limit: 500})
	if err != nil || len(ms) != n {
		t.Fatalf("list: %d %v", len(ms), err)
	}
	for _, m := range ms {
		if !m.Sealed || m.Locked || !strings.HasPrefix(m.Subject, "Old ") {
			t.Fatalf("message %d: %+v", m.UID, m)
		}
	}
}

// The "compaction needed" flag is persisted: it is set when something was
// sealed, survives a restart, is honoured when some blobs failed, and the
// throttle counts from the persisted last run.
func TestCompactionStatePersisted(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, store.Options{Dir: dir, SpoolDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.CreateDomain(ctx, store.CreateDomainParams{Name: "example.org", Kind: store.DomainPlatform, Verified: true}); err != nil {
		t.Fatal(err)
	}
	u, err := st.CreateUser(ctx, store.CreateUserParams{Email: "alice@example.org", PasswordHash: "x", AllowV1: true})
	if err != nil {
		t.Fatal(err)
	}
	inbox, _ := st.MailboxBySpecialUse(ctx, u.ID, store.SpecialInbox)
	for i := 0; i < 3; i++ {
		raw := fmt.Sprintf("From: bob@remote.test\r\nSubject: Old %d\r\nMessage-ID: <%d@x>\r\n\r\nbody %d\r\n", i, i, i)
		if _, err := st.AppendRaw(ctx, store.AppendParams{MailboxID: inbox.ID}, strings.NewReader(raw)); err != nil {
			t.Fatal(err)
		}
	}
	// One blob cannot be sealed: its file is gone.
	var hash string
	if err := st.Reader().QueryRow(`SELECT hash FROM blobs ORDER BY id LIMIT 1`).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	removed := false
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() == hash {
			removed = os.Remove(p) == nil
		}
		return nil
	})
	if !removed {
		t.Fatal("blob file not found")
	}
	nk, err := crypt.GenerateKey(u.ID, 1, "Alice", u.Email, crypt.NewAK(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Write(ctx, func(tx *store.Tx) error {
		return tx.InsertUserKey(ctx, &store.UserKey{UserID: u.ID, Generation: 1, Fingerprint: nk.Fingerprint,
			Public: nk.Public, SealedPrivate: nk.SealedPrivate})
	}); err != nil {
		t.Fatal(err)
	}
	pending := func() bool { v, _, _ := st.GetSetting(ctx, SettingCompactPending); return v == "1" }

	// A recent compaction (persisted) holds the next one back.
	now := time.Now()
	if err := st.SetSetting(ctx, SettingCompactLast, fmt.Sprint(now.Add(-time.Hour).UnixMilli())); err != nil {
		t.Fatal(err)
	}
	s := New(st, nil)
	s.Pause = 0
	if n, err := s.RunOnce(ctx); err != nil || n != 2 {
		t.Fatalf("first round: sealed %d, %v", n, err)
	}
	if !pending() {
		t.Fatal("compaction flag not persisted after sealing")
	}
	if n, err := s.RunOnce(ctx); err != nil || n != 0 || !pending() {
		t.Fatalf("throttled round: %d %v pending %v", n, err, pending())
	}

	// After a "restart" 6 hours later: the flag is read back and the
	// compaction runs although one blob still fails.
	s2 := New(st, nil)
	s2.Pause = 0
	s2.now = func() time.Time { return now.Add(CompactEvery) }
	if n, err := s2.RunOnce(ctx); err != nil || n != 0 {
		t.Fatalf("after restart: %d %v", n, err)
	}
	if pending() {
		t.Fatal("not compacted after restart with a failed blob")
	}
	if v, _, _ := st.GetSetting(ctx, SettingCompactLast); v != fmt.Sprint(now.Add(CompactEvery).UnixMilli()) {
		t.Fatalf("last compaction %q", v)
	}
}
