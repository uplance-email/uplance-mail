package blob

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStageCommitDedup(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.Stage(strings.NewReader("hello"), 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Stage(strings.NewReader("hello"), 0)
	if err != nil {
		t.Fatal(err)
	}
	if a.Hash != b.Hash || a.Size != 5 {
		t.Fatalf("hash/size mismatch: %+v %+v", a, b)
	}
	if s.Exists(a.Hash) {
		t.Fatal("blob visible before commit")
	}
	for _, st := range []*Staged{a, b, a} { // second commit dedups, third is idempotent
		if err := st.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	f, err := s.Open(a.Hash)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(f)
	f.Close()
	if string(data) != "hello" {
		t.Fatalf("content %q", data)
	}
	n := 0
	s.Walk(func(string) error { n++; return nil })
	if n != 1 {
		t.Fatalf("walk saw %d blobs", n)
	}
	if err := s.Remove(a.Hash); err != nil || s.Exists(a.Hash) {
		t.Fatalf("remove: %v", err)
	}
	if err := s.Remove(a.Hash); err != nil {
		t.Fatalf("second remove should be a no-op: %v", err)
	}
	// The staging file outlives Commit, so a removed blob can be restored
	// (the store re-commits a Prepared in a later transaction).
	if err := a.Commit(); err != nil || !s.Exists(a.Hash) {
		t.Fatalf("re-commit after remove: %v", err)
	}
	a.Discard()
	b.Discard()
	a.Discard() // idempotent
	if err := a.Commit(); err != nil {
		t.Fatalf("commit of an existing blob after discard: %v", err)
	}
	if err := s.Remove(a.Hash); err != nil {
		t.Fatal(err)
	}
	if err := a.Commit(); err == nil {
		t.Fatal("commit after discard + remove must fail")
	}
	if _, err := s.Stage(strings.NewReader("too long"), 3); err != ErrTooLarge {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
	if n, _ := s.CleanTemp(0); n != 0 {
		t.Fatalf("temp files leaked: %d", n)
	}
}

func TestSpoolCommit(t *testing.T) {
	root, spool := t.TempDir(), t.TempDir()
	s, err := OpenSpool(root, spool)
	if err != nil {
		t.Fatal(err)
	}
	st, err := s.StageSpool(strings.NewReader("plain"), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Discard()
	if filepath.Dir(st.tmp) != spool {
		t.Fatalf("staged in %s, want the spool", st.tmp)
	}
	// The copy fallback (another filesystem) writes its partial file next
	// to the blobs, so the final rename stays on one filesystem.
	final := s.Path(st.Hash)
	if err := os.MkdirAll(filepath.Dir(final), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := st.copyTo(final); err != nil {
		t.Fatal(err)
	}
	f, err := s.Open(st.Hash)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(f)
	f.Close()
	if string(data) != "plain" {
		t.Fatalf("content %q", data)
	}
	if ents, _ := os.ReadDir(filepath.Join(root, "tmp")); len(ents) != 0 {
		t.Fatalf("leftovers in tmp: %v", ents)
	}
}
