package smtpin

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// A message too large for memory is spilled into the configured spool dir
// (RAM in production), never the OS temp dir, and removed on Close.
func TestSpoolLargeMessageInSpoolDir(t *testing.T) {
	dir := t.TempDir()
	body := bytes.Repeat([]byte("x"), spoolMemLimit+4096)
	sp, err := spoolMessage(bytes.NewReader(body), dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	if sp.file == nil || filepath.Dir(sp.file.Name()) != dir {
		t.Fatalf("spilled outside the spool dir: %+v", sp.file)
	}
	r, _ := sp.Open()
	got, _ := io.ReadAll(r)
	if !bytes.Equal(got, body) {
		t.Fatalf("read back %d bytes, want %d", len(got), len(body))
	}
	name := sp.file.Name()
	sp.Close()
	if _, err := os.Stat(name); !os.IsNotExist(err) {
		t.Fatalf("spool file left behind: %v", err)
	}

	// Without a spool dir a large message is refused, not written to disk.
	if _, err := spoolMessage(bytes.NewReader(body), "", 0); err == nil {
		t.Fatal("spilled without a spool dir")
	}
}

// Files a crash left in the spool dir are removed when the server starts.
func TestPrepareSpoolRemovesStaleFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(dir, "uplancemail-smtp-123")
	keep := filepath.Join(dir, "other")
	for _, p := range []string{stale, keep} {
		if err := os.WriteFile(p, []byte("plaintext"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := New(nil, nil, nil, Options{Hostname: "mx.test", SpoolDir: dir})
	s.prepareSpool()
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale spool file kept: %v", err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("unrelated file removed: %v", err)
	}
}
