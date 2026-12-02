package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/klauspost/compress/gzip"
)

// sealTar encrypts a tar.gz holding files (name -> content, in order) for r.
func sealTar(t *testing.T, r age.Recipient, names []string, content func(string) []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc, err := age.Encrypt(&buf, r)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(enc)
	tw := tar.NewWriter(gz)
	for _, n := range names {
		b := content(n)
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: n, Size: int64(len(b)), Mode: 0o600, Format: tar.FormatPAX}); err != nil {
			t.Fatal(err)
		}
		tw.Write(b)
	}
	tw.Close()
	gz.Close()
	enc.Close()
	return buf.Bytes()
}

func hasMarker(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, IncompleteMarker))
	return err == nil
}

// M9: the expected sha256 (recorded by the server) is the proof of origin;
// any other archive, even one that decrypts and verifies, is a problem.
func TestRestoreSHA256(t *testing.T) {
	env, id := readyEnv(t)
	b := NewMemBucket()
	r := &Runner{Cfg: LoadConfig(envMap(env)), Bucket: b, DataDir: makeDataDir(t), Host: "h", Version: "test"}
	res, err := r.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rc, _ := b.Get(context.Background(), res.Key)
	var raw bytes.Buffer
	raw.ReadFrom(rc)

	out := t.TempDir()
	rep, err := RestoreWith(context.Background(), bytes.NewReader(raw.Bytes()), []age.Identity{id}, out,
		RestoreOptions{SHA256: strings.ToUpper(res.Manifest.ArchiveSHA256)})
	if err != nil || !rep.OK() || rep.ArchiveSHA256 != res.Manifest.ArchiveSHA256 || hasMarker(out) {
		t.Fatalf("right sha256: %v %+v", err, rep)
	}
	out = t.TempDir()
	rep, err = RestoreWith(context.Background(), bytes.NewReader(raw.Bytes()), []age.Identity{id}, out,
		RestoreOptions{SHA256: strings.Repeat("0", 64)})
	if err != nil || rep.OK() || !strings.Contains(strings.Join(rep.Problems, "\n"), "not the archive the server made") || !hasMarker(out) {
		t.Fatalf("wrong sha256: %v %+v", err, rep)
	}
	out = t.TempDir()
	rep, err = RestoreWith(context.Background(), bytes.NewReader(raw.Bytes()), []age.Identity{id}, out,
		RestoreOptions{ManifestSHA256: strings.Repeat("1", 64)})
	if err != nil || rep.OK() || !hasMarker(out) {
		t.Fatalf("manifest sha256: %v %+v", err, rep)
	}
}

// M10: entry count, extracted bytes and name length are bounded; what was
// extracted stays marked incomplete.
func TestRestoreBounds(t *testing.T) {
	id, _ := age.GenerateX25519Identity()
	small := func(string) []byte { return []byte("x") }
	many := []string{"a", "b", "c", "d"}
	cases := []struct {
		name  string
		files []string
		data  func(string) []byte
		opt   RestoreOptions
		want  string
	}{
		{"entries", many, small, RestoreOptions{MaxFiles: 3}, "more than 3 entries"},
		{"bytes", many, func(string) []byte { return make([]byte, 100) }, RestoreOptions{MaxBytes: 250}, "more than 250 bytes"},
		{"name", []string{strings.Repeat("n", maxNameLen+1)}, small, RestoreOptions{}, "longer than"},
		{"marker", []string{IncompleteMarker}, small, RestoreOptions{}, "unsafe path"},
	}
	for _, c := range cases {
		out := t.TempDir()
		_, err := RestoreWith(context.Background(), bytes.NewReader(sealTar(t, id.Recipient(), c.files, c.data)), []age.Identity{id}, out, c.opt)
		if err == nil || !strings.Contains(err.Error(), c.want) || !hasMarker(out) {
			t.Errorf("%s: %v", c.name, err)
		}
	}

	// Bad blobs: the names are capped, the count is not.
	var blobs []string
	for i := range maxBadBlobNames + 5 {
		blobs = append(blobs, "blobs/x/"+strings.Repeat("0", i+1))
	}
	rep, err := RestoreWith(context.Background(), bytes.NewReader(sealTar(t, id.Recipient(), blobs, small)), []age.Identity{id}, t.TempDir(), RestoreOptions{})
	if err != nil || len(rep.BadBlobs) != maxBadBlobNames || rep.BadBlobCount != maxBadBlobNames+5 || rep.OK() {
		t.Fatalf("bad blobs: %v %d %d", err, len(rep.BadBlobs), rep.BadBlobCount)
	}
}

// M11: the scrypt work factor in the (unauthenticated) header is capped at
// the one we encrypt with.
func TestRestoreScryptWorkFactor(t *testing.T) {
	r, _ := age.NewScryptRecipient("a long enough passphrase")
	r.SetWorkFactor(10)
	raw := sealTar(t, r, []string{"a"}, func(string) []byte { return []byte("x") })
	// Rewrite "-> scrypt <salt> 10" to 20: decrypting must refuse, not compute.
	i := bytes.Index(raw, []byte(" 10\n"))
	if i < 0 {
		t.Fatal("no work factor in the header")
	}
	copy(raw[i:], " 20\n") // above ours (18), below age's default cap (22)
	ids, _ := Identities("", "a long enough passphrase")
	_, err := Restore(context.Background(), bytes.NewReader(raw), ids, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "work factor") {
		t.Fatalf("work factor 20: %v", err)
	}
}

// L6: a snapshot of a concurrent run (younger than a day) is not removed,
// and an archive is never made without the database.
func TestCleanTempAndMissingSnapshot(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "snapshot-new.db"), "x")
	write(t, filepath.Join(dir, "snapshot-old.db"), "x")
	old := time.Now().Add(-25 * time.Hour)
	os.Chtimes(filepath.Join(dir, "snapshot-old.db"), old, old)
	cleanTemp(dir, time.Now())
	if _, err := os.Stat(filepath.Join(dir, "snapshot-new.db")); err != nil {
		t.Fatal("fresh snapshot removed")
	}
	if _, err := os.Stat(filepath.Join(dir, "snapshot-old.db")); err == nil {
		t.Fatal("stale snapshot kept")
	}

	id, _ := age.GenerateX25519Identity()
	var m Manifest
	err := writeArchive(context.Background(), &bytes.Buffer{}, []age.Recipient{id.Recipient()}, t.TempDir(),
		filepath.Join(dir, "gone.db"), &m, time.Now)
	if err == nil {
		t.Fatal("archive without the database")
	}
}

// L9: plain http only to a loopback store.
func TestConfigHTTPEndpoint(t *testing.T) {
	env, _ := readyEnv(t)
	for ep, ok := range map[string]bool{
		"http://vault.example.test": false, "http://10.0.0.5:3900": false,
		"http://localhost:3900": true, "http://127.0.0.1:3900": true, "http://[::1]:3900": true,
	} {
		env[EnvEndpoint] = ep
		if c := LoadConfig(envMap(env)); c.Ready() != ok || (ok && c.Secure) {
			t.Errorf("%s: ready %v, problems %q", ep, c.Ready(), c.Problems)
		}
	}
}
