package importer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mkMaildir(t *testing.T, p string) {
	t.Helper()
	for _, sub := range []string{"cur", "new", "tmp"} {
		if err := os.MkdirAll(filepath.Join(p, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

// L10: paths from the source database ("../") and symlinks in the source
// do not lead the import outside -source.
func TestSourceConfinement(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "src")
	outside := filepath.Join(parent, "outside")
	mkMaildir(t, filepath.Join(outside, "Maildir"))
	mkMaildir(t, filepath.Join(dir, "domains", "example.test", "bob", "Maildir"))
	src := &Source{Dir: dir}

	for _, a := range []Account{
		{Domain: "example.test", Local: "x", Home: "/data/domains/../../outside"},
		{Domain: "example.test", Local: "x", Home: "/data/../outside"},
		{Domain: "..", Local: "../outside"},
	} {
		if root, err := src.MaildirRoot(a); err == nil {
			t.Errorf("%+v: escaped to %s", a, root)
		}
	}
	if root, err := src.MaildirRoot(Account{Domain: "example.test", Local: "bob"}); err != nil ||
		root != filepath.Join(dir, "domains", "example.test", "bob", "Maildir") {
		t.Fatalf("normal account: %q %v", root, err)
	}

	// DKIM: no "../" domain, no oversized key (not even read whole).
	write := func(p, s string) {
		t.Helper()
		os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	key := "-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n"
	write(filepath.Join(parent, "domains", "evil", "private"), key)
	if k, _, _ := findDKIMFile(dir, "../../domains/evil"); k != "" {
		t.Error("DKIM key read outside the source")
	}
	write(filepath.Join(dir, "domains", "big.test", "private"), key+strings.Repeat("x", maxKeyFile))
	if k, _, _ := findDKIMFile(dir, "big.test"); k != "" {
		t.Error("oversized DKIM key accepted")
	}
	write(filepath.Join(dir, "domains", "ok.test", "private"), key)
	if k, _, _ := findDKIMFile(dir, "ok.test"); k != key {
		t.Error("DKIM key not found")
	}

	// Symlinks: a folder, a home and a key pointing outside are ignored.
	bob := filepath.Join(dir, "domains", "example.test", "bob", "Maildir")
	if err := os.Symlink(filepath.Join(outside, "Maildir"), filepath.Join(bob, ".Evil")); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	folders, err := ListFolders(bob)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range folders {
		if f.Raw == ".Evil" {
			t.Error("symlinked folder listed")
		}
	}
	if err := os.Symlink(outside, filepath.Join(dir, "domains", "example.test", "eve")); err != nil {
		t.Fatal(err)
	}
	if root, err := src.MaildirRoot(Account{Domain: "example.test", Local: "eve"}); err == nil {
		t.Errorf("symlinked home escaped to %s", root)
	}
	os.MkdirAll(filepath.Join(dir, "domains", "link.test"), 0o700)
	if err := os.Symlink(filepath.Join(parent, "domains", "evil", "private"), filepath.Join(dir, "domains", "link.test", "private")); err != nil {
		t.Fatal(err)
	}
	if k, _, _ := findDKIMFile(dir, "link.test"); k != "" {
		t.Error("DKIM key read through a symlink")
	}
}
