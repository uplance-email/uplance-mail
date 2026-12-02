package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"uplancemail/internal/backup"
)

func TestBackupCLI(t *testing.T) {
	dir := t.TempDir()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	idFile := filepath.Join(t.TempDir(), "backup.key")
	if err := os.WriteFile(idFile, []byte(id.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{"UPLANCEMAIL_DATA_DIR": dir}
	getenv := func(k string) string { return vars[k] }
	cmd := func(wantCode int, stdin string, args ...string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := run(context.Background(), args, strings.NewReader(stdin), &out, &errOut, getenv); code != wantCode {
			t.Fatalf("uplancemail %s: exit %d, want %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), code, wantCode, &out, &errOut)
		}
		return out.String() + errOut.String()
	}

	// Not configured: refuses, naming the variables.
	if out := cmd(1, "", "backup", "run"); !strings.Contains(out, backup.EnvBucket) {
		t.Fatalf("run unconfigured: %s", out)
	}

	b := backup.NewMemBucket()
	t.Cleanup(backup.UseBucketForTests(b))
	for k, v := range map[string]string{
		backup.EnvEndpoint: "https://vault.example.test", backup.EnvBucket: "b", backup.EnvAccessKey: "a",
		backup.EnvSecretKey: "s", backup.EnvRecipients: id.Recipient().String(),
	} {
		vars[k] = v
	}
	cmd(0, "", "domain", "add", "example.test", "-no-dkim")
	cmd(0, "", "user", "add", "alice@example.test", "-password", "fluffy cloud ladder 42")
	runOut := cmd(0, "", "backup", "run")
	_, sum, _ := strings.Cut(runOut, "Archive sha256: ")
	if sum, _, _ = strings.Cut(sum, "\n"); !strings.Contains(runOut, "Uploaded uplance-mail/") || len(sum) != 64 {
		t.Fatalf("run: %s", runOut)
	}
	out := cmd(0, "", "backup", "list")
	if !strings.Contains(out, ".tar.gz.age") || !strings.Contains(out, "yes") {
		t.Fatalf("list: %s", out)
	}
	key := strings.Fields(strings.Split(out, "\n")[1])[0]

	// From the bucket (name without prefix works too), with the identity file.
	to := filepath.Join(t.TempDir(), "restored")
	if out := cmd(0, "", "backup", "restore", "-from", strings.TrimPrefix(key, "uplance-mail/"), "-to", to, "-identity", idFile); !strings.Contains(out, "Verified") ||
		!strings.Contains(out, "origin NOT checked") || !strings.Contains(out, sum) {
		t.Fatalf("restore: %s", out)
	}
	// With the sha256 the server recorded the origin is checked; another fails
	// and the directory stays marked incomplete.
	if out := cmd(0, "", "backup", "restore", "-from", key, "-to", filepath.Join(t.TempDir(), "h1"), "-identity", idFile, "-sha256", sum); !strings.Contains(out, "Verified. ") ||
		strings.Contains(out, "origin NOT") {
		t.Fatalf("restore -sha256: %s", out)
	}
	bad := filepath.Join(t.TempDir(), "h2")
	cmd(1, "", "backup", "restore", "-from", key, "-to", bad, "-identity", idFile, "-sha256", strings.Repeat("ab", 32))
	if _, err := os.Stat(filepath.Join(bad, backup.IncompleteMarker)); err != nil {
		t.Fatalf("no marker after a failed restore: %v", err)
	}
	cmd(2, "", "backup", "restore", "-from", key, "-to", filepath.Join(t.TempDir(), "h3"), "-identity", idFile, "-sha256", "xyz")
	// A passphrase on the command line (visible in ps) is refused.
	cmd(2, "", "backup", "restore", "-from", key, "-to", filepath.Join(t.TempDir(), "h4"), "-passphrase", "correct horse battery staple")
	if _, err := os.Stat(filepath.Join(to, "uplancemail.db")); err != nil {
		t.Fatal(err)
	}
	// From a local file; the target must be empty; a wrong key fails.
	rc, _ := b.Get(context.Background(), key)
	local := filepath.Join(t.TempDir(), "a.tar.gz.age")
	var buf bytes.Buffer
	buf.ReadFrom(rc)
	os.WriteFile(local, buf.Bytes(), 0o600)
	cmd(1, "", "backup", "restore", "-from", local, "-to", to, "-identity", idFile)
	cmd(0, "", "backup", "restore", "-from", local, "-to", filepath.Join(t.TempDir(), "x"), "-identity", idFile)
	cmd(1, "", "backup", "restore", "-from", local, "-to", filepath.Join(t.TempDir(), "y"), "-passphrase", "-")
	cmd(2, "", "backup", "restore", "-from", local)

	// The identity piped through stdin (never written to disk), as age-keygen
	// writes it (with comments), from the bucket and from a file.
	keyFile, _ := os.ReadFile(idFile)
	piped := "# created: 2026-11-25T00:00:00Z\n# public key: " + id.Recipient().String() + "\n" + string(keyFile)
	if out := cmd(0, piped, "backup", "restore", "-from", key, "-to", filepath.Join(t.TempDir(), "s1"), "-identity", "-"); !strings.Contains(out, "Verified") {
		t.Fatalf("restore with -identity -: %s", out)
	}
	cmd(0, piped, "backup", "restore", "-from", local, "-to", filepath.Join(t.TempDir(), "s2"), "-identity", "-")
	// Piped from Windows (cmd / PowerShell): CRLF line ends and a BOM.
	windows := string([]byte{0xef, 0xbb, 0xbf}) + strings.ReplaceAll(piped, "\n", "\r\n")
	cmd(0, windows, "backup", "restore", "-from", local, "-to", filepath.Join(t.TempDir(), "s7"), "-identity", "-")
	// Empty stdin, a wrong key and both flags reading stdin fail.
	if out := cmd(1, "", "backup", "restore", "-from", local, "-to", filepath.Join(t.TempDir(), "s3"), "-identity", "-"); !strings.Contains(out, "no identity on stdin") {
		t.Errorf("empty stdin: %s", out)
	}
	other, _ := age.GenerateX25519Identity()
	cmd(1, other.String()+"\n", "backup", "restore", "-from", local, "-to", filepath.Join(t.TempDir(), "s4"), "-identity", "-")
	cmd(1, "not a key\n", "backup", "restore", "-from", local, "-to", filepath.Join(t.TempDir(), "s5"), "-identity", "-")
	cmd(2, piped, "backup", "restore", "-from", local, "-to", filepath.Join(t.TempDir(), "s6"), "-identity", "-", "-passphrase", "-")
}
