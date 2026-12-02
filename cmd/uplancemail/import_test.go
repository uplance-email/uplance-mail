package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"uplancemail/internal/importer/postetest"
)

func TestImportPosteCLI(t *testing.T) {
	src, dir := t.TempDir(), t.TempDir()
	postetest.Build(t, src)
	getenv := func(k string) string {
		if k == "UPLANCEMAIL_DATA_DIR" {
			return dir
		}
		return ""
	}
	cmd := func(wantCode int, args ...string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := run(context.Background(), args, strings.NewReader(""), &out, &errOut, getenv); code != wantCode {
			t.Fatalf("uplancemail %s: exit %d, want %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), code, wantCode, &out, &errOut)
		}
		return out.String()
	}
	if out := cmd(0, "import", "poste-inspect", "-source", src); !strings.Contains(out, "Account table \"users\"") {
		t.Fatalf("inspect: %s", out)
	}
	cmd(2, "import", "poste")
	cmd(2, "import", "frobnicate", "-source", src)
	if out := cmd(0, "import", "poste", "-source", src, "-dry-run"); !strings.Contains(out, "DRY RUN") || !strings.Contains(out, "10 to import") {
		t.Fatalf("dry run: %s", out)
	}
	if out := cmd(0, "import", "poste", "-source", src, "-domains", "uplance.cloud"); !strings.Contains(out, "9 imported") {
		t.Fatalf("import: %s", out)
	}
	if out := cmd(0, "import", "poste", "-source", src); !strings.Contains(out, "1 imported") || !strings.Contains(out, "9 already imported") {
		t.Fatalf("second run: %s", out)
	}
	if out := cmd(0, "user", "list"); !strings.Contains(out, "noreply@casacloner.com") {
		t.Fatalf("user list: %s", out)
	}
}
