package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"uplancemail/internal/store"
)

func TestDocumentCLI(t *testing.T) {
	dir := t.TempDir()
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
		return out.String() + errOut.String()
	}
	file := filepath.Join(t.TempDir(), "doc.md")
	if err := os.WriteFile(file, []byte("\xef\xbb\xbf# Verpflichtung\r\n\r\nText mit Umlauten: äöü.\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd(0, "domain", "add", "example.test")
	cmd(0, "user", "add", "boss@example.test", "-password", "purple meadow engine 3")

	// No owner yet: nothing to save it under.
	cmd(1, "document", "add", "-title", "Verpflichtung", "-file", file, "-required")
	cmd(0, "user", "role", "boss@example.test", "owner")
	cmd(2, "document", "add", "-file", file)

	out := cmd(0, "document", "add", "-title", "Verpflichtung", "-file", file, "-required")
	if !strings.Contains(out, "verpflichtung v1") || !strings.Contains(out, "required before a team role") {
		t.Fatalf("add: %s", out)
	}
	// The text is stored without BOM and with LF line ends, so its hash is
	// the one the web shows for the same text.
	want := store.DocumentSHA256("# Verpflichtung\n\nText mit Umlauten: äöü.\n")
	if !strings.Contains(out, want) {
		t.Errorf("hash: %s, want %s", out, want)
	}
	if out := cmd(0, "document", "add", "-slug", "verpflichtung", "-title", "Verpflichtung (neu)", "-file", file, "-required"); !strings.Contains(out, "verpflichtung v2") {
		t.Errorf("next version: %s", out)
	}
	cmd(1, "document", "add", "-slug", "no-such-doc", "-title", "X", "-file", file)
	if out := cmd(0, "document", "list"); !strings.Contains(out, "Verpflichtung (neu)") || strings.Count(out, "verpflichtung") != 2 {
		t.Errorf("list: %s", out)
	}
}
