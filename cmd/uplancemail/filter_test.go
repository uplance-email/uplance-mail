package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// filter add/list/rm work on a user's filters through the store's own
// validation; a filter without a condition or action is refused.
func TestFilterCLI(t *testing.T) {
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
	cmd(0, "domain", "add", "example.test")
	cmd(0, "user", "add", "ann@example.test", "-password", "fluffy cloud ladder 42")
	out := cmd(0, "filter", "add", "ann@example.test", "-name", "Team", "-to", "a@x.test, b@x.test",
		"-move", "Team/Inbox", "-flag", "-stop")
	if !strings.Contains(out, "Created filter 1") {
		t.Fatalf("add: %s", out)
	}
	cmd(0, "filter", "add", "ann@example.test", "-name", "Both", "-from", "boss@x.test", "-subject", "urgent", "-all", "-mark-read")
	list := cmd(0, "filter", "list", "ann@example.test")
	for _, want := range []string{"Team", `to contains "a@x.test"`, `to contains "b@x.test"`, "move Team/Inbox", "flag", "any", "Both", "all", "mark_read"} {
		if !strings.Contains(list, want) {
			t.Fatalf("list lacks %q:\n%s", want, list)
		}
	}
	cmd(1, "filter", "add", "ann@example.test", "-name", "NoAction", "-to", "a@x.test")
	cmd(1, "filter", "add", "ann@example.test", "-name", "NoCond", "-flag")
	cmd(1, "filter", "add", "ann@example.test", "-to", "a@x.test", "-flag")
	cmd(1, "filter", "add", "nobody@example.test", "-name", "X", "-to", "a@x.test", "-flag")
	cmd(1, "filter", "list", "nobody@example.test")
	cmd(1, "filter", "rm", "ann@example.test", "99")
	cmd(0, "filter", "rm", "ann@example.test", "1")
	if list := cmd(0, "filter", "list", "ann@example.test"); strings.Contains(list, "Team") || !strings.Contains(list, "Both") {
		t.Fatalf("after rm:\n%s", list)
	}
}
