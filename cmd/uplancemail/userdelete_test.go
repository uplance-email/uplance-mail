package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"uplancemail/internal/store"
)

// user delete needs -yes, removes a normal account with its addresses, and
// refuses the owner; audited as "cli".
func TestUserDelete(t *testing.T) {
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
	cmd(0, "user", "add", "root@example.test", "-password", "quiet river lantern 7", "-admin")
	cmd(0, "user", "role", "root@example.test", "owner")
	cmd(0, "user", "add", "bob@example.test", "-password", "fluffy cloud ladder 42")
	cmd(0, "alias", "add", "team@example.test", "bob@example.test")

	if out := cmd(2, "user", "delete", "bob@example.test"); !strings.Contains(out, "bob@example.test") || !strings.Contains(out, "-yes") {
		t.Fatalf("dry run: %s", out)
	}
	if !strings.Contains(cmd(0, "user", "list"), "bob@example.test") {
		t.Fatal("bob deleted without -yes")
	}
	cmd(1, "user", "delete", "root@example.test", "-yes")
	cmd(1, "user", "delete", "nobody@example.test", "-yes")
	cmd(2, "user", "delete")
	if out := cmd(0, "user", "delete", "bob@example.test", "-yes"); !strings.Contains(out, "Deleted") {
		t.Fatalf("delete: %s", out)
	}
	if out := cmd(0, "user", "list"); strings.Contains(out, "bob@example.test") || !strings.Contains(out, "root@example.test") {
		t.Fatalf("user list after delete: %s", out)
	}

	ctx := context.Background()
	st, err := store.Open(ctx, store.Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.UserByEmail(ctx, "bob@example.test"); err == nil {
		t.Error("bob still resolves")
	}
	addrs, err := st.ListAddresses(ctx, store.AddressFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if a.Email() == "bob@example.test" {
			t.Errorf("address of bob left: %s", a.Email())
		}
	}
	log, _ := st.ListAudit(ctx, 0, 50)
	found := false
	for _, e := range log {
		if e.Action == "admin.user.delete" && e.Actor == "cli" && e.Target == "bob@example.test" {
			found = true
		}
	}
	if !found {
		t.Error("no admin.user.delete audit entry from cli")
	}
}
