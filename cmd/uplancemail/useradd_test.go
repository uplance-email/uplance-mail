package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"uplancemail/internal/store"
)

// user add makes no sign-in v1 account unless a hash is imported
// (docs/E2EE.md, "Account creation"): a setup link by default, a first
// password someone else set with -password.
func TestUserAddModes(t *testing.T) {
	dir := t.TempDir()
	getenv := func(k string) string {
		switch k {
		case "UPLANCEMAIL_DATA_DIR":
			return dir
		case "UPLANCEMAIL_PUBLIC_URL":
			return "https://mail.example.test"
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
	out := cmd(0, "user", "add", "link@example.test")
	if !strings.Contains(out, "https://mail.example.test/setup#") {
		t.Fatalf("setup link: %s", out)
	}
	cmd(0, "user", "add", "given@example.test", "-password", "fluffy cloud ladder 42")
	// A refused password makes no account.
	cmd(1, "user", "add", "weak@example.test", "-password", "short")
	legacy := "$6$rounds=5000$saltsaltsaltsalt$" + strings.Repeat("x", 86)
	cmd(0, "user", "add", "old@example.test", "-password-hash", legacy)

	ctx := context.Background()
	st, err := store.Open(ctx, store.Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	link, _ := st.UserByEmail(ctx, "link@example.test")
	if link == nil || !link.SetupPending() || link.AuthVersion != 2 || len(link.AuthSalt) < 16 {
		t.Fatalf("link account: %+v", link)
	}
	var n int
	if err := st.Reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM accounts_tokens WHERE user_id = ? AND kind = 'setup'`, link.ID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("setup tokens: %d %v", n, err)
	}
	given, _ := st.UserByEmail(ctx, "given@example.test")
	if given == nil || given.AuthVersion != 2 || given.PasswordHash != "" || len(given.AuthVerifier) != 32 || !given.PasswordChangeRequired() {
		t.Fatalf("password account: %+v", given)
	}
	var marked int
	st.Reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM user_settings WHERE user_id = ? AND key = 'keys.resetByOther'`, given.ID).Scan(&marked)
	if marked != 1 {
		t.Fatal("first password not marked by_other")
	}
	if u, _ := st.UserByEmail(ctx, "weak@example.test"); u != nil {
		t.Fatal("account made with a refused password")
	}
	if old, _ := st.UserByEmail(ctx, "old@example.test"); old == nil || old.AuthVersion != 1 || old.PasswordHash != legacy {
		t.Fatalf("imported hash: %+v", old)
	}
}
