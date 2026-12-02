package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"uplancemail/internal/booking"
	"uplancemail/internal/crypt"
	"uplancemail/internal/keyring"
	"uplancemail/internal/store"
)

// booking page add goes through the owner's checks (reserved slug, plan
// limit) and is audited as "cli"; list shows the pages of one or all
// accounts.
func TestBookingPage(t *testing.T) {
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
	cmd(0, "user", "add", "sales@example.test", "-password", "fluffy cloud ladder 42")
	cmd(0, "user", "add", "bob@example.test", "-password", "quiet river lantern 7")
	// A page needs the account's key, made at the first sign-in.
	if out := cmd(1, "booking", "page", "add", "sales@example.test", "-slug", "beratung", "-title", "X"); !strings.Contains(out, "no_key") {
		t.Fatalf("no key: %s", out)
	}
	func() {
		ctx := context.Background()
		st, err := store.Open(ctx, store.Options{Dir: dir})
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		ks := keyring.New(st, nil)
		ks.SetKDF(crypt.KDF{Alg: "argon2id", Time: 1, MemoryKiB: 8 * 1024, Threads: 1})
		for email, pw := range map[string]string{"sales@example.test": "fluffy cloud ladder 42", "bob@example.test": "quiet river lantern 7"} {
			u, _ := st.UserByEmail(ctx, email)
			if _, err := ks.Login(ctx, u, pw); err != nil {
				t.Fatal(err)
			}
		}
	}()

	out := cmd(0, "booking", "page", "add", "sales@example.test", "-slug", "Beratung", "-title", "Custom plan consultation",
		"-description", "Talk to us about a plan for your team.", "-hours", "mon-fri 10:00-12:00,14:00-17:00; sat 10:00-12:00",
		"-location", "Video call")
	if !strings.Contains(out, "/book/beratung") {
		t.Fatalf("page add: %s", out)
	}
	// Reserved word, bad slug, bad hours, unknown account: refused, nothing made.
	if out := cmd(1, "booking", "page", "add", "bob@example.test", "-slug", "admin", "-title", "X"); !strings.Contains(out, "slug: reserved") {
		t.Fatalf("reserved slug: %s", out)
	}
	cmd(1, "booking", "page", "add", "bob@example.test", "-slug", "a--b", "-title", "X")
	cmd(1, "booking", "page", "add", "bob@example.test", "-slug", "bob-call", "-title", "X", "-hours", "someday 10-12")
	cmd(1, "booking", "page", "add", "nobody@example.test", "-slug", "nobody-call", "-title", "X")
	// Another account cannot take a slug in use.
	if out := cmd(1, "booking", "page", "add", "bob@example.test", "-slug", "beratung", "-title", "X"); !strings.Contains(out, "slug_taken") {
		t.Fatalf("taken slug: %s", out)
	}
	cmd(2, "booking", "page", "add", "bob@example.test", "-slug", "bob-call")
	cmd(2, "booking", "page")
	// The plan's limit: one page for a tier without its own (booking.max_pages).
	if out := cmd(1, "booking", "page", "add", "sales@example.test", "-slug", "second-page", "-title", "Second"); !strings.Contains(out, "page_limit") {
		t.Fatalf("plan limit: %s", out)
	}
	cmd(0, "booking", "page", "add", "bob@example.test", "-slug", "bob-call", "-title", "Call with Bob", "-minutes", "60")

	if out := cmd(0, "booking", "page", "list", "sales@example.test"); !strings.Contains(out, "beratung") || strings.Contains(out, "bob-call") {
		t.Fatalf("list one: %s", out)
	}
	if out := cmd(0, "booking", "page", "list"); !strings.Contains(out, "beratung") || !strings.Contains(out, "bob-call") {
		t.Fatalf("list all: %s", out)
	}

	ctx := context.Background()
	st, err := store.Open(ctx, store.Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var slots, freebusy, buffer, notice, horizon, daily int
	if err := st.Reader().QueryRowContext(ctx, `SELECT json_array_length(availability), freebusy, buffer_before_min, min_notice_hours,
		horizon_days, max_per_day FROM booking_pages WHERE slug = 'beratung'`).Scan(&slots, &freebusy, &buffer, &notice, &horizon, &daily); err != nil {
		t.Fatal(err)
	}
	if slots != 11 || freebusy != 0 || buffer != 10 || notice != 24 || horizon != 30 || daily != 4 {
		t.Fatalf("stored page: windows %d freebusy %d buffer %d notice %d horizon %d daily %d", slots, freebusy, buffer, notice, horizon, daily)
	}
	var n int
	if err := st.Reader().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE actor = 'cli' AND action = 'booking.page.create'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("audit entries: %d, want 2", n)
	}
}

func TestParseHours(t *testing.T) {
	ws, err := parseHours("fri-mon 22:00-24:00")
	if err != nil || len(ws) != 4 || ws[0] != (booking.Window{Day: 5, Start: 1320, End: 1440}) || ws[3].Day != 1 {
		t.Fatalf("wrapping range: %v %v", ws, err)
	}
	for _, bad := range []string{"", "mon", "mon 9-17", "xyz 09:00-10:00", "mon 09:00-25:00", "mon 09:60-10:00"} {
		if _, err := parseHours(bad); err == nil {
			t.Errorf("parseHours(%q) accepted", bad)
		}
	}
}
