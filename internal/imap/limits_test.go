package imap_test

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/app"
	imappkg "uplancemail/internal/imap"
	"uplancemail/internal/store"
)

// Resource limits of one IMAP session (security review: H1, H3, M1-M3, M5,
// L1).

func TestFetchSectionLimit(t *testing.T) {
	f := setup(t)
	f.deliver("INBOX", "one", "body")
	rc := f.raw(true)
	rc.ok("SELECT INBOX")
	items := strings.TrimSpace(strings.Repeat("BODY.PEEK[TEXT] ", 64))
	if _, status := rc.cmd("FETCH 1 (%s)", items); !strings.HasPrefix(status, "OK") {
		t.Errorf("64 sections: %s", status)
	}
	if _, status := rc.cmd("FETCH 1 (%s BODY.PEEK[HEADER])", items); !strings.HasPrefix(status, "BAD") {
		t.Errorf("65 sections: %s, want BAD", status)
	}
}

func TestSearchTextKeyLimit(t *testing.T) {
	f := setup(t)
	f.deliver("INBOX", "one", "body")
	rc := f.raw(true)
	rc.ok("SELECT INBOX")
	keys := func(n int) string {
		var sb strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&sb, " TEXT w%d", i)
		}
		return sb.String()
	}
	if _, status := rc.cmd("SEARCH NOT DELETED%s", keys(1)); !strings.HasPrefix(status, "OK") {
		t.Errorf("one TEXT key: %s", status)
	}
	// Every key is evaluated for the message: the first fails, but AND
	// still stops there, so OR forces them all.
	or := "TEXT w0"
	for i := 1; i <= 16; i++ {
		or = fmt.Sprintf("OR TEXT w%d (%s)", i, or)
	}
	if _, status := rc.cmd("SEARCH %s", or); !strings.HasPrefix(status, "BAD [LIMIT]") {
		t.Errorf("17 TEXT keys: %s, want BAD [LIMIT]", status)
	}
}

func TestKeywordLimit(t *testing.T) {
	f := setup(t)
	f.deliver("INBOX", "one", "body")
	rc := f.raw(true)
	rc.ok("SELECT INBOX")
	kw := func(from, to int) string {
		var l []string
		for i := from; i < to; i++ {
			l = append(l, fmt.Sprintf("k%d", i))
		}
		return strings.Join(l, " ")
	}
	rc.ok("STORE 1 +FLAGS.SILENT (%s)", kw(0, store.MaxKeywords))
	if _, status := rc.cmd("STORE 1 +FLAGS.SILENT (extra)"); !strings.HasPrefix(status, "NO") {
		t.Errorf("keyword %d: %s, want NO", store.MaxKeywords+1, status)
	}
	if _, status := rc.cmd("STORE 1 FLAGS.SILENT (%s)", kw(0, store.MaxKeywords+1)); strings.HasPrefix(status, "OK") {
		t.Errorf("replacing with %d keywords: %s", store.MaxKeywords+1, status)
	}
}

func TestModSeqOutOfRange(t *testing.T) {
	f := setup(t)
	f.deliver("INBOX", "one", "body")
	rc := f.raw(true)
	rc.ok("SELECT INBOX")
	for _, cmd := range []string{
		"FETCH 1 (FLAGS) (CHANGEDSINCE 9223372036854775808)",
		"STORE 1 (UNCHANGEDSINCE 18446744073709551615) +FLAGS (\\Seen)",
		"SEARCH MODSEQ 9223372036854775808",
	} {
		if _, status := rc.cmd("%s", cmd); !strings.HasPrefix(status, "BAD") {
			t.Errorf("%s: %s, want BAD", cmd, status)
		}
	}
}

// Batched loading answers like loading everything at once.
func TestBatchedLoading(t *testing.T) {
	defer imappkg.SetLoadBatch(2)()
	f := setup(t)
	for i := 1; i <= 5; i++ {
		f.deliver("INBOX", fmt.Sprintf("msg %d", i), "body")
	}
	h := f.highestModSeq("INBOX")
	rc := f.raw(true)
	rc.ok("SELECT INBOX")
	if got := rc.ok("FETCH 1:* (UID)"); len(got) != 5 {
		t.Errorf("FETCH 1:*: %q", got)
	}
	rc.expect("SEARCH SUBJECT msg", "* SEARCH 1 2 3 4 5", "OK SEARCH completed")
	rc.ok("STORE 1:5 +FLAGS.SILENT (\\Flagged)")
	if got := rc.ok("UID FETCH 1:* (FLAGS) (CHANGEDSINCE %d)", h); strings.Count(strings.Join(got, "|"), " FETCH ") != 5 {
		t.Errorf("CHANGEDSINCE: %q", got)
	}
}

// Before login, commands that need it are refused without reading their
// literals, and a connection that never logs in is closed.
func TestPreAuthLimits(t *testing.T) {
	defer imappkg.SetPreAuthTimeout(time.Second)()
	f := setup(t)
	rc := f.raw(false)
	rc.send("a1 SEARCH TEXT {3+}\r\nabc")
	if line := rc.line(); !strings.HasPrefix(line, "a1 BAD") {
		t.Errorf("pre-auth SEARCH: %q", line)
	}
	rc.send("a2 APPEND INBOX {100}")
	if line := rc.line(); !strings.HasPrefix(line, "a2 BAD") {
		t.Errorf("pre-auth APPEND: %q (no continuation expected)", line)
	}

	// The deadline holds although every command renews the read timeout.
	c, err := tls.Dial("tcp", f.env.App.Addr(app.ListenIMAPS), f.env.TLSClientConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	for time.Since(start) < 5*time.Second {
		if _, err := fmt.Fprintf(c, "a NOOP\r\n"); err != nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	// Closed by the server (EOF or reset), not ended by our own deadline.
	if _, err := io.Copy(io.Discard, c); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("read: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("unauthenticated connection open for %v", d)
	}

	// Logging in lifts the deadline.
	rc = f.raw(true)
	time.Sleep(1500 * time.Millisecond)
	rc.ok("NOOP")
}
