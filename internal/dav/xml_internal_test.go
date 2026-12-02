package dav

import (
	"errors"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"uplancemail/internal/store"
)

// Comments split an element's text into many pieces. They used to be
// joined by appending strings, which copies everything each time: a 1 MB
// body cost gigabytes of allocations and seconds of CPU.
func TestParseXMLManyTextPieces(t *testing.T) {
	const pieces = 120000
	body := `<d:propfind xmlns:d="DAV:"><d:prop><d:displayname>` + strings.Repeat("a<!---->", pieces) + `</d:displayname></d:prop></d:propfind>`
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	root, err := parseXML(strings.NewReader(body))
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if got := root.child(dav("prop")).child(dav("displayname")).Text; got != strings.Repeat("a", pieces) {
		t.Fatalf("text has %d bytes, want %d", len(got), pieces)
	}
	if n := after.TotalAlloc - before.TotalAlloc; n > 200<<20 {
		t.Fatalf("parsing a %d byte body allocated %d MiB", len(body), n>>20)
	}
}

func TestInFlight(t *testing.T) {
	f := &inFlight{max: 2, n: map[int64]int{}}
	for i := 1; i <= 2; i++ {
		if !f.enter(1) {
			t.Fatalf("user 1: request %d refused, want it let in", i)
		}
	}
	if f.enter(1) {
		t.Fatal("user 1: want the third request refused")
	}
	if !f.enter(2) {
		t.Fatal("user 2 is refused because of user 1")
	}
	f.leave(1)
	if !f.enter(1) {
		t.Fatal("user 1 stays refused after a request ended")
	}
	f.leave(1)
	f.leave(1)
	f.leave(2)
	if len(f.n) != 0 {
		t.Fatalf("counters left behind: %v", f.n)
	}
}

// A slot for a large answer is held until the client has read it: one user
// holds at most one, or a client reading slowly from a few connections
// kept every other user's large answers waiting (503).
func TestLargeAnswerSlotsPerUser(t *testing.T) {
	m := &module{big: make(chan struct{}, bigSlots), bigBy: &inFlight{max: 1, n: map[int64]int{}}}
	large := func(userID int64) *multistatus {
		q := &req{m: m, r: httptest.NewRequest("PROPFIND", "/dav/", nil), u: &store.User{ID: userID}}
		ms := q.multistatus()
		ms.b.WriteString(strings.Repeat("x", bigMultistatus))
		return ms
	}
	first := large(1)
	if err := first.room(); err != nil || !first.held {
		t.Fatalf("first large answer: %v", err)
	}
	second := large(1)
	if err := second.room(); !errors.Is(err, errBusy) {
		t.Fatalf("second large answer of the same user: %v", err)
	}
	other := large(2)
	if err := other.room(); err != nil {
		t.Fatalf("another user's large answer: %v", err)
	}
	first.done()
	if err := second.room(); err != nil {
		t.Fatalf("after the first was served: %v", err)
	}
	second.done()
	other.done()
	if len(m.big) != 0 || len(m.bigBy.n) != 0 {
		t.Fatalf("slots left behind: %d %v", len(m.big), m.bigBy.n)
	}
}
