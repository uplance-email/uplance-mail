package webmail

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/httpapi"
)

func TestInflight(t *testing.T) {
	l := newInflight(2, 3)
	r1, err1 := l.acquire(1)
	r2, err2 := l.acquire(1)
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	if _, err := l.acquire(1); !errors.Is(err, errBusy) {
		t.Fatalf("third for user 1: %v", err)
	}
	r3, err := l.acquire(2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.acquire(3); !errors.Is(err, errBusy) {
		t.Fatalf("over the global limit: %v", err)
	}
	r1()
	r1() // idempotent
	if _, err := l.acquire(3); err != nil {
		t.Fatalf("after release: %v", err)
	}
	r2()
	r3()
	if e := errBusy; e.Status != http.StatusTooManyRequests {
		t.Fatalf("busy status %d", e.Status)
	}
}

func TestRateWindow(t *testing.T) {
	rw := newRateWindow(2, time.Hour)
	now := time.Now()
	for i := 1; i <= 2; i++ {
		if rw.allow("a", now) != 0 {
			t.Fatalf("event %d refused, want it allowed", i)
		}
	}
	if rw.allow("a", now) == 0 {
		t.Fatal("third allowed")
	}
	if rw.allow("b", now) != 0 {
		t.Fatal("other key limited")
	}
	if rw.allow("a", now.Add(time.Hour)) != 0 {
		t.Fatal("not reset after the window")
	}
}

// prepare streams the composed message into the store instead of buffering
// it, and reports the writer's error (size limit, missing attachment).
func TestPrepareStreams(t *testing.T) {
	env := apptest.Start(t)
	h := newHandlers(env.App)
	ctx := context.Background()
	limit := h.cfg.MaxMessageBytes

	body := "Subject: s\r\n\r\n" + strings.Repeat("x", 1<<20) + "\r\n"
	msg := &built{write: func(w io.Writer) error {
		// Writes in small pieces: the pipe hands them to the store one by one.
		for s := body; s != ""; {
			n := min(len(s), 32<<10)
			if _, err := io.WriteString(w, s[:n]); err != nil {
				return err
			}
			s = s[n:]
		}
		return nil
	}}
	prep, err := h.prepare(ctx, msg, []byte("Bcc: x@y.test\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if prep.Size != int64(len(body))+15 || prep.Meta.Subject != "s" {
		t.Fatalf("prepared %d %q", prep.Size, prep.Meta.Subject)
	}
	prep.Close()

	huge := &built{write: func(w io.Writer) error {
		chunk := strings.Repeat("y", 1<<20)
		for i := int64(0); i <= limit>>20+1; i++ {
			if _, err := io.WriteString(w, chunk); err != nil {
				return err
			}
		}
		return nil
	}}
	var apiErr *httpapi.Error
	if _, err := h.prepare(ctx, huge, nil); !errors.As(err, &apiErr) || apiErr.Status != http.StatusRequestEntityTooLarge {
		t.Fatalf("too large: %v", err)
	}

	gone := &built{write: func(w io.Writer) error {
		io.WriteString(w, "Subject: x\r\n\r\n")
		return httpapi.ErrNotFound
	}}
	if _, err := h.prepare(ctx, gone, nil); !errors.Is(err, httpapi.ErrNotFound) {
		t.Fatalf("writer error: %v", err)
	}
}

func TestByteBudget(t *testing.T) {
	b := newByteBudget(10, time.Minute)
	now := time.Now()
	r1, ok := b.reserve(6, now)
	if !ok {
		t.Fatal("first reservation refused")
	}
	if _, ok := b.reserve(5, now); ok {
		t.Fatal("over budget accepted")
	}
	r2, ok := b.reserve(4, now)
	if !ok {
		t.Fatal("exact fit refused")
	}
	r1()
	r1() // twice gives back once
	if n := b.inUse(); n != 4 {
		t.Fatalf("in use %d", n)
	}
	r2()
	// A reservation never released lapses after the ttl.
	if _, ok := b.reserve(10, now); !ok {
		t.Fatal("full reservation refused")
	}
	if _, ok := b.reserve(1, now.Add(30*time.Second)); ok {
		t.Fatal("budget not held")
	}
	if _, ok := b.reserve(10, now.Add(time.Minute)); !ok {
		t.Fatal("lapsed reservation still counted")
	}
}

func TestTrainRawRelease(t *testing.T) {
	b := newByteBudget(10, time.Minute)
	rel, _ := b.reserve(7, time.Now())
	tr := &TrainRaw{raw: make([]byte, 7), release: rel}
	tr.Release()
	tr.Release()
	if n := b.inUse(); n != 0 {
		t.Fatalf("in use %d", n)
	}
	(&TrainRaw{}).Release() // no budget: nothing to do
}
