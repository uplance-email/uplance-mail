package smtpin_test

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-smtp"

	"uplancemail/internal/apptest"
	"uplancemail/internal/config"
	"uplancemail/internal/smtpin"
)

func smtpCode(err error) int {
	var se *smtp.SMTPError
	if errors.As(err, &se) {
		return se.Code
	}
	return 0
}

// sized returns a message of exactly n bytes (CRLF lines, no line over 80).
func sized(t *testing.T, n int) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("From: r@remote.test\r\nTo: alice@example.test\r\nSubject: size\r\n\r\n")
	for n-b.Len() > 80 {
		b.WriteString(strings.Repeat("x", 78) + "\r\n")
	}
	if rest := n - b.Len(); rest >= 2 {
		b.WriteString(strings.Repeat("y", rest-2) + "\r\n")
	}
	if b.Len() != n {
		t.Fatalf("built %d bytes, want %d", b.Len(), n)
	}
	return b.String()
}

// The size limit is "at most": a message of exactly the limit is taken
// (and stored, with the trace fields added on top), one byte more is not.
func TestSizeLimitInclusive(t *testing.T) {
	const limit = 64 << 10
	env := apptest.Start(t, apptest.WithConfig(func(cfg *config.Config) { cfg.MaxMessageBytes = limit }))
	env.Domain("example.test")
	env.User("alice@example.test", "correct horse battery")
	to := []string{"alice@example.test"}
	for _, c := range []struct {
		n    int
		code int
	}{{limit - 1, 0}, {limit, 0}, {limit + 1, 552}, {limit + 4096, 552}} {
		err := env.SMTPSend("r@remote.test", to, sized(t, c.n))
		if got := smtpCode(err); got != c.code || (c.code == 0 && err != nil) {
			t.Errorf("%d bytes: %v (code %d), want code %d", c.n, err, got, c.code)
		}
	}
}

// A line over 2000 characters is refused permanently (5xx), not with a
// temporary 451 that makes senders retry for days.
func TestOverlongLinePermanent(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	env.User("alice@example.test", "correct horse battery")
	msg := "From: r@remote.test\r\nTo: alice@example.test\r\nSubject: " + strings.Repeat("s", 2500) + "\r\n\r\nbody\r\n"
	err := env.SMTPSend("r@remote.test", []string{"alice@example.test"}, msg)
	if code := smtpCode(err); code < 500 || code > 599 {
		t.Fatalf("over-long header line: %v (code %d), want a permanent 5xx", err, code)
	}
}

// Shutdown before (or while) Serve registers its listener must not leave
// Serve blocked in Accept.
func TestShutdownBeforeServe(t *testing.T) {
	for i := range 200 {
		srv := smtpin.New(nil, nil, nil, smtpin.Options{Hostname: "mx.test"})
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		start := make(chan struct{})
		go func() {
			if i%2 == 0 {
				<-start // Shutdown first
			}
			done <- srv.Serve(l)
		}()
		if i%2 == 1 {
			time.Sleep(time.Duration(i%7) * 100 * time.Microsecond)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		srv.Shutdown(ctx)
		cancel()
		close(start)
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("round %d: Serve: %v", i, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("round %d: Serve still blocked after Shutdown", i)
		}
		l.Close()
	}
}
