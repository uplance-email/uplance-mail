package outbound

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"
)

// A shutdown before (or while) serve registers its listener must not leave
// serve blocked in Accept.
func TestSubmissionShutdownBeforeServe(t *testing.T) {
	q := &Queue{opts: Options{Hostname: "mail.test", SubmissionGreetingTimeout: time.Second}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for i := range 200 {
		srv := newSubmissionServer(q, nil, nil, nil, nil, 1<<20, log)
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		start := make(chan struct{})
		go func() {
			if i%2 == 0 {
				<-start // shutdown first
			}
			done <- srv.serve(l)
		}()
		if i%2 == 1 {
			time.Sleep(time.Duration(i%7) * 100 * time.Microsecond)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		srv.shutdown(ctx)
		cancel()
		close(start)
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("round %d: serve: %v", i, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("round %d: serve still blocked after shutdown", i)
		}
		l.Close()
	}
}

// EHLO alone does not lift the greeting deadline: a client that does not
// log in within it is dropped, however chatty it is.
func TestSubmissionGreetingUntilAuth(t *testing.T) {
	q := &Queue{opts: Options{Hostname: "mail.test", SubmissionGreetingTimeout: 300 * time.Millisecond,
		SubmissionMaxConnPerIP: 5, SubmissionMaxConn: 10}}
	srv := newSubmissionServer(q, nil, nil, nil, nil, 1<<20, slog.New(slog.DiscardHandler))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.serve(l)
	t.Cleanup(func() { srv.shutdown(context.Background()) })

	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := bufio.NewReader(c)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if line, err := r.ReadString('\n'); err != nil || !strings.HasPrefix(line, "220") {
		t.Fatalf("banner: %q %v", line, err)
	}
	fmt.Fprintf(c, "EHLO client.test\r\n")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(line, "250 ") {
			break
		}
	}
	start := time.Now()
	for {
		if _, err := r.ReadString('\n'); err != nil {
			break // dropped
		}
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("client without login kept for %s after EHLO", d)
	}
}
