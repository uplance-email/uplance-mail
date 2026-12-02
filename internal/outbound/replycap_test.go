package outbound

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

// endlessMX greets, answers EHLO, and then answers the command named by
// floodOn (or the greeting itself, floodOn == "") with an endless reply.
func endlessMX(t *testing.T, floodOn string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	flood := func(c net.Conn) {
		line := "250-" + strings.Repeat("x", 1000) + "\r\n"
		if floodOn == "" {
			line = "220-" + strings.Repeat("x", 1000) // one line without end
		}
		for {
			c.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, err := c.Write([]byte(line)); err != nil {
				return
			}
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if floodOn == "" {
					flood(c)
					return
				}
				c.Write([]byte("220 mx.remote.test\r\n"))
				r := bufio.NewReader(c)
				for {
					s, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if strings.HasPrefix(strings.ToUpper(s), floodOn) {
						flood(c)
						return
					}
					c.Write([]byte("250 ok\r\n"))
				}
			}()
		}
	}()
	return l.Addr().String()
}

// A remote server's reply is read up to maxReplyBytes per command, then the
// attempt fails (temporarily) instead of collecting it into memory.
func TestRemoteReplyCapped(t *testing.T) {
	h := setup(t, nil)
	for _, floodOn := range []string{"", "MAIL"} {
		addr := endlessMX(t, floodOn)
		n := netDeps{resolver: h.res, dialer: fakeDialer{addr}, allowPrivate: true}
		job := remoteJob{domain: "remote.test", mailFrom: "alice@example.test", rcpts: []string{"x@remote.test"}, size: 10}
		done := make(chan attemptResult, 1)
		go func() {
			ar, _ := h.q.attempt(context.Background(), n, job, "mx.remote.test", net.ParseIP("127.0.0.1"), false, true, nil)
			done <- ar
		}()
		select {
		case ar := <-done:
			o := ar.conn
			if len(ar.rcpts) > 0 {
				o = ar.rcpts[0]
			}
			if o.ok || o.perm {
				t.Fatalf("flood on %q: %+v", floodOn, o)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("flood on %q: attempt still reading", floodOn)
		}
	}
}

func TestReplyCapResetsOnWrite(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := b.Read(buf); err != nil {
				return
			}
		}
	}()
	c := &replyCap{Conn: a}
	c.n = maxReplyBytes
	if _, err := c.Read(make([]byte, 10)); err != errReplyTooLong {
		t.Fatalf("over budget: %v", err)
	}
	if _, err := c.Write([]byte("NOOP\r\n")); err != nil {
		t.Fatal(err)
	}
	if c.n != 0 {
		t.Fatalf("budget not reset: %d", c.n)
	}
}
