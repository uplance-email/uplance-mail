package netlimit

import (
	"bufio"
	"crypto/tls"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestClientKey(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.9:25":              "203.0.113.9",
		"[::ffff:203.0.113.9]:25":     "203.0.113.9",
		"[2001:db8:1:2:3:4:5:6]:993":  "2001:db8:1:2::",
		"[2001:db8:1:2:ffff::1]:1234": "2001:db8:1:2::",
	} {
		addr, _ := net.ResolveTCPAddr("tcp", in)
		if got := ClientKey(addr); got != want {
			t.Errorf("ClientKey(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestLimiter(t *testing.T) {
	l := New(2, 3, "")
	for _, k := range []string{"a", "a", "b"} {
		if !l.Acquire(k) {
			t.Fatalf("acquire %s refused", k)
		}
	}
	if l.Acquire("a") {
		t.Fatal("per-client cap not enforced")
	}
	if l.Acquire("c") {
		t.Fatal("total cap not enforced")
	}
	l.Release("a")
	if !l.Acquire("c") {
		t.Fatal("release did not free a slot")
	}
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func TestListenerRefusesOverCap(t *testing.T) {
	l := New(1, 10, "421 busy\r\n")
	ln := l.Wrap(listen(t))
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	first, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	srv := <-accepted
	second, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	second.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, _ := bufio.NewReader(second).ReadString('\n')
	if !strings.HasPrefix(line, "421") {
		t.Fatalf("second connection got %q", line)
	}
	srv.Close() // frees the slot
	third, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer third.Close()
	select {
	case c := <-accepted:
		c.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("slot not released after close")
	}
}

func TestGreetingTimeout(t *testing.T) {
	ln := GreetingTimeout(listen(t), 200*time.Millisecond)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				// Like go-smtp: a long deadline before every read.
				r := bufio.NewReader(c)
				for {
					c.SetReadDeadline(time.Now().Add(time.Hour))
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if strings.HasPrefix(line, "EHLO") {
						Greeted(c)
					}
					c.Write([]byte("250 ok\r\n"))
				}
			}()
		}
	}()
	// Silent client: dropped after the greeting timeout, not after an hour.
	silent, _ := net.Dial("tcp", ln.Addr().String())
	defer silent.Close()
	silent.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	if _, err := silent.Read(make([]byte, 1)); err == nil || time.Since(start) > 3*time.Second {
		t.Fatalf("silent client: %v after %s", err, time.Since(start))
	}
	// A client that greets keeps its connection past the timeout.
	c, _ := net.Dial("tcp", ln.Addr().String())
	defer c.Close()
	r := bufio.NewReader(c)
	c.Write([]byte("EHLO x\r\n"))
	r.ReadString('\n')
	time.Sleep(400 * time.Millisecond)
	c.Write([]byte("NOOP\r\n"))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if line, err := r.ReadString('\n'); err != nil || !strings.HasPrefix(line, "250") {
		t.Fatalf("greeted client: %q %v", line, err)
	}
}

func TestUnderTLSKeepsTLSConnType(t *testing.T) {
	cfg := &tls.Config{}
	wrapped := 0
	ln := UnderTLS(tls.NewListener(listen(t), cfg), cfg, func(raw net.Listener) net.Listener {
		wrapped++
		return New(5, 5, "").Wrap(raw)
	})
	go func() {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err == nil {
			defer c.Close()
			time.Sleep(time.Second)
		}
	}()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tc, ok := c.(*tls.Conn)
	if !ok || wrapped != 1 {
		t.Fatalf("accepted %T (wrapped %d), want *tls.Conn", c, wrapped)
	}
	if _, ok := tc.NetConn().(*conn); !ok {
		t.Fatalf("TLS is not on top of the limited connection: %T", tc.NetConn())
	}
}

func TestNoPerIPLimitExemptsTrustedPeers(t *testing.T) {
	l := New(1, 3, "")
	l.NoPerIPLimit = func(ip netip.Addr) bool { return ip.IsLoopback() }
	ln := l.Wrap(listen(t))
	accepted := make(chan net.Conn, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	for i := 0; i < 3; i++ { // three from one exempt address: per-client cap skipped
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		select {
		case s := <-accepted:
			defer s.Close()
		case <-time.After(5 * time.Second):
			t.Fatalf("connection %d refused although the peer is exempt", i+1)
		}
	}
	c, err := net.Dial("tcp", ln.Addr().String()) // the total still holds
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("fourth connection not closed at once: %v", err)
	}
}
