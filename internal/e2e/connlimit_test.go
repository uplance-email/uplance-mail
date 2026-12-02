package e2e_test

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/config"
)

// heldConns opens n connections that send half a request header and never
// finish it (slowloris), waits, and counts how many the server still holds
// open (a refused connection reads EOF or a reset, a held one times out).
func heldConns(t *testing.T, addr string, n int) int {
	t.Helper()
	var conns []net.Conn
	t.Cleanup(func() {
		for _, c := range conns {
			c.Close()
		}
	})
	for i := 0; i < n; i++ {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			break
		}
		c.Write([]byte("GET / HTTP/1.1\r\n"))
		conns = append(conns, c)
	}
	time.Sleep(time.Second)
	held := 0
	for _, c := range conns {
		c.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		var b [512]byte
		if _, err := c.Read(b[:]); err != nil && strings.Contains(err.Error(), "timeout") {
			held++
		}
	}
	return held
}

// One client address cannot hold more than the per-client cap of web
// connections (audit M4); the rest are closed at once.
func TestHTTPPerClientConnectionCap(t *testing.T) {
	env := apptest.Start(t, apptest.WithEnv("UPLANCEMAIL_HTTP_MAX_CONN_PER_IP", "40"),
		apptest.WithConfig(func(cfg *config.Config) {
			cfg.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")} // loopback is an ordinary client here
		}))
	if held := heldConns(t, strings.TrimPrefix(env.URL, "http://"), 120); held > 40 {
		t.Fatalf("%d half-open connections held from one address, cap is 40", held)
	}
}

// Behind a reverse proxy every client arrives from the proxy's address: a
// trusted proxy counts only towards the total.
func TestHTTPConnectionCapSkipsTrustedProxy(t *testing.T) {
	env := apptest.Start(t, apptest.WithEnv("UPLANCEMAIL_HTTP_MAX_CONN_PER_IP", "20"),
		apptest.WithEnv("UPLANCEMAIL_HTTP_MAX_CONN", "60"))
	held := heldConns(t, strings.TrimPrefix(env.URL, "http://"), 80)
	if held <= 20 || held > 60 {
		t.Fatalf("%d connections held from the trusted proxy, want more than 20 (per-client cap skipped) and at most 60 (total)", held)
	}
}
