package app_test

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/apptest"
	"uplancemail/internal/auth"
)

func TestOnionListener(t *testing.T) {
	env := apptest.Start(t, apptest.WithEnv("UPLANCEMAIL_ONION_ADDR", "127.0.0.1:0"))
	addr := env.App.Addr(app.ListenOnion)
	if addr == "" {
		t.Fatal("onion listener not started")
	}
	get := func(preamble string) (string, error) {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			return "", err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(8 * time.Second))
		if _, err := io.WriteString(c, preamble+"GET /api/health HTTP/1.1\r\nHost: example.onion\r\nConnection: close\r\n\r\n"); err != nil {
			return "", err
		}
		line, err := bufio.NewReader(c).ReadString('\n')
		return line, err
	}
	// From tor: the PROXY line names the circuit; the app answers.
	line, err := get("PROXY TCP6 fc00:dead:beef:4dad::2a ::1 4711 80\r\n")
	if err != nil || !strings.Contains(line, "200") {
		t.Fatalf("with PROXY header: %q, %v", line, err)
	}
	// Anything without the header is not tor: the connection just closes.
	if line, err := get(""); err == nil && strings.Contains(line, "HTTP/1.1") {
		t.Fatalf("without PROXY header answered: %q", line)
	}
	if line, err := get("PROXY UNKNOWN\r\n"); err == nil && strings.Contains(line, "200") {
		t.Fatalf("PROXY UNKNOWN answered: %q", line)
	}
}

func TestOnionListenerLoopbackOnly(t *testing.T) {
	for _, bad := range []string{"0.0.0.0:8088", "[::]:8088", "198.51.100.10:8088", "localhost:8088", ":8088"} {
		if err := app.CheckOnionAddr(bad); err == nil || !strings.Contains(err.Error(), "loopback") {
			t.Errorf("%s accepted: %v", bad, err)
		}
	}
	for _, ok := range []string{"127.0.0.1:8088", "[::1]:8088"} {
		if err := app.CheckOnionAddr(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
}

// Every Tor circuit is its own client for the limits, not one shared /64.
func TestOnionCircuitsAreClients(t *testing.T) {
	a, b := auth.ClientKey("fc00:dead:beef:4dad::1"), auth.ClientKey("fc00:dead:beef:4dad::2")
	if a == b {
		t.Fatalf("two circuits share the client key %q", a)
	}
	if auth.ClientKey("2001:db8::1") != auth.ClientKey("2001:db8::2") {
		t.Fatal("ordinary IPv6 clients are still grouped by /64")
	}
}

func TestOnionLocationHeader(t *testing.T) {
	h := app.OnionLocationForTest("abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefab.onion", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "https://mail.example/inbox?x=1", nil))
	if got := rec.Header().Get("Onion-Location"); got != "http://abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefab.onion/inbox?x=1" {
		t.Fatalf("Onion-Location %q", got)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "https://mail.example/api/me", nil))
	if rec.Header().Get("Onion-Location") != "" {
		t.Fatal("Onion-Location on an API answer")
	}
}
