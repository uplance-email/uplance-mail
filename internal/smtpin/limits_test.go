package smtpin_test

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
)

func readLine(t *testing.T, c net.Conn, r *bufio.Reader) (string, error) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	return r.ReadString('\n')
}

func TestConnectionCapsAndGreetingTimeout(t *testing.T) {
	env := apptest.Start(t, apptest.WithEnv("UPLANCEMAIL_SMTP_MAX_CONN_PER_IP", "1"),
		apptest.WithEnv("UPLANCEMAIL_SMTP_GREETING_TIMEOUT", "300ms"))
	addr := env.App.SMTPAddr()

	first, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	r1 := bufio.NewReader(first)
	if line, err := readLine(t, first, r1); err != nil || !strings.HasPrefix(line, "220") {
		t.Fatalf("banner: %q %v", line, err)
	}

	// A second connection from the same address is refused before the banner.
	second, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if line, _ := readLine(t, second, bufio.NewReader(second)); !strings.HasPrefix(line, "421") {
		t.Fatalf("second connection: %q", line)
	}

	// The first one never says EHLO and is dropped after the greeting timeout.
	start := time.Now()
	for {
		if _, err := readLine(t, first, r1); err != nil {
			break
		}
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("silent client kept for %s", d)
	}

	// Its slot is free again; a client that greets keeps the connection past
	// the greeting timeout.
	time.Sleep(100 * time.Millisecond)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := bufio.NewReader(c)
	if line, err := readLine(t, c, r); err != nil || !strings.HasPrefix(line, "220") {
		t.Fatalf("banner after release: %q %v", line, err)
	}
	c.Write([]byte("EHLO client.test\r\n"))
	for {
		line, err := readLine(t, c, r)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(line, "250 ") {
			break
		}
	}
	time.Sleep(600 * time.Millisecond)
	c.Write([]byte("NOOP\r\n"))
	if line, err := readLine(t, c, r); err != nil || !strings.HasPrefix(line, "250") {
		t.Fatalf("NOOP after greeting: %q %v", line, err)
	}
}
