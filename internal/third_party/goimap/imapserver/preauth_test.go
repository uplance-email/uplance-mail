package imapserver

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"uplancemail/internal/third_party/goimap/internal/imapwire"
)

// scriptConn is a net.Conn that reads a fixed script and records writes.
type scriptConn struct {
	r *strings.Reader
	w bytes.Buffer
	net.Conn
}

func (c *scriptConn) Read(b []byte) (int, error)       { return c.r.Read(b) }
func (c *scriptConn) Write(b []byte) (int, error)      { return c.w.Write(b) }
func (c *scriptConn) Close() error                     { return nil }
func (c *scriptConn) SetReadDeadline(time.Time) error  { return nil }
func (c *scriptConn) SetWriteDeadline(time.Time) error { return nil }
func (c *scriptConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *scriptConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *scriptConn) SetDeadline(t time.Time) error    { return nil }

// runScript feeds script to an unauthenticated connection, command by
// command, and returns what the server wrote and the first read error.
func runScript(t *testing.T, script string) (*Conn, string, error) {
	t.Helper()
	nc := &scriptConn{r: strings.NewReader(script)}
	c := newConn(nc, New(&Options{}))
	c.state = imap.ConnStateNotAuthenticated
	for {
		dec := imapwire.NewDecoder(c.br, imapwire.ConnSideServer)
		dec.MaxSize = maxCommandSize
		dec.CheckBufferedLiteralFunc = c.checkBufferedLiteral
		if c.state == imap.ConnStateLogout || dec.EOF() {
			return c, nc.w.String(), nil
		}
		if err := c.readCommand(dec); err != nil {
			return c, nc.w.String(), err
		}
	}
}

// Before authentication, commands that need it are refused without decoding
// their arguments, so their literals are never buffered.
func TestPreAuthCommandsNotDecoded(t *testing.T) {
	lit := strings.Repeat("x", 4000)
	script := "a1 SEARCH TEXT {4000+}\r\n" + lit + " TEXT {4000+}\r\n" + lit + "\r\n" +
		"a2 APPEND INBOX {5}\r\n" +
		"a3 NOOP\r\n"
	c, out, err := runScript(t, script)
	if err != nil {
		t.Fatalf("readCommand: %v (output %q)", err, out)
	}
	if c.literalBytes != 0 {
		t.Errorf("buffered %d literal bytes before authentication", c.literalBytes)
	}
	if strings.Contains(out, "+ ") {
		t.Errorf("server asked for literal data before authentication: %q", out)
	}
	for _, want := range []string{"a1 BAD", "a2 BAD", "a3 OK"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q: %q", want, out)
		}
	}
}

// A non-synchronizing literal too large to skip cheaply ends the connection.
func TestPreAuthLargeLiteralCloses(t *testing.T) {
	script := "a1 SEARCH TEXT {100000+}\r\n" + strings.Repeat("x", 100000) + "\r\na2 NOOP\r\n"
	_, out, err := runScript(t, script)
	if err == nil {
		t.Fatalf("connection kept after a large pre-auth literal: %q", out)
	}
	if !strings.Contains(out, "* BYE") || strings.Contains(out, "a2 OK") {
		t.Errorf("unexpected output %q", out)
	}
}

// Unknown commands before authentication still end the connection.
func TestPreAuthUnknownCommandBye(t *testing.T) {
	_, out, _ := runScript(t, "GET / HTTP/1.1\r\na2 NOOP\r\n")
	if !strings.Contains(out, "BYE") || strings.Contains(out, "a2 OK") {
		t.Errorf("unexpected output %q", out)
	}
}

// Small buffered literals share one budget per command.
func TestBufferedLiteralBudget(t *testing.T) {
	c := newConn(&scriptConn{r: strings.NewReader("")}, New(&Options{}))
	for i := 0; i < maxBufferedLiterals/4096; i++ {
		if err := c.checkBufferedLiteral(4096, true); err != nil {
			t.Fatalf("literal %d refused: %v", i, err)
		}
	}
	if err := c.checkBufferedLiteral(1, true); err == nil {
		t.Fatal("literal over the per-command budget accepted")
	}
}
