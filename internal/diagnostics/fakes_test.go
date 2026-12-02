package diagnostics

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeNet is a scripted network: DNS, dialable services and URLs.
type fakeNet struct {
	dns  *FakeDNS
	mu   sync.Mutex
	svc  map[string]func(net.Conn) // "host:port" -> server side of the connection
	urls map[string]*HTTPResult
	now  time.Time
	ca   *x509.CertPool
}

func newFakeNet() *fakeNet {
	return &fakeNet{dns: NewFakeDNS(), svc: map[string]func(net.Conn){}, urls: map[string]*HTTPResult{},
		now: time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)}
}

func (f *fakeNet) handle(addr string, h func(net.Conn)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.svc[addr] = h
}

func (f *fakeNet) url(u string, status int, body string, hdr map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := &HTTPResult{Status: status, Body: []byte(body), Header: make(map[string][]string)}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	f.urls[u] = r
}

func (f *fakeNet) Net() *Net {
	return &Net{
		DNS: f.dns,
		Dial: func(_ context.Context, network, addr string) (net.Conn, error) {
			f.mu.Lock()
			h := f.svc[addr]
			f.mu.Unlock()
			if h == nil {
				return nil, &net.OpError{Op: "dial", Net: network, Err: fmt.Errorf("connection refused (%s)", addr)}
			}
			c, s := net.Pipe()
			go func() {
				defer s.Close()
				h(s)
			}()
			return c, nil
		},
		Get: func(_ context.Context, u string) (*HTTPResult, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			if r := f.urls[u]; r != nil {
				return r, nil
			}
			return nil, fmt.Errorf("GET %s: connection refused", u)
		},
		Roots: f.ca,
		Now:   func() time.Time { return f.now },
	}
}

// testPKI issues a CA and a leaf for names valid until notAfter.
func testPKI(t *testing.T, notAfter time.Time, names ...string) (*x509.CertPool, tls.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: notAfter,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return pool, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// smtpServer is a scripted SMTP server. rcptCode answers RCPT TO.
func smtpServer(cert *tls.Certificate, starttls bool, rcptCode int) func(net.Conn) {
	return func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		w := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
		w("220 mail.test ESMTP")
		r := bufio.NewReader(c)
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			cmd := strings.ToUpper(strings.TrimSpace(l))
			switch {
			case strings.HasPrefix(cmd, "EHLO"):
				if starttls {
					w("250-mail.test\r\n250-PIPELINING\r\n250 STARTTLS")
				} else {
					w("250-mail.test\r\n250 PIPELINING")
				}
			case cmd == "STARTTLS":
				w("220 go ahead")
				tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*cert}})
				_ = tc.Handshake()
				_, _ = tc.Read(make([]byte, 1)) // until the client closes
				return
			case strings.HasPrefix(cmd, "MAIL"):
				w("250 ok")
			case strings.HasPrefix(cmd, "RCPT"):
				w(fmt.Sprintf("%d rcpt", rcptCode))
			case cmd == "RSET":
				w("250 ok")
			case cmd == "QUIT":
				w("221 bye")
				return
			default:
				w("502 unknown")
			}
		}
	}
}

func imapServer(cert *tls.Certificate) func(net.Conn) {
	return func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		w := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
		w("* OK IMAP ready")
		r := bufio.NewReader(c)
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			f := strings.Fields(l)
			if len(f) < 2 {
				continue
			}
			switch strings.ToUpper(f[1]) {
			case "CAPABILITY":
				w("* CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED")
				w(f[0] + " OK done")
			case "STARTTLS":
				w(f[0] + " OK begin TLS")
				tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*cert}})
				_ = tc.Handshake()
				_, _ = tc.Read(make([]byte, 1))
				return
			}
		}
	}
}

func implicitServer(cert *tls.Certificate, banner string) func(net.Conn) {
	return func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*cert}})
		if tc.Handshake() != nil {
			return
		}
		_, _ = tc.Write([]byte(banner + "\r\n"))
		_, _ = tc.Read(make([]byte, 1))
	}
}

func clamdServer(version string) func(net.Conn) {
	return func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		cmd, err := bufio.NewReader(c).ReadString(0)
		if err != nil {
			return
		}
		switch strings.TrimRight(cmd, "\x00") {
		case "zPING":
			_, _ = c.Write([]byte("PONG\x00"))
		case "zVERSION":
			_, _ = c.Write([]byte(version + "\x00"))
		}
	}
}

func bannerServer(banner string) func(net.Conn) {
	return func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = c.Write([]byte(banner + "\r\n"))
		_, _ = bufio.NewReader(c).ReadString('\n')
	}
}

func byID(t *testing.T, r *Report, id string) Check {
	t.Helper()
	for _, c := range r.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no check %q in %+v", id, r.Checks)
	return Check{}
}

func wantStatus(t *testing.T, r *Report, id, status string) Check {
	t.Helper()
	c := byID(t, r, id)
	if c.Status != status {
		t.Errorf("%s: status %s, want %s (%s; found %v; fix %q)", id, c.Status, status, c.Summary, c.Found, c.Fix)
	}
	return c
}
