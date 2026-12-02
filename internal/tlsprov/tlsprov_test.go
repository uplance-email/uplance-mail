package tlsprov

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestNewModes(t *testing.T) {
	if _, err := New("nope", Params{}); err == nil || !strings.Contains(err.Error(), `"nope"`) ||
		!strings.Contains(err.Error(), "files") || !strings.Contains(err.Error(), "selfsigned") {
		t.Fatalf("unknown mode: %v", err)
	}
	p, err := New("selfsigned", Params{Hostname: "mail.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	leaf := p.TLSConfig().Certificates[0].Leaf
	if !slices.Contains(leaf.DNSNames, "mail.example.test") || !slices.Contains(leaf.DNSNames, "localhost") {
		t.Fatalf("selfsigned names: %v", leaf.DNSNames)
	}
	// The files mode reports a missing certificate instead of starting without one.
	if _, err := New("files", Params{CertFile: filepath.Join(t.TempDir(), "x.pem"), KeyFile: "y.pem"}); err == nil {
		t.Fatal("files mode without files accepted")
	}
}

func TestRegister(t *testing.T) {
	want := static{baseConfig()}
	var got Params
	Register("test-mode", func(p Params) (Provider, error) { got = p; return want, nil })
	t.Cleanup(func() { mu.Lock(); delete(factories, "test-mode"); mu.Unlock() })

	p, err := New("test-mode", Params{Hostname: "h.test", DataDir: "/d"})
	if err != nil || p != Provider(want) || got.Hostname != "h.test" || got.DataDir != "/d" {
		t.Fatalf("New(test-mode) = %v, %v (params %+v)", p, err, got)
	}
	for _, mode := range []string{"test-mode", "selfsigned"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("Register(%q) twice did not panic", mode)
				}
			}()
			Register(mode, func(Params) (Provider, error) { return nil, nil })
		}()
	}
}

func TestSelfSigned(t *testing.T) {
	p, err := SelfSigned("mail.example.test", "", "mail.example.test", "192.0.2.7", "localhost")
	if err != nil {
		t.Fatal(err)
	}
	cfg := p.TLSConfig()
	if cfg.MinVersion != tls.VersionTLS12 || len(cfg.Certificates) != 1 {
		t.Fatalf("config: min %x, %d certs", cfg.MinVersion, len(cfg.Certificates))
	}
	leaf := cfg.Certificates[0].Leaf
	// Duplicates and "" are dropped; loopback IPs are always included.
	if !slices.Equal(leaf.DNSNames, []string{"mail.example.test", "localhost"}) {
		t.Fatalf("DNS names: %v", leaf.DNSNames)
	}
	var ips []string
	for _, ip := range leaf.IPAddresses {
		ips = append(ips, ip.String())
	}
	if !slices.Equal(ips, []string{"192.0.2.7", "127.0.0.1", "::1"}) {
		t.Fatalf("IPs: %v", ips)
	}
	if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) || leaf.NotAfter.Before(time.Now().Add(300*24*time.Hour)) {
		t.Fatalf("usage/validity: %v %v", leaf.ExtKeyUsage, leaf.NotAfter)
	}

	// A client that trusts the certificate completes a handshake for each name.
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	for _, name := range []string{"mail.example.test", "localhost", "127.0.0.1"} {
		if err := handshake(cfg, &tls.Config{RootCAs: pool, ServerName: name}); err != nil {
			t.Errorf("handshake %s: %v", name, err)
		}
	}
	if err := handshake(cfg, &tls.Config{RootCAs: pool, ServerName: "other.test"}); err == nil {
		t.Error("handshake for a name not on the certificate succeeded")
	}
	// TLS 1.1 is refused.
	if err := handshake(cfg, &tls.Config{RootCAs: pool, ServerName: "localhost", MaxVersion: tls.VersionTLS11}); err == nil {
		t.Error("TLS 1.1 handshake succeeded")
	}
}

// handshake runs a TLS handshake over a loopback connection and returns the
// client's error. (net.Pipe is unbuffered: a failed handshake would stall
// on the unread alert until tls.Conn.Close gives up after 5 seconds.)
func handshake(server, client *tls.Config) error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s, err := ln.Accept()
		if err != nil {
			return
		}
		srv := tls.Server(s, server)
		_ = srv.Handshake()
		srv.Close()
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		return err
	}
	cl := tls.Client(c, client)
	err = cl.Handshake()
	cl.Close()
	<-done
	return err
}

// writePair writes a fresh self-signed certificate for name and its key.
func writePair(t *testing.T, certFile, keyFile, name string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// servedName is the common name of the certificate the config hands out.
// The files provider serves one certificate whatever the client asks for.
func servedName(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	if cfg.GetCertificate == nil || len(cfg.Certificates) != 0 {
		t.Fatal("files provider must serve through GetCertificate")
	}
	c, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "whatever.test"})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf.Subject.CommonName
}

func TestFromFilesErrors(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if _, err := FromFiles(cert, key); err == nil || !strings.HasPrefix(err.Error(), "tlsprov: ") {
		t.Fatalf("missing files: %v", err)
	}
	// A key that does not belong to the certificate.
	writePair(t, cert, key, "a.test")
	writePair(t, filepath.Join(dir, "other.pem"), key, "b.test")
	if _, err := FromFiles(cert, key); err == nil {
		t.Fatal("mismatched key accepted")
	}
	if err := os.WriteFile(cert, []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := FromFiles(cert, key); err == nil {
		t.Fatal("garbage certificate accepted")
	}
}

func TestFromFilesReload(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writePair(t, cert, key, "one.test")
	p, err := FromFiles(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := p.TLSConfig()
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("min version %x", cfg.MinVersion)
	}
	if n := servedName(t, cfg); n != "one.test" {
		t.Fatalf("served %q", n)
	}
	f := p.(*files)
	bump := func() { // a new modification time, as a renewal would leave
		t.Helper()
		f.mu.Lock()
		mt := f.modTime.Add(time.Hour)
		f.mu.Unlock()
		if err := os.Chtimes(cert, mt, mt); err != nil {
			t.Fatal(err)
		}
	}
	expire := func() { f.mu.Lock(); f.checked = time.Now().Add(-2 * time.Minute); f.mu.Unlock() }

	// Replaced files are not looked at within the minute.
	writePair(t, cert, key, "two.test")
	bump()
	if n := servedName(t, cfg); n != "one.test" {
		t.Fatalf("reloaded within the minute: %q", n)
	}
	// After it, the new certificate is served (same *tls.Config).
	expire()
	if n := servedName(t, cfg); n != "two.test" {
		t.Fatalf("after renewal served %q", n)
	}

	// Half-replaced files (new certificate, old key) keep the old one served...
	writePair(t, cert, filepath.Join(dir, "newkey.pem"), "three.test")
	bump()
	expire()
	if n := servedName(t, cfg); n != "two.test" {
		t.Fatalf("broken pair: served %q", n)
	}
	// ...and the reload is retried once the key arrives.
	b, err := os.ReadFile(filepath.Join(dir, "newkey.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, b, 0o600); err != nil {
		t.Fatal(err)
	}
	expire()
	if n := servedName(t, cfg); n != "three.test" {
		t.Fatalf("after the key arrived served %q", n)
	}

	// Removed files: the last good certificate stays.
	if err := os.Remove(cert); err != nil {
		t.Fatal(err)
	}
	expire()
	if n := servedName(t, cfg); n != "three.test" {
		t.Fatalf("after removal served %q", n)
	}
}
