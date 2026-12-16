// Package tlsprov abstracts where the server certificate comes from, so the
// mail listeners (SMTP STARTTLS, submission, IMAP) do not care whether it is
// self-signed (dev), loaded from files, or obtained via ACME.
//
// internal/acme implements Provider in its own package and registers it with
// Register("acme", ...) from an init function; `--tls-mode acme` then
// selects it. Consumers (inbound SMTP, submission, IMAP) call
// app.App.TLS.TLSConfig() when they start listening, never earlier.
package tlsprov

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"os"
	"sort"
	"sync"
	"time"
)

// Provider supplies the TLS configuration for all TLS listeners.
//
// TLSConfig must return a config that keeps working as certificates are
// renewed (i.e. use GetCertificate rather than a fixed Certificates slice
// when the certificate can change). Callers may Clone the result to adjust
// NextProtos but must not modify it.
type Provider interface {
	TLSConfig() *tls.Config
}

// NameSource returns host names the certificate should also cover, e.g.
// the mta-sts.<domain> hosts of customer domains. It is called from the
// provider's renewal loop (with its context) and must be quick and safe for
// concurrent use; names that are not valid public DNS names are skipped.
type NameSource func(ctx context.Context) []string

// ExtraNames is implemented by providers that obtain their certificate
// themselves (tls-mode acme). A module adds a NameSource in Init:
//
//	if n, ok := a.TLS.(tlsprov.ExtraNames); ok {
//		n.AddNames(func(ctx context.Context) []string { ... })
//	}
//
// and calls Refresh when its names changed (e.g. a domain was verified) so
// the provider re-checks at once instead of within 12 hours. Extra names
// must not endanger the main certificate: when an order that includes them
// fails, the provider retries with the configured names only and tries the
// extra names again a day later.
//
// A source that only knows its names after some work at start (wkd resolves
// the openpgpkey hosts first) registers with AddPendingNames and calls the
// returned ready once that first look is done, whatever it found. The
// provider's first order waits for every pending source, for a bounded
// time: otherwise it goes out without those names, and as orders that only
// add names are spaced a day apart, they would be missing for that day.
type ExtraNames interface {
	AddNames(src NameSource)
	AddPendingNames(src NameSource) (ready func())
	Refresh()
}

// Params is what a provider factory gets from the configuration.
type Params struct {
	Hostname string // public FQDN of the server
	DataDir  string // for persisting keys/certificates
	CertFile string
	KeyFile  string
	Getenv   func(string) string // provider-specific settings: UPLANCEMAIL_ACME_*, ...
	Logger   *slog.Logger
}

// Factory builds a Provider for a tls-mode.
type Factory func(p Params) (Provider, error)

var (
	mu        sync.Mutex
	factories = map[string]Factory{
		"selfsigned": func(p Params) (Provider, error) { return SelfSigned(p.Hostname, "localhost") },
		"files":      func(p Params) (Provider, error) { return FromFiles(p.CertFile, p.KeyFile) },
	}
)

// Register makes a tls-mode available. Call from an init function.
func Register(mode string, f Factory) {
	mu.Lock()
	defer mu.Unlock()
	if _, dup := factories[mode]; dup {
		panic("tlsprov: mode registered twice: " + mode)
	}
	factories[mode] = f
}

// New builds the provider for the configured mode.
func New(mode string, p Params) (Provider, error) {
	mu.Lock()
	f := factories[mode]
	var known []string
	for m := range factories {
		known = append(known, m)
	}
	mu.Unlock()
	if f == nil {
		sort.Strings(known)
		return nil, fmt.Errorf("tlsprov: unknown tls-mode %q (available: %v)", mode, known)
	}
	return f(p)
}

func baseConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12}
}

type static struct{ cfg *tls.Config }

func (s static) TLSConfig() *tls.Config { return s.cfg }

// SelfSigned generates an in-memory ECDSA certificate valid for the given
// DNS names / IPs. For development and tests only.
func SelfSigned(hosts ...string) (Provider, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Uplance Mail self-signed", Organization: []string{"Uplance Mail (dev)"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	seen := map[string]bool{}
	for _, h := range append(hosts, "127.0.0.1", "::1") {
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	cfg := baseConfig()
	cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}}
	return static{cfg}, nil
}

// FromFiles serves a PEM certificate chain + key from disk and picks up
// replaced files (e.g. renewed by an external tool) within a minute.
func FromFiles(certFile, keyFile string) (Provider, error) {
	f := &files{certFile: certFile, keyFile: keyFile}
	if _, err := f.load(); err != nil {
		return nil, err
	}
	cfg := baseConfig()
	cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return f.current() }
	f.cfg = cfg
	return f, nil
}

type files struct {
	certFile, keyFile string
	cfg               *tls.Config

	mu      sync.Mutex
	cert    *tls.Certificate
	modTime time.Time
	checked time.Time
}

func (f *files) TLSConfig() *tls.Config { return f.cfg }

func (f *files) load() (*tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(f.certFile, f.keyFile)
	if err != nil {
		return nil, fmt.Errorf("tlsprov: %w", err)
	}
	if st, err := os.Stat(f.certFile); err == nil {
		f.modTime = st.ModTime()
	}
	f.cert, f.checked = &cert, time.Now()
	return f.cert, nil
}

func (f *files) current() (*tls.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if time.Since(f.checked) > time.Minute {
		f.checked = time.Now()
		if st, err := os.Stat(f.certFile); err == nil && !st.ModTime().Equal(f.modTime) {
			if _, err := f.load(); err != nil {
				// Keep serving the old certificate while the files are being replaced.
				return f.cert, nil
			}
		}
	}
	return f.cert, nil
}
