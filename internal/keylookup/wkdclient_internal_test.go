package keylookup

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"

	"uplancemail/internal/wkd"
)

// fakeWKD is a TLS server for the names in its certificate, reached through
// the client's seams: every name resolves to a public-looking address,
// which is dialed as the local server.
type fakeWKD struct {
	srv     *httptest.Server
	roots   *x509.CertPool
	mu      sync.Mutex
	hits    []string // host + path of each request
	addrs   map[string][]netip.Addr
	handler func(w http.ResponseWriter, r *http.Request)
}

func newFakeWKD(t testing.TB, names ...string) *fakeWKD {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	f := &fakeWKD{roots: x509.NewCertPool(), addrs: map[string][]netip.Addr{}}
	f.roots.AddCert(cert)
	for _, n := range names {
		f.addrs[n] = []netip.Addr{netip.MustParseAddr("8.8.8.8")}
	}
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.hits = append(f.hits, r.Host+r.URL.Path)
		h := f.handler
		f.mu.Unlock()
		h(w, r)
	}))
	f.srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeWKD) client() *wkdClient {
	return &wkdClient{
		resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			if a, ok := f.addrs[host]; ok {
				return a, nil
			}
			return nil, errors.New("no such host")
		},
		dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, f.srv.Listener.Addr().String())
		},
		rootCAs:  f.roots,
		maxBytes: maxKeyBytes,
	}
}

func testKey(t testing.TB, email string) []byte {
	t.Helper()
	e, err := openpgp.NewEntity("", "", email, nil)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := e.Serialize(&b); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestWKDAdvancedThenDirect(t *testing.T) {
	key := testKey(t, "anna@remote.example")
	f := newFakeWKD(t, "openpgpkey.remote.example", "remote.example")
	hash := wkd.Hash("anna")

	// Advanced method answers.
	f.handler = func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "openpgpkey.remote.example" && r.URL.Path == "/.well-known/openpgpkey/remote.example/hu/"+hash && r.URL.Query().Get("l") == "anna" {
			_, _ = w.Write(key)
			return
		}
		http.NotFound(w, r)
	}
	got, err := f.client().fetch(context.Background(), "anna@remote.example")
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("advanced: %v", err)
	}

	// No openpgpkey subdomain: the direct method.
	delete(f.addrs, "openpgpkey.remote.example")
	f.handler = func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "remote.example" && r.URL.Path == "/.well-known/openpgpkey/hu/"+hash {
			_, _ = w.Write(key)
			return
		}
		http.NotFound(w, r)
	}
	got, err = f.client().fetch(context.Background(), "anna@remote.example")
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("direct: %v", err)
	}

	// Nothing anywhere.
	f.handler = http.NotFound
	if _, err := f.client().fetch(context.Background(), "nobody@remote.example"); !errors.Is(err, errWKDNotFound) {
		t.Fatalf("missing key: %v", err)
	}
}

func TestWKDLimits(t *testing.T) {
	f := newFakeWKD(t, "openpgpkey.big.example", "big.example")
	f.handler = func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(make([]byte, maxKeyBytes+10)) }
	if _, err := f.client().fetch(context.Background(), "a@big.example"); err == nil {
		t.Fatal("an answer over the size cap was accepted")
	}

	// A name that resolves to a private address is never dialed.
	f.addrs["openpgpkey.big.example"] = []netip.Addr{netip.MustParseAddr("10.0.0.5")}
	f.addrs["big.example"] = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	f.mu.Lock()
	f.hits = nil
	f.mu.Unlock()
	f.handler = func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(testKey(t, "a@big.example")) }
	if _, err := f.client().fetch(context.Background(), "a@big.example"); err == nil {
		t.Fatal("private address was fetched")
	}
	if len(f.hits) != 0 {
		t.Fatalf("requests reached the server: %v", f.hits)
	}

	// A redirect to plain http is refused.
	f.addrs["openpgpkey.big.example"] = []netip.Addr{netip.MustParseAddr("8.8.8.8")}
	f.addrs["big.example"] = []netip.Addr{netip.MustParseAddr("8.8.8.8")}
	f.handler = func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://big.example/key", http.StatusFound)
	}
	if _, err := f.client().fetch(context.Background(), "a@big.example"); err == nil {
		t.Fatal("redirect to http followed")
	}

	// Invalid domains are not asked at all.
	for _, e := range []string{"a@localhost", "a@127.0.0.1", "a@[::1]", "a@-x.example"} {
		if _, err := f.client().fetch(context.Background(), e); !errors.Is(err, errWKDNotFound) {
			t.Errorf("%s: %v", e, err)
		}
	}
}

func TestInspect(t *testing.T) {
	// A little ahead: keys made below must not look "created in the future".
	now := time.Now().Add(time.Minute)
	key := testKey(t, "anna@remote.example")
	k, err := Inspect(key, "anna@remote.example", now)
	if err != nil || !k.Usable() || len(k.Fingerprint) != 40 {
		t.Fatalf("valid key: %+v %v", k, err)
	}
	if !strings.Contains(k.Armored(), "BEGIN PGP PUBLIC KEY BLOCK") {
		t.Fatal("armor")
	}
	if k2, err := Inspect([]byte(k.Armored()), "anna@remote.example", now); err != nil || k2.Fingerprint != k.Fingerprint {
		t.Fatalf("armored input: %v", err)
	}
	if _, err := Inspect(key, "other@remote.example", now); !errors.Is(err, ErrNoUID) {
		t.Fatalf("other address: %v", err)
	}
	if _, err := Inspect([]byte("hello"), "anna@remote.example", now); !errors.Is(err, ErrNoKey) {
		t.Fatalf("garbage: %v", err)
	}

	// Expired: a key with a one-hour lifetime, two hours later.
	e, _ := openpgp.NewEntity("", "", "exp@remote.example", nil)
	for _, id := range e.Identities {
		secs := uint32(3600)
		id.SelfSignature.KeyLifetimeSecs = &secs
		if err := id.SelfSignature.SignUserId(id.UserId.Id, e.PrimaryKey, e.PrivateKey, nil); err != nil {
			t.Fatal(err)
		}
	}
	var b bytes.Buffer
	_ = e.Serialize(&b)
	k, err = Inspect(b.Bytes(), "exp@remote.example", now.Add(2*time.Hour))
	if err != nil || !k.Expired || k.Usable() {
		t.Fatalf("expired key: %+v %v", k, err)
	}

	// Revoked.
	e, _ = openpgp.NewEntity("", "", "rev@remote.example", nil)
	if err := e.RevokeKey(0, "", nil); err != nil {
		t.Fatal(err)
	}
	b.Reset()
	_ = e.Serialize(&b)
	k, err = Inspect(b.Bytes(), "rev@remote.example", now)
	if err != nil || !k.Revoked || k.Usable() {
		t.Fatalf("revoked key: %+v %v", k, err)
	}

	// No encryption subkey.
	e, _ = openpgp.NewEntity("", "", "sign@remote.example", nil)
	e.Subkeys = nil
	b.Reset()
	_ = e.Serialize(&b)
	k, err = Inspect(b.Bytes(), "sign@remote.example", now)
	if err != nil || k.CanEncrypt || k.Usable() {
		t.Fatalf("signing-only key: %+v %v", k, err)
	}

	// A private key is refused.
	e, _ = openpgp.NewEntity("", "", "priv@remote.example", nil)
	b.Reset()
	_ = e.SerializePrivate(&b, nil)
	if _, err := Inspect(b.Bytes(), "priv@remote.example", now); !errors.Is(err, ErrSecret) && !errors.Is(err, ErrNoKey) {
		t.Fatalf("private key: %v", err)
	}
}
