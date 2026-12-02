package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"

	"uplancemail/internal/dane"
)

// fakeTLSA is a validating resolver with one TLSA RRset.
type fakeTLSA struct {
	name string
	ad   bool
	recs []dane.TLSA
	err  error
}

func (f *fakeTLSA) Query(_ context.Context, name string, qtype uint16) (*dane.Answer, error) {
	if f.err != nil {
		return nil, f.err
	}
	a := &dane.Answer{AD: f.ad}
	if strings.TrimSuffix(name, ".") == f.name && qtype == dane.TypeTLSA {
		for _, r := range f.recs {
			a.Data = append(a.Data, append([]byte{r.Usage, r.Selector, r.MatchingType}, r.Data...))
		}
	}
	return a, nil
}

// certWithKey makes a self-signed certificate for key.
func certWithKey(t *testing.T, key *ecdsa.PrivateKey, names []string) []byte {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]},
		DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestRenewalKeyReuseAndRotation(t *testing.T) {
	ctx := context.Background()
	p := newTestProvider(t, t.TempDir(), nil)
	dns := &fakeTLSA{name: "_25._tcp.mail.uplance.cloud", ad: true}
	p.dns = dns
	if k, _ := p.renewalKey(ctx); k != nil {
		t.Fatal("no certificate yet: lego must generate a key")
	}
	names := []string{"mail.uplance.cloud"}
	certPEM, keyPEM := makeCert(t, names, time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour))
	if err := p.install(certPEM, keyPEM, names); err != nil {
		t.Fatal(err)
	}
	cur := p.cert.Load().Leaf
	dns.recs = []dane.TLSA{dane.RecordFor(cur)}
	k, next := p.renewalKey(ctx)
	if k == nil || next || !spkiMatches(k.(crypto.Signer).Public(), cur) {
		t.Fatal("renewal must reuse the current key")
	}

	// A key of another type is not reused.
	p.opts.KeyType = "ec384"
	if k, _ := p.renewalKey(ctx); k != nil {
		t.Fatal("key type changed: want a fresh key")
	}
	p.opts.KeyType = "ec256"

	// Rotation: the next key is used, then consumed.
	nk, err := p.nextKey()
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := p.nextKey(); !spkiMatches(again.(crypto.Signer).Public(), &x509.Certificate{RawSubjectPublicKeyInfo: mustSPKI(t, nk)}) {
		t.Fatal("nextKey must be stable until used")
	}
	// M6: the next key is only used once it is 48 h old and its record is
	// published in a DNSSEC-validated answer; until then the current key stays.
	nextRec, err := spkiRecord(nk.(crypto.Signer).Public())
	if err != nil {
		t.Fatal(err)
	}
	keepsCurrent := func(what string) {
		t.Helper()
		if k, next := p.renewalKey(ctx); next || k == nil || !spkiMatches(k.(crypto.Signer).Public(), cur) {
			t.Fatalf("%s: must keep the current key", what)
		}
	}
	dns.recs = append(dns.recs, nextRec)
	keepsCurrent("next key too young")
	old := time.Now().Add(-49 * time.Hour)
	if err := os.Chtimes(p.files.path(fileNextKey), old, old); err != nil {
		t.Fatal(err)
	}
	dns.recs = dns.recs[:1]
	keepsCurrent("next record not published")
	dns.recs, dns.ad = append(dns.recs, nextRec), false
	keepsCurrent("TLSA answer not validated")
	dns.ad, dns.err = true, dane.ErrServFail
	keepsCurrent("TLSA lookup failed")
	dns.err = nil
	k, next = p.renewalKey(ctx)
	if !next || k == nil || !spkiMatches(k.(crypto.Signer).Public(), &x509.Certificate{RawSubjectPublicKeyInfo: mustSPKI(t, nk)}) {
		t.Fatal("renewal must use cert.next.key")
	}
	ek := nk.(*ecdsa.PrivateKey)
	if err := p.install(certWithKey(t, ek, names), certcrypto.PEMEncode(ek), names); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p.files.path(fileNextKey)); !os.IsNotExist(err) {
		t.Fatalf("cert.next.key should be gone after use: %v", err)
	}
	if k, next := p.renewalKey(ctx); next || !spkiMatches(k.(crypto.Signer).Public(), p.cert.Load().Leaf) {
		t.Fatal("after rotation the new key is the current one")
	}
}

func mustSPKI(t *testing.T, k crypto.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(k.(crypto.Signer).Public())
	if err != nil {
		t.Fatal(err)
	}
	return der
}
