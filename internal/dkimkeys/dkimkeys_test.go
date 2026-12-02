package dkimkeys

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
)

func pkcs8PEM(t *testing.T, key any) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func TestGenerateRoundTrip(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	s, err := Parse(k)
	if err != nil {
		t.Fatal(err)
	}
	if rk, ok := s.(*rsa.PrivateKey); !ok || rk.N.BitLen() != 2048 {
		t.Fatalf("generated key: %T", s)
	}
	txt, err := TXTRecord(k)
	if err != nil || !strings.HasPrefix(txt, "v=DKIM1; k=rsa; p=") {
		t.Fatalf("TXT: %q %v", txt, err)
	}
}

func TestParseKeyTypes(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Go refuses RSA under 1024 bits by default (and so parsing would fail
	// anyway); with the check relaxed, Parse must still refuse the key.
	t.Setenv("GODEBUG", "rsa1024min=0")
	small, err := rsa.GenerateKey(rand.Reader, 768) //nolint:gosec // too small on purpose
	if err != nil {
		t.Fatal(err)
	}
	ok1024, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	pkcs1 := func(k *rsa.PrivateKey) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
	}

	for name, c := range map[string]struct {
		pem string
		ok  bool
	}{
		"ed25519":         {pkcs8PEM(t, edKey), true},
		"rsa 1024 pkcs8":  {pkcs8PEM(t, ok1024), true},
		"rsa 1024 pkcs1":  {pkcs1(ok1024), true},
		"ecdsa p256":      {pkcs8PEM(t, ecKey), false},
		"rsa 768 pkcs8":   {pkcs8PEM(t, small), false},
		"rsa 768 pkcs1":   {pkcs1(small), false},
		"not a pem block": {"garbage", false},
	} {
		_, err := Parse(c.pem)
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok = %v", name, err, c.ok)
		}
	}
	if txt, err := TXTRecord(pkcs8PEM(t, edKey)); err != nil || !strings.HasPrefix(txt, "v=DKIM1; k=ed25519; p=") {
		t.Errorf("ed25519 TXT: %q %v", txt, err)
	}
}
