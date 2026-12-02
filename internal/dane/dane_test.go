package dane

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type testCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func mkCert(t *testing.T, cn string, names []string, parent *testCert, isCA bool, notAfter time.Time) *testCert {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, BasicConstraintsValid: true, IsCA: isCA,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	signer, signKey := tmpl, key
	if parent != nil {
		signer, signKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCert{cert: c, key: key}
}

func TestRecordForAndParse(t *testing.T) {
	c := mkCert(t, "mx.example", []string{"mx.example"}, nil, false, time.Now().Add(time.Hour))
	r := RecordFor(c.cert)
	sum := sha256.Sum256(c.cert.RawSubjectPublicKeyInfo)
	if r.String() != "3 1 1 "+hex.EncodeToString(sum[:]) || !r.Usable() || !r.Matches(c.cert) {
		t.Fatalf("record %s", r)
	}
	back, err := ParseText(r.String())
	if err != nil || back.String() != r.String() {
		t.Fatalf("ParseText: %v %s", err, back)
	}
	h, err := ParseHex("030101" + hex.EncodeToString(sum[:]))
	if err != nil || h.String() != r.String() {
		t.Fatalf("ParseHex: %v %s", err, h)
	}
	if Name("MX.Example.", 25) != "_25._tcp.mx.example" {
		t.Error(Name("MX.Example.", 25))
	}
	for _, bad := range []TLSA{{Usage: 1, Selector: 1, MatchingType: 1, Data: sum[:]}, {Usage: 3, Selector: 1, MatchingType: 1, Data: sum[:5]},
		{Usage: 3, Selector: 2, MatchingType: 1, Data: sum[:]}} {
		if bad.Usable() {
			t.Errorf("%s should be unusable", bad)
		}
	}
}

func TestVerifyEE(t *testing.T) {
	// DANE-EE ignores names and expiry.
	expired := mkCert(t, "whatever", []string{"other.example"}, nil, false, time.Now().Add(-time.Minute))
	other := mkCert(t, "x", nil, nil, false, time.Now().Add(time.Hour))
	ee := RecordFor(expired.cert)
	if err := Verify([]*x509.Certificate{expired.cert}, []TLSA{ee}, []string{"mx.example"}, x509.VerifyOptions{}); err != nil {
		t.Fatalf("EE match: %v", err)
	}
	full := TLSA{Usage: 3, Selector: 0, MatchingType: 0, Data: expired.cert.Raw}
	if err := Verify([]*x509.Certificate{expired.cert}, []TLSA{full}, nil, x509.VerifyOptions{}); err != nil {
		t.Fatalf("EE full cert: %v", err)
	}
	if err := Verify([]*x509.Certificate{other.cert}, []TLSA{ee}, []string{"mx.example"}, x509.VerifyOptions{}); !errors.Is(err, ErrNoMatch) {
		t.Fatalf("EE mismatch: %v", err)
	}
	// Only unusable records: no match.
	pkix := ee
	pkix.Usage = UsagePKIXEE
	if err := Verify([]*x509.Certificate{expired.cert}, []TLSA{pkix}, nil, x509.VerifyOptions{}); err == nil {
		t.Fatal("PKIX-EE must not authenticate SMTP")
	}
}

func TestVerifyTA(t *testing.T) {
	ca := mkCert(t, "Test CA", nil, nil, true, time.Now().Add(24*time.Hour))
	leaf := mkCert(t, "mx.example", []string{"mx.example"}, ca, false, time.Now().Add(time.Hour))
	ta := TLSA{Usage: UsageDANETA, Selector: SelectorSPKI, MatchingType: MatchSHA256}
	sum := sha256.Sum256(ca.cert.RawSubjectPublicKeyInfo)
	ta.Data = sum[:]
	chain := []*x509.Certificate{leaf.cert, ca.cert}
	if err := Verify(chain, []TLSA{ta}, []string{"mx.example"}, x509.VerifyOptions{}); err != nil {
		t.Fatalf("TA match: %v", err)
	}
	if err := Verify(chain, []TLSA{ta}, []string{"mx.other"}, x509.VerifyOptions{}); err == nil {
		t.Fatal("TA with a wrong name must fail")
	}
	// The TA must be in the chain the server sent.
	if err := Verify(chain[:1], []TLSA{ta}, []string{"mx.example"}, x509.VerifyOptions{}); err == nil {
		t.Fatal("TA not sent by the server must fail")
	}
	// Expired leaf under DANE-TA fails.
	old := mkCert(t, "mx.example", []string{"mx.example"}, ca, false, time.Now().Add(-time.Minute))
	if err := Verify([]*x509.Certificate{old.cert, ca.cert}, []TLSA{ta}, []string{"mx.example"}, x509.VerifyOptions{}); err == nil {
		t.Fatal("expired leaf under DANE-TA must fail")
	}
}

// fakeDNS answers TLSA and MX queries over UDP like a validating resolver.
func fakeDNS(t *testing.T, ad bool, rcode dnsmessage.RCode, tlsa [][]byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RCode: rcode, AuthenticData: ad, RecursionAvailable: true})
			_ = b.StartQuestions()
			_ = b.Question(q)
			_ = b.StartAnswers()
			if rcode == dnsmessage.RCodeSuccess && uint16(q.Type) == TypeTLSA {
				for _, d := range tlsa {
					_ = b.UnknownResource(dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: dnsmessage.ClassINET, TTL: 60},
						dnsmessage.UnknownResource{Type: q.Type, Data: d})
				}
			}
			out, _ := b.Finish()
			_, _ = pc.WriteTo(out, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestClientLookup(t *testing.T) {
	ctx := context.Background()
	rec, _ := hex.DecodeString("030101" + "aa" + hex.EncodeToString(make([]byte, 31)))
	c := NewClient(fakeDNS(t, true, dnsmessage.RCodeSuccess, [][]byte{rec}))
	recs, secure, err := LookupTLSA(ctx, c, "_25._tcp.mx.example")
	if err != nil || !secure || len(recs) != 1 || recs[0].Usage != 3 || recs[0].Data[0] != 0xaa {
		t.Fatalf("lookup: %v %v %+v", err, secure, recs)
	}
	if ok, err := Secure(ctx, c, "example", TypeMX); err != nil || !ok {
		t.Fatalf("secure: %v %v", ok, err)
	}
	c = NewClient(fakeDNS(t, false, dnsmessage.RCodeSuccess, nil))
	if recs, secure, err := LookupTLSA(ctx, c, "_25._tcp.mx.example"); err != nil || secure || len(recs) != 0 {
		t.Fatalf("insecure empty: %v %v %+v", err, secure, recs)
	}
	c = NewClient(fakeDNS(t, false, dnsmessage.RCodeServerFailure, nil))
	if _, _, err := LookupTLSA(ctx, c, "_25._tcp.mx.example"); !errors.Is(err, ErrServFail) {
		t.Fatalf("servfail: %v", err)
	}
}

// M7: the AD flag is only trusted from loopback or an explicitly configured resolver.
func TestClientTrust(t *testing.T) {
	for _, c := range []struct {
		server, resolvConf string
		trusted            bool
	}{
		{"", "127.0.0.53:53", true},
		{"", "[::1]:53", true},
		{"", "", true}, // falls back to 127.0.0.1
		{"", "192.0.2.1:53", false},
		{"192.0.2.1", "", true}, // explicitly configured
		{"10.0.0.1:5353", "192.0.2.1:53", true},
	} {
		cl := newClient(c.server, func() string { return c.resolvConf })
		if cl.Untrusted == c.trusted {
			t.Errorf("%q/%q: untrusted=%v", c.server, c.resolvConf, cl.Untrusted)
		}
	}
	rec, _ := hex.DecodeString("030101" + hex.EncodeToString(make([]byte, 32)))
	d := &net.Dialer{}
	cl := &Client{Server: fakeDNS(t, true, dnsmessage.RCodeSuccess, [][]byte{rec}), Dial: d.DialContext, Untrusted: true}
	recs, secure, err := LookupTLSA(context.Background(), cl, "_25._tcp.mx.example")
	if err != nil || secure || len(recs) != 1 {
		t.Fatalf("untrusted resolver: AD must be ignored: %v %v %d", err, secure, len(recs))
	}
}

// MX records with compressed names and CNAME chains are parsed.
func TestParseMXAndCNAME(t *testing.T) {
	q := dnsmessage.MustNewName("alias.example.")
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1, Response: true, AuthenticData: true})
	b.EnableCompression()
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: q, Type: dnsmessage.TypeMX, Class: dnsmessage.ClassINET})
	_ = b.StartAnswers()
	mid := dnsmessage.MustNewName("mid.example.")
	realName := dnsmessage.MustNewName("Real.Example.")
	hdr := func(n dnsmessage.Name) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{Name: n, Class: dnsmessage.ClassINET, TTL: 60}
	}
	_ = b.CNAMEResource(hdr(q), dnsmessage.CNAMEResource{CNAME: mid})
	_ = b.CNAMEResource(hdr(mid), dnsmessage.CNAMEResource{CNAME: realName})
	_ = b.MXResource(hdr(realName), dnsmessage.MXResource{Pref: 10, MX: dnsmessage.MustNewName("mx1.real.example.")})
	_ = b.MXResource(hdr(realName), dnsmessage.MXResource{Pref: 20, MX: dnsmessage.MustNewName("mx2.real.example.")})
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		t.Fatal(err)
	}
	a, err := parse(&p, h, "alias.example", TypeMX)
	if err != nil {
		t.Fatal(err)
	}
	if !a.AD || a.Target != "real.example" || len(a.MX) != 2 || a.MX[0].Host != "mx1.real.example." || a.MX[1].Pref != 20 {
		t.Fatalf("parse: %+v %+v", a, a.MX)
	}
}
