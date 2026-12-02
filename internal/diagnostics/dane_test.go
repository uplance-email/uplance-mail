package diagnostics

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/dane"
)

func TestServerDANE(t *testing.T) {
	s := start(t)
	serverFixture(t, s, s.fn.now.Add(60*24*time.Hour))
	_, cert := testPKI(t, s.fn.now.Add(60*24*time.Hour), "mail.test")
	s.fn.handle("mail.test:25", smtpServer(&cert, true, 550))
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	want := dane.RecordFor(leaf)
	name := "_25._tcp.mail.test"
	ctx := context.Background()
	rec := func(r dane.TLSA) RR {
		return RR{Text: hex.EncodeToString(append([]byte{r.Usage, r.Selector, r.MatchingType}, r.Data...))}
	}

	// Unsigned zone, no record: warn with the record in Fix.
	s.refreshNet()
	c := wantStatus(t, s.svc.CheckServer(ctx), "dane-25", Warn)
	if !strings.Contains(c.Fix, name+". IN TLSA "+want.String()) {
		t.Fatalf("fix %q", c.Fix)
	}
	// Signed, no record.
	s.fn.dns.Secure(name, true)
	s.refreshNet()
	if c := wantStatus(t, s.svc.CheckServer(ctx), "dane-25", Warn); !strings.Contains(c.Fix, want.String()) {
		t.Fatalf("fix %q", c.Fix)
	}
	// Signed and matching.
	s.fn.dns.Set(name, dane.TypeTLSA, rec(want))
	s.refreshNet()
	wantStatus(t, s.svc.CheckServer(ctx), "dane-25", OK)
	// Signed and wrong.
	bad := want
	bad.Data = make([]byte, 32)
	s.fn.dns.Set(name, dane.TypeTLSA, rec(bad))
	s.refreshNet()
	if c := wantStatus(t, s.svc.CheckServer(ctx), "dane-25", Fail); !strings.Contains(c.Fix, want.String()) {
		t.Fatalf("fix %q", c.Fix)
	}
	// Bogus answer.
	s.fn.dns.FailType(name, dane.TypeTLSA, ErrServFail)
	s.refreshNet()
	wantStatus(t, s.svc.CheckServer(ctx), "dane-25", Fail)
}

func TestDomainWKD(t *testing.T) {
	s := start(t)
	d := goodZone(t, s, "wkd.example")
	s.refreshNet()
	wantStatus(t, s.svc.CheckDomain(context.Background(), d.Name, d), "wkd", OK)
	s.fn.dns.Set("openpgpkey.wkd.example", TypeA, RR{Text: "198.51.100.7"})
	s.refreshNet()
	if c := wantStatus(t, s.svc.CheckDomain(context.Background(), d.Name, d), "wkd", Warn); c.Fix != "openpgpkey.wkd.example. IN CNAME "+s.svc.webHost+"." {
		t.Fatalf("fix %q", c.Fix)
	}
}
