package inbound

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/emersion/go-msgauth/dkim"
)

// A signature is credited to the domain whose key verified it. A d= with a
// character UTS46 maps away (soft hyphen) looks its key up at the raw
// punycode name and must not be credited to the mapped domain, which would
// align it with a From at paypal.com.
func TestDKIMCreditsTheLookedUpDomain(t *testing.T) {
	const lookedUp = "xn--paypal-dja.com" // pay\u00adpal.com, raw punycode
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dns := newFakeDNS()
	dns.txt["sel._domainkey."+lookedUp] = []string{"v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(pub)}
	msg := "From: <billing@paypal.com>\r\nTo: <a@example.test>\r\nSubject: x\r\n\r\nhi\r\n"
	var b bytes.Buffer
	if err := dkim.Sign(&b, strings.NewReader(msg), &dkim.SignOptions{Domain: "pay\u00adpal.com", Selector: "sel", Signer: priv}); err != nil {
		t.Fatal(err)
	}
	raw := b.String()
	sigs := verifyDKIM(context.Background(), dns, strings.NewReader(raw), []string{raw[:strings.Index(raw, "\r\nFrom:")]})
	if len(sigs) != 1 {
		t.Fatalf("signatures: %+v", sigs)
	}
	t.Logf("sig %+v", sigs[0])
	if sigs[0].Domain == "paypal.com" {
		t.Fatalf("credited to the mapped domain: %+v", sigs[0])
	}
	if sigs[0].Result == "pass" && sigs[0].Domain != lookedUp {
		t.Fatalf("passing signature credited to %q, want %q", sigs[0].Domain, lookedUp)
	}
}
