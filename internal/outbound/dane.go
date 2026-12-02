package outbound

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"

	"uplancemail/internal/dane"
)

// DANE for outbound SMTP (RFC 7672).
//
// With DANE on, the MX RRset comes from the validating resolver itself, and
// mail goes to exactly those hosts; the system resolver is not asked for MX,
// so a spoofed MX answer there cannot strip DANE (it would point to a host
// without TLSA records). When that MX RRset is DNSSEC-validated (AD flag) the
// TLSA records at _25._tcp.<mx host> are looked up, also DNSSEC-validated.
// If the MX host is a CNAME and the CNAME chain is validated, the TLSA
// records of the expanded name are used first, then those of the MX name
// (RFC 7672 2.2.2); both are reference names for the certificate. If any exist, that MX is only used
// over STARTTLS, and with usable records (DANE-TA(2), DANE-EE(3)) the
// certificate must match them instead of WebPKI; a missing STARTTLS, a
// failed handshake or a mismatch defers the recipient (4.7.5) and never
// falls back to plaintext or unverified TLS. A failed TLSA lookup skips
// that MX host. Without DNSSEC or TLSA records delivery is unchanged
// (opportunistic TLS, MTA-STS where published). DANE takes precedence over
// MTA-STS (RFC 8461 2).
//
// UPLANCEMAIL_OUTBOUND_DANE=false switches it off; the resolver is
// UPLANCEMAIL_OUTBOUND_DNS_SERVER, else UPLANCEMAIL_INBOUND_DNS_SERVER, else
// the first nameserver of /etc/resolv.conf, whose AD flag is only trusted
// on loopback (dane.NewClient). A resolver that does not validate never
// sets AD, so DANE then simply never applies.

// resultTLSAInvalid is the TLS-RPT failure type for a DANE mismatch (RFC 8460 4.3.2).
const resultTLSAInvalid = "tlsa-invalid"

// daneState is the DANE requirement for one MX host; nil = none.
type daneState struct {
	usable []dane.TLSA // the records that can authenticate; empty = TLS without authentication
	names  []string    // reference names for DANE-TA (the CNAME-expanded name, then the MX host)
}

// daneMX looks up the MX RRset of domain at the validating resolver and
// reports whether it is DNSSEC-validated. The hosts delivered to must come
// from this same answer, never from another resolver.
func (n netDeps) daneMX(ctx context.Context, domain string) ([]*net.MX, bool, error) {
	a, err := n.dane.Query(ctx, domain, dane.TypeMX)
	if err != nil {
		return nil, false, err
	}
	return a.MX, a.AD, nil
}

// typeA is the DNS RR type number of A.
const typeA uint16 = 1

// expand returns the CNAME-expanded name of host when the chain is
// DNSSEC-validated, else "" (RFC 7672 2.2.2). Errors just mean "no
// expansion": the original name is always tried.
func (n netDeps) expand(ctx context.Context, host string) string {
	a, err := n.dane.Query(ctx, host, typeA) // the answer carries the CNAME chain
	if err != nil || !a.AD || a.Target == "" || a.Target == host {
		return ""
	}
	return a.Target
}

// daneFor looks up the TLSA records of host: first at its secure CNAME
// expansion, then at host itself. A non-nil outcome means a lookup failed
// and the host must be skipped (RFC 7672 2.2.2).
func (n netDeps) daneFor(ctx context.Context, host string) (*daneState, *outcome) {
	names := []string{host}
	if exp := n.expand(ctx, host); exp != "" {
		names = []string{exp, host}
	}
	for _, name := range names {
		recs, secure, err := dane.LookupTLSA(ctx, n.dane, dane.Name(name, 25))
		if err != nil {
			o := tempFail("4.7.5", "DANE: TLSA lookup for %s failed: %s", name, oneLine(err.Error()))
			return nil, &o
		}
		if !secure || len(recs) == 0 {
			continue
		}
		st := &daneState{names: names}
		for _, r := range recs {
			if r.Usable() {
				st.usable = append(st.usable, r)
			}
		}
		return st, nil
	}
	return nil, nil
}

// verify authenticates the server certificate against the TLSA records.
// The reference names are the MX host and its secure CNAME expansion (RFC
// 7672 3.2.2).
func (d *daneState) verify(cs tls.ConnectionState, host string) error {
	if len(d.usable) == 0 {
		return nil
	}
	if len(cs.PeerCertificates) == 0 {
		return errors.New("no server certificate")
	}
	names := d.names
	if len(names) == 0 {
		names = []string{host}
	}
	return dane.Verify(cs.PeerCertificates, d.usable, names, x509.VerifyOptions{})
}
