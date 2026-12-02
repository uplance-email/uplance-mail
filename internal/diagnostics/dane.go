package diagnostics

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"

	"uplancemail/internal/dane"
	"uplancemail/internal/store"
)

// checkDANE compares the TLSA records at _25._tcp.<MX host> with the
// certificate served on port 25 (RFC 7672). Only DNSSEC-validated records
// count; without any it suggests the "3 1 1" record (internal/acme keeps
// the key across renewals, so it stays valid).
func (s *service) checkDANE(ctx context.Context) Check {
	host := s.mxHost
	name := dane.Name(host, 25)
	c := newCheck("dane-25", groupServer, "DANE (TLSA for port 25)")
	c.Expected = "A DNSSEC-signed TLSA record at " + name + " that matches the certificate on port 25"
	a, err := s.net.DNS.Query(ctx, name, dane.TypeTLSA)
	if err != nil {
		if errors.Is(err, ErrServFail) {
			c.set(Fail, "The resolver answers SERVFAIL for "+name+": the TLSA record is probably bogus (bad DNSSEC). DANE senders cannot deliver.")
			c.Fix = "Fix the zone's DNSSEC signatures, or remove the TLSA record."
			return c
		}
		c.unknownErr("TLSA lookup failed", err)
		return c
	}
	var recs []dane.TLSA
	for _, rr := range a.RRs {
		if r, err := dane.ParseHex(rr.Text); err == nil {
			recs = append(recs, r)
			c.Found = append(c.Found, "TLSA "+r.String())
		}
	}
	if a.AD {
		c.Found = append(c.Found, "AD flag set")
	} else {
		c.Found = append(c.Found, "AD flag not set")
	}
	p, perr := s.probe(ctx, host, 25, modeSMTPStartTLS)
	if perr != nil || p.State == nil || len(p.State.PeerCertificates) == 0 {
		if perr == nil {
			perr = errors.New("no certificate")
		}
		var ne net.Error
		if errors.Is(perr, ErrOffline) || errors.As(perr, &ne) && ne.Timeout() || isDialErr(perr) {
			c.unknownErr(fmt.Sprintf("Cannot connect to %s:25", host), perr)
		} else {
			c.set(Fail, "Port 25 offers no usable TLS: "+errText(perr))
		}
		return c
	}
	chain := p.State.PeerCertificates
	want := dane.RecordFor(chain[0])
	fix := fmt.Sprintf("%s. IN TLSA %s", name, want)
	switch {
	case len(recs) == 0 && !a.AD:
		c.set(Warn, "No DANE: the zone of "+host+" is not DNSSEC-validated, so senders cannot pin the certificate.")
		c.Fix = "Sign the zone with DNSSEC, then publish " + fix
	case len(recs) == 0:
		c.set(Warn, "No TLSA record at "+name+" (optional): DANE senders fall back to opportunistic TLS.")
		c.Fix = fix
	case !a.AD:
		c.set(Warn, "TLSA records exist but are not DNSSEC-validated; senders ignore them.")
		c.Fix = "Sign the zone with DNSSEC (the record should be " + want.String() + ")."
	default:
		if err := dane.Verify(chain, recs, []string{host}, x509.VerifyOptions{CurrentTime: s.net.Now()}); err != nil {
			c.set(Fail, "No TLSA record matches the certificate on port 25: DANE senders defer all mail to you.")
			c.Fix = "Replace the records with " + fix
			return c
		}
		c.Summary = "The TLSA record matches the certificate on port 25."
		if !hasRecord(recs, want) {
			c.set(Warn, "The TLSA record matches, but not as \"3 1 1\" of the current key; it may break at the next renewal.")
			c.Fix = "Add " + fix
		}
	}
	return c
}

func hasRecord(recs []dane.TLSA, want dane.TLSA) bool {
	for _, r := range recs {
		if r.String() == want.String() {
			return true
		}
	}
	return false
}

// checkWKD checks that openpgpkey.<domain> reaches this server for a
// platform domain hosted here (internal/wkd, advanced method).
func (r *domainRun) checkWKD(ctx context.Context) []Check {
	if r.dom == nil || r.dom.Kind != store.DomainPlatform {
		return nil
	}
	host := "openpgpkey." + r.name
	c := newCheck("wkd", groupTLS, "Web Key Directory")
	c.Expected = host + " points to " + r.s.webHost + ", which serves the users' public keys"
	fix := host + ". IN CNAME " + r.s.webHost + "."
	ips, err := r.d.IPs(ctx, host)
	if err != nil {
		c.unknownErr("Lookup of "+host+" failed", err)
		return []Check{c}
	}
	for _, ip := range ips {
		c.Found = append(c.Found, ip.String())
	}
	if len(ips) == 0 {
		c.set(Warn, host+" does not exist (optional): mail apps cannot find your users' keys via WKD.")
		c.Fix = fix
		return []Check{c}
	}
	if !r.isOurHost(ctx, host) {
		c.set(Warn, host+" points elsewhere; WKD lookups do not reach this server.")
		c.Fix = fix
		return []Check{c}
	}
	c.Summary = host + " points to this server."
	return []Check{c}
}
