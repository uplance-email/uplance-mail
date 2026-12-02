// Package dane implements the parts of DANE for SMTP (RFC 7672, RFC 6698)
// that the server needs: TLSA records (parse, print, match a certificate
// chain) and a small DNS client that reads the resolver's AD flag, so only
// DNSSEC-validated records are trusted. internal/outbound verifies remote
// MX hosts with it, internal/acme prints our own record and
// internal/diagnostics compares the published record with the served
// certificate.
package dane

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Certificate usages, selectors and matching types (RFC 6698 2.1).
const (
	UsagePKIXTA  = 0
	UsagePKIXEE  = 1
	UsageDANETA  = 2
	UsageDANEEE  = 3
	SelectorCert = 0
	SelectorSPKI = 1
	MatchFull    = 0
	MatchSHA256  = 1
	MatchSHA512  = 2
)

// TypeTLSA is the DNS RR type number of TLSA.
const TypeTLSA uint16 = 52

// TLSA is one TLSA record.
type TLSA struct {
	Usage        uint8
	Selector     uint8
	MatchingType uint8
	Data         []byte
}

// String renders the record data in zone-file form, e.g. "3 1 1 ab12...".
func (t TLSA) String() string {
	return fmt.Sprintf("%d %d %d %s", t.Usage, t.Selector, t.MatchingType, hex.EncodeToString(t.Data))
}

// Usable reports whether the record can authenticate an SMTP server: RFC
// 7672 3.1 allows only DANE-TA(2) and DANE-EE(3), with a known selector and
// matching type. PKIX usages (0, 1) are unusable for SMTP.
func (t TLSA) Usable() bool {
	if t.Usage != UsageDANETA && t.Usage != UsageDANEEE {
		return false
	}
	if t.Selector != SelectorCert && t.Selector != SelectorSPKI {
		return false
	}
	switch t.MatchingType {
	case MatchFull:
		return len(t.Data) > 0
	case MatchSHA256:
		return len(t.Data) == sha256.Size
	case MatchSHA512:
		return len(t.Data) == sha512.Size
	}
	return false
}

// ParseRData decodes the wire form of a TLSA record's data.
func ParseRData(b []byte) (TLSA, error) {
	if len(b) < 3 {
		return TLSA{}, errors.New("dane: short TLSA record")
	}
	return TLSA{Usage: b[0], Selector: b[1], MatchingType: b[2], Data: append([]byte(nil), b[3:]...)}, nil
}

// ParseHex decodes the record data given as one hex string (the form
// internal/diagnostics' resolver returns for unknown types).
func ParseHex(s string) (TLSA, error) {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return TLSA{}, fmt.Errorf("dane: %w", err)
	}
	return ParseRData(b)
}

// ParseText decodes the zone-file form "3 1 1 <hex>" (spaces inside the
// hex data are allowed).
func ParseText(s string) (TLSA, error) {
	f := strings.Fields(s)
	if len(f) < 4 {
		return TLSA{}, errors.New("dane: want \"usage selector type data\"")
	}
	var nums [3]uint8
	for i := range 3 {
		n, err := strconv.ParseUint(f[i], 10, 8)
		if err != nil {
			return TLSA{}, fmt.Errorf("dane: %w", err)
		}
		nums[i] = uint8(n)
	}
	data, err := hex.DecodeString(strings.Join(f[3:], ""))
	if err != nil {
		return TLSA{}, fmt.Errorf("dane: %w", err)
	}
	return TLSA{Usage: nums[0], Selector: nums[1], MatchingType: nums[2], Data: data}, nil
}

// RecordFor returns the "3 1 1" record (DANE-EE, SPKI, SHA-256) of a
// certificate: it stays valid as long as the key does, across renewals.
func RecordFor(cert *x509.Certificate) TLSA {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return TLSA{Usage: UsageDANEEE, Selector: SelectorSPKI, MatchingType: MatchSHA256, Data: sum[:]}
}

// Name is the TLSA owner name of an SMTP server: _25._tcp.<host>.
func Name(host string, port int) string {
	return "_" + strconv.Itoa(port) + "._tcp." + strings.TrimSuffix(strings.ToLower(host), ".")
}

// Matches reports whether the record's data matches cert under its
// selector and matching type (usage is not looked at).
func (t TLSA) Matches(cert *x509.Certificate) bool {
	var sel []byte
	switch t.Selector {
	case SelectorCert:
		sel = cert.Raw
	case SelectorSPKI:
		sel = cert.RawSubjectPublicKeyInfo
	default:
		return false
	}
	switch t.MatchingType {
	case MatchFull:
		return bytes.Equal(sel, t.Data)
	case MatchSHA256:
		sum := sha256.Sum256(sel)
		return bytes.Equal(sum[:], t.Data)
	case MatchSHA512:
		sum := sha512.Sum512(sel)
		return bytes.Equal(sum[:], t.Data)
	}
	return false
}

// ErrNoMatch is returned by Verify when no usable record matches.
var ErrNoMatch = errors.New("dane: no TLSA record matches the server certificate")

// Verify authenticates a server's certificate chain (leaf first, as sent)
// against TLSA records (RFC 7672 3.1):
//
//   - DANE-EE(3) matches the leaf alone; names and validity dates are
//     ignored, as the RFC requires;
//   - DANE-TA(2) matches a certificate the server sent after the leaf; the
//     leaf must chain to it (validity dates checked) and carry one of names.
//
// Unusable records are skipped; nil records or no usable one is an error.
func Verify(chain []*x509.Certificate, recs []TLSA, names []string, opts x509.VerifyOptions) error {
	if len(chain) == 0 {
		return errors.New("dane: no server certificate")
	}
	leaf := chain[0]
	var taErr error
	for _, r := range recs {
		if !r.Usable() {
			continue
		}
		switch r.Usage {
		case UsageDANEEE:
			if r.Matches(leaf) {
				return nil
			}
		case UsageDANETA:
			for i, c := range chain[1:] {
				if !r.Matches(c) {
					continue
				}
				if err := verifyToTA(leaf, chain[1:i+1], c, names, opts); err != nil {
					taErr = err
					continue
				}
				return nil
			}
		}
	}
	if taErr != nil {
		return taErr
	}
	return ErrNoMatch
}

// verifyToTA checks that leaf chains to ta through inter and names one of names.
func verifyToTA(leaf *x509.Certificate, inter []*x509.Certificate, ta *x509.Certificate, names []string, opts x509.VerifyOptions) error {
	opts.Roots = x509.NewCertPool()
	opts.Roots.AddCert(ta)
	opts.Intermediates = x509.NewCertPool()
	for _, c := range inter {
		opts.Intermediates.AddCert(c)
	}
	opts.DNSName = ""
	if opts.KeyUsages == nil {
		opts.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	}
	if _, err := leaf.Verify(opts); err != nil {
		return fmt.Errorf("dane: DANE-TA chain: %w", err)
	}
	var lastErr error
	for _, n := range names {
		if lastErr = leaf.VerifyHostname(strings.TrimSuffix(n, ".")); lastErr == nil {
			return nil
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no reference name")
	}
	return fmt.Errorf("dane: DANE-TA name check: %w", lastErr)
}
