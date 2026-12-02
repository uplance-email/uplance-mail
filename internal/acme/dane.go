package acme

// DANE for inbound SMTP (RFC 7672, docs/E2EE.md stage D).
//
// Senders that do DANE pin our key through a "3 1 1" TLSA record at
// _25._tcp.<hostname> (SHA-256 of the SubjectPublicKeyInfo). So that the
// record survives renewals, every renewal reuses the private key of the
// current certificate (cert.key) as long as it has the configured key type.
//
// Rotation without breaking DANE ("current + next"):
//
//  1. POST /api/admin/dane/next-key creates <ca dir>/cert.next.key and
//     returns its record. Publish it next to the current one (two TLSA
//     records at the same name).
//  2. Wait at least twice the TLSA TTL, then force a renewal (or wait for
//     the next one): it uses cert.next.key, which then becomes cert.key.
//     A renewal only switches when cert.next.key is at least 48 h old and a
//     DNSSEC-validated TLSA lookup of _25._tcp.<hostname> shows its "3 1 1"
//     record; until then it keeps the current key and logs why.
//  3. Remove the old record (GET /api/admin/dane/tlsa shows which is which).
//
// Changing UPLANCEMAIL_ACME_KEY_TYPE also changes the key at the next
// renewal; publish the new record first in the same way.
//
// Routes (admin):
//
//	GET  /api/admin/dane/tlsa       {name, records: [{key, record, zone}]} for the served certificate (any tls-mode)
//	POST /api/admin/dane/next-key   create (or show) the next key (tls-mode acme only)

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"

	"uplancemail/internal/app"
	"uplancemail/internal/dane"
	"uplancemail/internal/httpapi"
)

const fileNextKey = "cert.next.key"

// nextKeyMinAge is how long cert.next.key must exist before a renewal uses
// it: at least twice a usual TLSA TTL, so that senders' caches hold the new
// record.
const nextKeyMinAge = 48 * time.Hour

// keyMatches reports whether k has the key type typ (keyTypes).
func keyMatches(k crypto.PrivateKey, typ string) bool {
	switch k := k.(type) {
	case *ecdsa.PrivateKey:
		return typ == "ec256" && k.Curve == elliptic.P256() || typ == "ec384" && k.Curve == elliptic.P384()
	case *rsa.PrivateKey:
		return typ == "rsa2048" && k.N.BitLen() == 2048 || typ == "rsa4096" && k.N.BitLen() == 4096
	}
	return false
}

// readKey parses a PEM private key file.
func (f files) readKey(name string) (crypto.PrivateKey, error) {
	b, err := os.ReadFile(f.path(name))
	if err != nil {
		return nil, err
	}
	return certcrypto.ParsePEMPrivateKey(b)
}

// renewalKey is the key the next order uses: cert.next.key when it is ready
// (nextKeyReady), else the current certificate's key when it has the
// configured type, else cert.next.key when present (the record changes
// anyway), else nil (lego generates a fresh one).
func (p *Provider) renewalKey(ctx context.Context) (k crypto.PrivateKey, next bool) {
	typ := p.opts.KeyType
	if typ == "" {
		typ = "ec256"
	}
	var pending crypto.PrivateKey
	if k, err := p.files.readKey(fileNextKey); err == nil {
		if !keyMatches(k, typ) {
			p.log.Warn("acme: cert.next.key does not match the configured key type; ignoring it", "keyType", typ)
		} else if why := p.nextKeyReady(ctx, k); why != "" {
			pending = k
			p.log.Warn("acme: DANE key rollover: not switching to cert.next.key yet; keeping the current key", "reason", why)
		} else {
			return k, true
		}
	}
	if k, err := p.files.readKey(fileCertKey); err == nil && keyMatches(k, typ) {
		return k, false
	}
	if pending != nil {
		return pending, true
	}
	return nil, false
}

// nextKeyReady says why cert.next.key must not be used yet ("" = ready):
// the file must be nextKeyMinAge old and its "3 1 1" record must be
// published at _25._tcp.<hostname>, seen through a DNSSEC-validated answer.
func (p *Provider) nextKeyReady(ctx context.Context, k crypto.PrivateKey) string {
	fi, err := os.Stat(p.files.path(fileNextKey))
	if err != nil {
		return err.Error()
	}
	if age := p.now().Sub(fi.ModTime()); age < nextKeyMinAge {
		return fmt.Sprintf("cert.next.key is %s old, want at least %s", age.Round(time.Minute), nextKeyMinAge)
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return "cert.next.key is not a signing key"
	}
	want, err := spkiRecord(s.Public())
	if err != nil {
		return err.Error()
	}
	if p.dns == nil || len(p.opts.Domains) == 0 {
		return "no DNS resolver to check the TLSA record"
	}
	name := dane.Name(p.opts.Domains[0], 25)
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	recs, secure, err := dane.LookupTLSA(ctx, p.dns, name)
	switch {
	case err != nil:
		return fmt.Sprintf("TLSA lookup of %s failed: %v", name, err)
	case !secure:
		return fmt.Sprintf("the TLSA answer for %s is not DNSSEC-validated", name)
	}
	for _, r := range recs {
		if r.String() == want.String() {
			return ""
		}
	}
	return fmt.Sprintf("the next record %q is not published at %s", want.String(), name)
}

// nextKey returns the pending next key, creating it if needed.
func (p *Provider) nextKey() (crypto.PrivateKey, error) {
	if k, err := p.files.readKey(fileNextKey); err == nil {
		return k, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	typ := p.opts.KeyType
	if typ == "" {
		typ = "ec256"
	}
	k, err := certcrypto.GeneratePrivateKey(keyTypes[typ])
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomic(p.files.path(fileNextKey), certcrypto.PEMEncode(k)); err != nil {
		return nil, err
	}
	return k, nil
}

// TLSARecord is one record for the admin helper.
type TLSARecord struct {
	Key    string `json:"key"`    // "current" or "next"
	Record string `json:"record"` // "3 1 1 <hex>"
	Zone   string `json:"zone"`   // zone-file line
}

// TLSAInfo is the response of the admin helper.
type TLSAInfo struct {
	Name    string       `json:"name"`
	Records []TLSARecord `json:"records"`
}

func spkiRecord(pub crypto.PublicKey) (dane.TLSA, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return dane.TLSA{}, err
	}
	return dane.RecordFor(&x509.Certificate{RawSubjectPublicKeyInfo: der}), nil
}

// spkiMatches reports whether pub is the public key of cert.
func spkiMatches(pub crypto.PublicKey, cert *x509.Certificate) bool {
	r, err := spkiRecord(pub)
	return err == nil && r.Matches(cert)
}

func zoneLine(name string, r dane.TLSA) string {
	return fmt.Sprintf("%s. 3600 IN TLSA %s", name, r)
}

// tlsaInfo describes the records for the served certificate and, with
// tls-mode acme, the pending next key.
func tlsaInfo(a *app.App) (*TLSAInfo, error) {
	host := a.Cfg.Hostname
	info := &TLSAInfo{Name: dane.Name(host, 25), Records: []TLSARecord{}}
	if a.TLS == nil {
		return nil, errors.New("no TLS certificate is configured")
	}
	cfg := a.TLS.TLSConfig()
	var cert *tls.Certificate
	if cfg.GetCertificate != nil {
		c, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: host})
		if err != nil {
			return nil, err
		}
		cert = c
	} else if len(cfg.Certificates) > 0 {
		cert = &cfg.Certificates[0]
	}
	if cert == nil || len(cert.Certificate) == 0 {
		return nil, errors.New("no TLS certificate is configured")
	}
	leaf := cert.Leaf
	if leaf == nil {
		var err error
		if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return nil, err
		}
	}
	r := dane.RecordFor(leaf)
	info.Records = append(info.Records, TLSARecord{Key: "current", Record: r.String(), Zone: zoneLine(info.Name, r)})
	if p, ok := a.TLS.(*Provider); ok {
		if k, err := p.files.readKey(fileNextKey); err == nil {
			if s, ok := k.(crypto.Signer); ok {
				if nr, err := spkiRecord(s.Public()); err == nil && nr.String() != r.String() {
					info.Records = append(info.Records, TLSARecord{Key: "next", Record: nr.String(), Zone: zoneLine(info.Name, nr)})
				}
			}
		}
	}
	return info, nil
}

func registerDANE(a *app.App) {
	a.API.Admin("GET /api/admin/dane/tlsa", func(w http.ResponseWriter, r *http.Request) error {
		info, err := tlsaInfo(a)
		if err != nil {
			return err
		}
		httpapi.JSON(w, http.StatusOK, info)
		return nil
	})
	a.API.Admin("POST /api/admin/dane/next-key", func(w http.ResponseWriter, r *http.Request) error {
		p, ok := a.TLS.(*Provider)
		if !ok {
			return httpapi.Invalid(map[string]string{"tlsMode": "Key rotation is only managed with tls-mode acme"})
		}
		if _, err := p.nextKey(); err != nil {
			return err
		}
		info, err := tlsaInfo(a)
		if err != nil {
			return err
		}
		httpapi.JSON(w, http.StatusOK, info)
		return nil
	})
}
