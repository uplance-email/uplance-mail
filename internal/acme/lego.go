package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/lego"
	legolog "github.com/go-acme/lego/v4/log"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/registration"
)

var keyTypes = map[string]certcrypto.KeyType{
	"ec256":   certcrypto.EC256,
	"ec384":   certcrypto.EC384,
	"rsa2048": certcrypto.RSA2048,
	"rsa4096": certcrypto.RSA4096,
}

// legoIssuer is the real issuer: lego against the configured CA, answering
// HTTP-01 through the Provider's route or DNS-01 through Cloudflare.
type legoIssuer struct {
	p *Provider
}

var legoLogOnce sync.Once

func newLegoIssuer(p *Provider) *legoIssuer {
	// lego logs through its own package-level logger; route it into ours.
	legoLogOnce.Do(func() { legolog.Logger = slog.NewLogLogger(p.log.With("lib", "lego").Handler(), slog.LevelInfo) })
	return &legoIssuer{p: p}
}

// account implements registration.User.
type account struct {
	Email        string                 `json:"email,omitempty"`
	Registration *registration.Resource `json:"registration,omitempty"`
	key          crypto.PrivateKey
}

func (a *account) GetEmail() string                        { return a.Email }
func (a *account) GetRegistration() *registration.Resource { return a.Registration }
func (a *account) GetPrivateKey() crypto.PrivateKey        { return a.key }

// loadAccount reads (or creates) the account key and the registration.
func loadAccount(f files, email string) (*account, error) {
	acct := &account{}
	if b, err := os.ReadFile(f.path(fileAccount)); err == nil {
		if err := json.Unmarshal(b, acct); err != nil {
			return nil, fmt.Errorf("acme: %s: %w", fileAccount, err)
		}
	}
	if acct.Email != email {
		// A new contact address: register again (the CA returns the
		// existing account for the same key and updates nothing else).
		acct.Email, acct.Registration = email, nil
	}
	keyPEM, err := os.ReadFile(f.path(fileAccountKey))
	switch {
	case err == nil:
		if acct.key, err = certcrypto.ParsePEMPrivateKey(keyPEM); err != nil {
			return nil, fmt.Errorf("acme: %s: %w", fileAccountKey, err)
		}
	case errors.Is(err, os.ErrNotExist):
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		if err := writeFileAtomic(f.path(fileAccountKey), certcrypto.PEMEncode(k)); err != nil {
			return nil, err
		}
		acct.key, acct.Registration = k, nil
	default:
		return nil, fmt.Errorf("acme: %w", err)
	}
	return acct, nil
}

func saveAccount(f files, acct *account) error {
	b, err := json.MarshalIndent(acct, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(f.path(fileAccount), b)
}

func (l *legoIssuer) Obtain(ctx context.Context, domains []string) ([]byte, []byte, error) {
	o, f := l.p.opts, l.p.files
	acct, err := loadAccount(f, o.Email)
	if err != nil {
		return nil, nil, err
	}
	cfg := lego.NewConfig(acct)
	cfg.CADirURL = o.CAURL
	cfg.UserAgent = "uplancemail"
	cfg.Certificate.KeyType = keyTypes[o.KeyType]
	cfg.Certificate.Timeout = 2 * time.Minute
	client, err := lego.NewClient(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("acme: %w", err)
	}
	switch o.Challenge {
	case ChallengeDNS:
		cf := cloudflare.NewDefaultConfig()
		cf.AuthToken, cf.ZoneToken = o.CFToken, o.CFZoneToken
		dns, err := cloudflare.NewDNSProviderConfig(cf)
		if err != nil {
			return nil, nil, fmt.Errorf("acme: %w", err)
		}
		err = client.Challenge.SetDNS01Provider(dns)
		if err != nil {
			return nil, nil, fmt.Errorf("acme: %w", err)
		}
	default:
		if err := client.Challenge.SetHTTP01Provider(l.p); err != nil {
			return nil, nil, fmt.Errorf("acme: %w", err)
		}
	}
	if acct.Registration == nil {
		reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, nil, fmt.Errorf("acme: register account: %w", err)
		}
		acct.Registration = reg
		if err := saveAccount(f, acct); err != nil {
			return nil, nil, err
		}
		l.p.log.Info("acme: account registered", "uri", reg.URI, "email", o.Email)
	}
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	// Reuse the key so the DANE record stays valid (dane.go).
	key, _ := l.p.renewalKey(ctx)
	res, err := client.Certificate.Obtain(certificate.ObtainRequest{Domains: domains, Bundle: true, PrivateKey: key})
	if err != nil {
		if strings.Contains(err.Error(), "accountDoesNotExist") || strings.Contains(err.Error(), "unauthorized: account") {
			// The CA forgot the account (or it was deactivated): register
			// again on the next attempt.
			_ = os.Remove(f.path(fileAccount))
		}
		return nil, nil, fmt.Errorf("acme: obtain: %w", err)
	}
	return res.Certificate, res.PrivateKey, nil
}
