// Package acme obtains and renews the certificate for the mail listeners
// (SMTP STARTTLS, submission, IMAP) from an ACME CA (Let's Encrypt by
// default) with github.com/go-acme/lego/v4. Owner: the "outbound" feature
// agent. Behind a reverse proxy (Docker/Coolify) the proxy terminates HTTPS
// for the web UI with its own certificate; with native HTTPS
// (UPLANCEMAIL_HTTPS_ADDR, internal/app/https.go) the same certificate also
// serves the web UI, so it must list every web host name.
//
// It plugs in twice:
//
//   - as the tls-mode "acme" (tlsprov.Register): the factory loads the stored
//     certificate (or a self-signed stand-in until the first issuance) and
//     returns a Provider whose TLSConfig uses GetCertificate, so the mail
//     listeners pick up renewals without a restart;
//   - as the module "acme" (app.Register): Init registers the public route
//     GET /.well-known/acme-challenge/{token} (HTTP-01 answers), Start runs
//     the background loop that issues and renews (never when Offline()).
//
// One certificate covers UPLANCEMAIL_HOSTNAME plus UPLANCEMAIL_ACME_DOMAINS.
// It is renewed when less than RENEW_BEFORE (default 30 days) or a third of
// its lifetime is left, whichever comes first (short-lived certificates).
// Failures back off 2m, 10m, 30m, 1h, 3h, 6h, then every 12h; the backoff
// state is persisted so a crash loop cannot hammer the CA, and a rateLimited
// answer waits at least its Retry-After (minimum 1h).
//
// Files (mode 0600, directory 0700), one directory per CA so staging and
// production never mix:
//
//	<data>/acme/<ca host>/account.key   ACME account key (ECDSA P-256, PEM)
//	<data>/acme/<ca host>/account.json  email + registration URI
//	<data>/acme/<ca host>/cert.pem      certificate + chain (PEM)
//	<data>/acme/<ca host>/cert.key      certificate private key (PEM)
//	<data>/acme/<ca host>/state.json    retry/backoff state
//
// Environment (all optional except as noted):
//
//	UPLANCEMAIL_ACME_EMAIL           contact address for the ACME account
//	UPLANCEMAIL_ACME_DOMAINS         extra SANs, comma or space separated (e.g. mail.casacloner.com)
//	UPLANCEMAIL_ACME_CHALLENGE       http-01 or dns-01 (default: dns-01 when a Cloudflare token is set, else http-01)
//	UPLANCEMAIL_ACME_CF_API_TOKEN    Cloudflare API token with Zone:Read + DNS:Edit on every zone (dns-01)
//	UPLANCEMAIL_ACME_CF_ZONE_TOKEN   optional separate Zone:Read token (dns-01)
//	UPLANCEMAIL_ACME_STAGING         1 = Let's Encrypt staging CA (untrusted certificates, generous limits)
//	UPLANCEMAIL_ACME_CA_URL          any other ACME directory URL (overrides STAGING)
//	UPLANCEMAIL_ACME_RENEW_BEFORE    renewal window, Go duration or days ("30d", "720h"); default 30d
//	UPLANCEMAIL_ACME_KEY_TYPE        ec256 (default), ec384, rsa2048, rsa4096
//
// HTTP-01 needs http://<every name>/.well-known/acme-challenge/ to reach our
// HTTP listener: through the proxy in Docker (Caddy forwards the path), or
// directly on port 80 with native HTTPS, where the HTTP listener answers
// challenges and redirects everything else to https://.
//
// Names beyond the configured ones come from tlsprov.ExtraNames sources
// (Provider.AddNames); an order that includes them and fails is retried
// with the configured names only (extra names again after a day). Tests
// never contact a CA: the issuer is an interface with a fake.
package acme

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-acme/lego/v4/lego"

	"uplancemail/internal/app"
	"uplancemail/internal/config"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/tlsprov"
)

const (
	envEmail       = "UPLANCEMAIL_ACME_EMAIL"
	envDomains     = "UPLANCEMAIL_ACME_DOMAINS"
	envChallenge   = "UPLANCEMAIL_ACME_CHALLENGE"
	envCFToken     = "UPLANCEMAIL_ACME_CF_API_TOKEN"
	envCFZoneToken = "UPLANCEMAIL_ACME_CF_ZONE_TOKEN"
	envStaging     = "UPLANCEMAIL_ACME_STAGING"
	envCAURL       = "UPLANCEMAIL_ACME_CA_URL"
	envRenewBefore = "UPLANCEMAIL_ACME_RENEW_BEFORE"
	envKeyType     = "UPLANCEMAIL_ACME_KEY_TYPE"

	// The validating resolver for the DANE next-key check (dane.go), the
	// same one outbound DANE uses.
	envOutboundDNS = "UPLANCEMAIL_OUTBOUND_DNS_SERVER"
	envInboundDNS  = "UPLANCEMAIL_INBOUND_DNS_SERVER"
)

// Challenge types.
const (
	ChallengeHTTP = "http-01"
	ChallengeDNS  = "dns-01"
)

func init() {
	tlsprov.Register("acme", func(p tlsprov.Params) (tlsprov.Provider, error) { return New(p) })
	app.Register(app.Module{
		Name: "acme",
		Init: func(a *app.App) error {
			registerDANE(a) // dane.go: TLSA helper for any tls-mode
			p, ok := a.TLS.(*Provider)
			if !ok {
				return nil // another tls-mode: nothing to answer
			}
			if a.ServesHTTPS() && p.opts.Challenge == ChallengeHTTP {
				if !config.Enabled(a.Cfg.HTTPAddr) {
					return fmt.Errorf("acme: http-01 with %s needs UPLANCEMAIL_HTTP_ADDR (port 80) for the challenges", app.EnvHTTPSAddr)
				}
				if _, port, _ := net.SplitHostPort(a.Cfg.HTTPAddr); port != "80" && !a.Cfg.IsDev() {
					p.log.Warn("acme: Let's Encrypt validates http-01 on port 80; UPLANCEMAIL_HTTP_ADDR must be reachable there", "addr", a.Cfg.HTTPAddr)
				}
			}
			// Hook for customer domains (not wired here: the domains module owns
			// the list and knows when a domain is verified). With native HTTPS
			// the mta-sts.<domain> host of every hosted domain needs a name on
			// this certificate; behind a proxy the proxy holds those
			// certificates. The domains module adds them from its own Init,
			// without importing this package:
			//
			//	if n, ok := a.TLS.(tlsprov.ExtraNames); ok && a.ServesHTTPS() {
			//		n.AddNames(func(ctx context.Context) []string {
			//			hosts, err := MTASTSHosts(ctx, a.Store)
			//			if err != nil {
			//				return nil
			//			}
			//			var names []string
			//			for _, h := range hosts {
			//				if h.DNS == "ok" { // DNS points here, else the order fails
			//					names = append(names, h.Host)
			//				}
			//			}
			//			return names
			//		})
			//	}
			//
			// and calls n.Refresh() after a domain was verified or its DNS check
			// turned ok. Until then list the platform domains' web hosts
			// (mta-sts.*, autoconfig.*, mail.*) in UPLANCEMAIL_ACME_DOMAINS.
			a.API.Public("GET "+challengePrefix+"{token}", p.serveChallenge)
			addWebHosts(a, p)
			return nil
		},
		Start: func(ctx context.Context, a *app.App) error {
			p, ok := a.TLS.(*Provider)
			if !ok {
				return nil
			}
			if a.Cfg.Offline() {
				p.log.Info("acme: offline, not contacting the CA; serving the stored or a self-signed certificate")
				return nil
			}
			if p.issuer == nil {
				p.issuer = newLegoIssuer(p)
			}
			a.Go("acme", func() error { p.run(ctx); return nil })
			return nil
		},
	})
}

const challengePrefix = "/.well-known/acme-challenge/"

// addWebHosts puts the web app's own host names on the certificate with
// native HTTPS: the host of the public URL (e.g. uplance.email when the
// server's hostname is mail.uplance.cloud) and a former web host that only
// redirects now (each of UPLANCEMAIL_WEB_REDIRECT_FROM). They are extra names: an
// order that fails because one of them does not point here yet is retried
// without it. List them in UPLANCEMAIL_ACME_DOMAINS as well to make them
// part of every order.
func addWebHosts(a *app.App, p *Provider) {
	if !a.ServesHTTPS() {
		return // behind a proxy the proxy holds the web certificates
	}
	var names []string
	for _, h := range append([]string{config.PublicHost(a.Cfg.PublicURL)}, a.Cfg.WebRedirectHosts()...) {
		if h == "" || h == "localhost" || net.ParseIP(h) != nil || validName(h, p.opts.Challenge) != nil {
			continue
		}
		names = append(names, h)
	}
	if len(names) > 0 {
		p.AddNames(func(context.Context) []string { return names })
	}
}

// serveChallenge answers an HTTP-01 validation request with the key
// authorization lego handed to Present.
func (p *Provider) serveChallenge(w http.ResponseWriter, r *http.Request) error {
	keyAuth, ok := p.keyAuth(r.PathValue("token"))
	if !ok {
		return httpapi.ErrNotFound
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, err := io.WriteString(w, keyAuth)
	return err
}

// Options are the provider's settings, read from UPLANCEMAIL_ACME_*.
type Options struct {
	Domains     []string // certificate names; the first is the hostname
	Email       string
	Challenge   string // ChallengeHTTP or ChallengeDNS
	CFToken     string
	CFZoneToken string
	CAURL       string
	RenewBefore time.Duration
	KeyType     string
	DNSServer   string // validating resolver for the DANE key rollover check; "" = resolv.conf (dane.NewClient)
}

func loadOptions(hostname string, getenv func(string) string) (Options, error) {
	get := func(k string) string { return strings.TrimSpace(getenv(k)) }
	o := Options{
		Email:       get(envEmail),
		CFToken:     get(envCFToken),
		CFZoneToken: get(envCFZoneToken),
		CAURL:       lego.LEDirectoryProduction,
		RenewBefore: 30 * 24 * time.Hour,
		KeyType:     "ec256",
		DNSServer:   get(envOutboundDNS),
	}
	if o.DNSServer == "" {
		o.DNSServer = get(envInboundDNS)
	}
	if v := get(envStaging); v == "1" || strings.EqualFold(v, "true") {
		o.CAURL = lego.LEDirectoryStaging
	}
	if v := get(envCAURL); v != "" {
		u, err := url.Parse(v)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return o, fmt.Errorf("acme: %s: want an https:// ACME directory URL", envCAURL)
		}
		o.CAURL = v
	}
	if v := get(envRenewBefore); v != "" {
		d, err := parseDays(v)
		if err != nil || d < time.Hour {
			return o, fmt.Errorf("acme: %s: want a duration of at least 1h like 30d or 720h", envRenewBefore)
		}
		o.RenewBefore = d
	}
	if v := strings.ToLower(get(envKeyType)); v != "" {
		if _, ok := keyTypes[v]; !ok {
			return o, fmt.Errorf("acme: %s: want ec256, ec384, rsa2048 or rsa4096", envKeyType)
		}
		o.KeyType = v
	}
	switch v := strings.ToLower(get(envChallenge)); v {
	case "":
		o.Challenge = ChallengeHTTP
		if o.CFToken != "" {
			o.Challenge = ChallengeDNS
		}
	case "http", ChallengeHTTP:
		o.Challenge = ChallengeHTTP
	case "dns", ChallengeDNS:
		o.Challenge = ChallengeDNS
	default:
		return o, fmt.Errorf("acme: %s: want http-01 or dns-01", envChallenge)
	}
	if o.Challenge == ChallengeDNS && o.CFToken == "" {
		return o, fmt.Errorf("acme: dns-01 needs %s (Cloudflare token with Zone:Read and DNS:Edit)", envCFToken)
	}
	names := append([]string{hostname}, strings.FieldsFunc(get(envDomains), func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == ';'
	})...)
	seen := map[string]bool{}
	for _, n := range names {
		n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
		if n == "" || seen[n] {
			continue
		}
		if err := validName(n, o.Challenge); err != nil {
			return o, err
		}
		seen[n] = true
		o.Domains = append(o.Domains, n)
	}
	return o, nil
}

// validName accepts public DNS names; wildcards only with dns-01.
func validName(n, challenge string) error {
	base := n
	if rest, ok := strings.CutPrefix(n, "*."); ok {
		if challenge != ChallengeDNS {
			return fmt.Errorf("acme: %q: wildcard names need dns-01", n)
		}
		base = rest
	}
	if !strings.Contains(base, ".") || len(base) > 253 || strings.HasSuffix(base, ".localhost") || strings.HasSuffix(base, ".test") {
		return fmt.Errorf("acme: %q is not a public DNS name a CA can validate", n)
	}
	for _, label := range strings.Split(base, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("acme: %q is not a valid DNS name", n)
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return fmt.Errorf("acme: %q is not a valid DNS name (IDNs must be given as xn--)", n)
			}
		}
	}
	return nil
}

// parseDays parses a Go duration or a whole number of days ("30d").
func parseDays(v string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(v, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil || days < 0 {
			return 0, fmt.Errorf("bad days %q", v)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	return time.ParseDuration(v)
}
