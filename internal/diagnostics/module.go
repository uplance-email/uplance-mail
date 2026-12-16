// Package diagnostics checks that mail for the platform actually works:
// the DNS of a domain (MX, SPF, DKIM, DMARC, MTA-STS, TLS-RPT, reverse DNS,
// CAA, DNSSEC), the mail server itself (hostname and FCrDNS, certificates on
// 25/465/587/143/993, open relay self-test, outbound port 25, HELO SPF, DKIM
// keys, queue, disk, clamd, resolver, clock) and the server's IPs and
// domains against DNS blocklists (hourly in the background + on demand,
// with history and a "diagnostics.blocklisted" bus event to every admin when
// a new listing appears; the owner of a listed user domain gets a notice
// with how to get it removed, notices.KindDomainBlocklisted). Owner: the diagnostics feature, together with
// web/src/features/admin/diagnostics.
//
// Every check reports ok / warn / fail / unknown, what was found, what it
// should be, and the exact record or action that fixes it. "unknown" means
// the check could not be answered (offline, timeout, a blocklist refusing
// our resolver) and is never reported as a problem.
//
// Routes:
//
//	GET  /api/admin/diagnostics/server                 last server report {report|null, running}
//	POST /api/admin/diagnostics/server/run             run the server checks now, cache and return
//	GET  /api/admin/diagnostics/domains                every domain with the status of its last report
//	GET  /api/diagnostics/domains/{name}               last report of a domain {report|null}
//	POST /api/diagnostics/domains/{name}/run           check a domain now (owners: own domains; admins: any name)
//	GET  /api/admin/diagnostics/blocklists             settings, defaults, latest run, listings
//	POST /api/admin/diagnostics/blocklists/run         check all blocklists now
//	GET  /api/admin/diagnostics/blocklists/history     run summaries (?limit=, default 48)
//	PUT  /api/admin/diagnostics/blocklists/settings    {ipLists[], domainLists[]}
//
// Settings: "diagnostics.dnsbl" (BlocklistSettings JSON). Environment:
//
//	UPLANCEMAIL_DIAGNOSTICS_DNS_SERVER     resolver host[:port]; default UPLANCEMAIL_INBOUND_DNS_SERVER,
//	                                       then the first nameserver of /etc/resolv.conf
//	UPLANCEMAIL_DIAGNOSTICS_PUBLIC_IP      public IPv4/IPv6, comma separated; default
//	                                       UPLANCEMAIL_OUTBOUND_SOURCE_IP, then A/AAAA of the hostname
//	UPLANCEMAIL_DIAGNOSTICS_DNSBL_INTERVAL background blocklist interval (default 1h; "off")
//	UPLANCEMAIL_DIAGNOSTICS_EGRESS_DOMAIN  domain whose MX tests outbound port 25 (default gmail.com)
//	UPLANCEMAIL_DIAGNOSTICS_TIME_URLS      HTTPS URLs whose Date header checks the clock
//	UPLANCEMAIL_DIAGNOSTICS_RELAY_TARGET   external domain used by the open relay test (default example.org)
//
// Read from other modules (never written): UPLANCEMAIL_DOMAINS_MX_HOST,
// _SPF, _WEB_HOST, _DMARC_RUA, UPLANCEMAIL_OUTBOUND_HOSTNAME, _SOURCE_IP,
// UPLANCEMAIL_INBOUND_CLAMD_ADDR and the "inbound.settings" clamdAddr, the
// outbound_messages / outbound_rcpts tables (queue size and age).
//
// All network access goes through Net (DNS resolver, dialer, HTTPS getter)
// which is replaced by fakes in tests; in offline mode every network check
// reports "unknown" and the background loop does not run.
package diagnostics

import (
	"context"
	"crypto/tls"
	"embed"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/config"
	"uplancemail/internal/events"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/imgproxy"
	"uplancemail/internal/outbound/sendpool"
	"uplancemail/internal/store"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// testNet, when set by tests, replaces the network (even offline).
var testNet *Net

func init() {
	var svc *service
	app.Register(app.Module{
		Name:       "diagnostics",
		Migrations: app.SubFS(migrationsFS, "migrations"),
		Init: func(a *app.App) error {
			svc = newService(a.Cfg, a.Store, a.Bus, a.Log.With("module", "diagnostics"))
			svc.routes(a)
			return nil
		},
		Start: func(ctx context.Context, a *app.App) error {
			if svc.interval > 0 && (testNet != nil || !a.Cfg.Offline()) {
				a.Go("diagnostics-dnsbl", func() error { svc.loop(ctx); return nil })
			}
			return nil
		},
	})
}

type service struct {
	cfg *config.Config
	st  *store.Store
	bus *events.Bus
	log *slog.Logger
	api *httpapi.Server
	net Net

	hostname, mxHost, helo, webHost, spfMech, dmarcRUA string
	dataDir, dnsServer                                 string
	staticIPs                                          []netip.Addr
	ipSource                                           string
	egressDomain, relayTarget                          string
	signedName, bogusName                              string
	timeURLs                                           []string
	interval                                           time.Duration

	serverMu sync.Mutex
	dnsblMu  sync.Mutex
	throttle sync.Map // domain name -> time.Time of the last run by a non-admin
}

func newService(cfg *config.Config, st *store.Store, bus *events.Bus, log *slog.Logger) *service {
	env := func(k string) string { return strings.TrimSpace(cfg.Getenv(k)) }
	or := func(v, d string) string {
		if v == "" {
			return d
		}
		return v
	}
	s := &service{cfg: cfg, st: st, bus: bus, log: log, dataDir: cfg.DataDir}
	s.hostname = trimDot(cfg.Hostname)
	s.mxHost = trimDot(or(env("UPLANCEMAIL_DOMAINS_MX_HOST"), s.hostname))
	s.helo = trimDot(or(env("UPLANCEMAIL_OUTBOUND_HOSTNAME"), s.hostname)) // our outbound HELO (SPF check)
	// The include lists every address the server sends from (main and
	// sending pools; docs/BULK.md), the same rule as internal/domains.
	s.spfMech = or(env("UPLANCEMAIL_DOMAINS_SPF"), "include:"+sendpool.SPFInclude(cfg.Getenv, s.mxHost))
	s.dmarcRUA = env("UPLANCEMAIL_DOMAINS_DMARC_RUA")
	web := ""
	if u, err := url.Parse(cfg.PublicURL); err == nil {
		web = u.Hostname()
	}
	s.webHost = trimDot(or(env("UPLANCEMAIL_DOMAINS_WEB_HOST"), or(cfg.FirstWebRedirectHost(), or(web, s.mxHost)))) // as mailsec.WebHost
	s.egressDomain = or(env("UPLANCEMAIL_DIAGNOSTICS_EGRESS_DOMAIN"), "gmail.com")
	s.relayTarget = or(env("UPLANCEMAIL_DIAGNOSTICS_RELAY_TARGET"), "example.org")
	s.signedName, s.bogusName = "ietf.org", "dnssec-failed.org"
	s.timeURLs = strings.Fields(strings.ReplaceAll(or(env("UPLANCEMAIL_DIAGNOSTICS_TIME_URLS"),
		"https://www.cloudflare.com/ https://www.google.com/ https://www.quad9.net/"), ",", " "))
	for _, src := range []string{"UPLANCEMAIL_DIAGNOSTICS_PUBLIC_IP", "UPLANCEMAIL_OUTBOUND_SOURCE_IP"} {
		for _, f := range strings.FieldsFunc(env(src), func(r rune) bool { return r == ',' || r == ' ' }) {
			if ip, err := netip.ParseAddr(f); err == nil {
				s.staticIPs = append(s.staticIPs, ip.Unmap())
			}
		}
		if len(s.staticIPs) > 0 {
			s.ipSource = src
			break
		}
	}
	s.interval = time.Hour
	if v := env("UPLANCEMAIL_DIAGNOSTICS_DNSBL_INTERVAL"); v == "off" {
		s.interval = 0
	} else if d, err := time.ParseDuration(v); err == nil && d >= time.Minute {
		s.interval = d
	}

	s.dnsServer = withPort(or(env("UPLANCEMAIL_DIAGNOSTICS_DNS_SERVER"), or(env("UPLANCEMAIL_INBOUND_DNS_SERVER"), resolvConfServer())))
	if s.dnsServer == withPort("") {
		s.dnsServer = "127.0.0.1:53"
	}
	switch {
	case testNet != nil:
		s.net = *testNet
		if s.net.PublicGet == nil {
			s.net.PublicGet = s.net.Get // the fakes never touch a real network
		}
	case cfg.Offline():
		off := func(context.Context, string, string) (net.Conn, error) { return nil, ErrOffline }
		offGet := func(context.Context, string) (*HTTPResult, error) { return nil, ErrOffline }
		s.net = Net{DNS: offlineResolver{}, Dial: off, Get: offGet, PublicGet: offGet}
	default:
		s.net = liveNet(s.dnsServer)
	}
	if s.net.Now == nil {
		s.net.Now = time.Now
	}
	return s
}

// liveNet is the real network. Dial and Get reach our own host (server
// self-tests, admin only) and fixed public URLs; DNS goes to the configured
// resolver. Everything a domain's records name goes through PublicGet,
// whose dialer refuses non-public addresses (checked on the address
// actually dialed, so DNS rebinding does not get around it).
func liveNet(dnsServer string) Net {
	d := &net.Dialer{Timeout: 10 * time.Second}
	safe := &net.Dialer{Timeout: 10 * time.Second, Control: imgproxy.SafeDialControl}
	return Net{DNS: &dnsClient{server: dnsServer, dial: d.DialContext}, Dial: d.DialContext, Get: httpGetter(d),
		PublicGet: httpGetter(safe)}
}

// httpGetter fetches URLs with certificate verification and no redirects
// (MTA-STS forbids them) and no proxy from the environment (a proxy would
// make the dialer's address check meaningless).
func httpGetter(d *net.Dialer) func(ctx context.Context, u string) (*HTTPResult, error) {
	c := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{Proxy: nil, DialContext: d.DialContext, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 10 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return func(ctx context.Context, u string) (*HTTPResult, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "uplancemail-diagnostics")
		resp, err := c.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if err != nil {
			return nil, err
		}
		return &HTTPResult{Status: resp.StatusCode, Header: resp.Header, Body: body}, nil
	}
}

// loop runs the blocklist check shortly after start and then every interval.
func (s *service) loop(ctx context.Context) {
	t := time.NewTimer(2 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		rctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		run, err := s.RunBlocklists(rctx)
		cancel()
		if err != nil && !errors.Is(err, context.Canceled) {
			s.log.Warn("blocklist check failed", "err", err)
		} else if run != nil {
			s.log.Info("blocklist check", "listed", run.Listed, "unknown", run.Unknown, "clean", run.Clean, "ms", run.DurationMs)
		}
		t.Reset(s.interval)
	}
}

// probeEHLO is the name the self-tests greet our own SMTP listeners with.
// It must not be one of our names: the inbound "forged HELO" protection
// refuses clients that claim to be this server, which made the port-25
// STARTTLS check and the open-relay test fail on a healthy server.
const probeEHLO = "uplance-diagnostics.invalid"
