// Package domains is the HTTP API for bringing your own domain: add a
// domain, prove ownership, show the DNS records to publish (MX, SPF, DKIM,
// DMARC) and their live status, manage DKIM keys, and create mailboxes,
// aliases, forwards and a catch-all on the domain. Owner: the "domains"
// feature agent, together with web/src/features/domains.
//
// Routes (this package owns the prefix): /api/domains*
// (e.g. /api/domains/{id}/verify, /dns, /dkim, /addresses, /mailboxes).
//
// Seams used: store.CreateDomain{Kind: store.DomainUser, OwnerUserID} (the
// row carries VerifyToken, to be found in a TXT record; then
// store.SetDomainVerified), internal/dkimkeys (Generate, TXTRecord,
// DefaultSelector) + store.SetDomainDKIM, store.CreateAddress /
// SetAddressForwards / ListAddresses, store.CreateUser for mailboxes on the
// domain, store.UserLimits (MaxDomains, MaxAliases). Every handler must
// check that the domain belongs to the caller (Domain.OwnerUserID) or that
// the caller is an admin; mail is only accepted for verified domains.
//
// DNS lookups go through an interface with a fake for tests (no real DNS in
// tests). The public suffix list (golang.org/x/net/publicsuffix) tells a
// registrable domain from a suffix. Own tables (e.g. cached DNS check
// results) are prefixed "domains_" and registered through Module.Migrations;
// settings via UPLANCEMAIL_DOMAINS_* (e.g. the MX host and SPF include that
// users are told to publish default to a.Cfg.Hostname).
//
// Implemented:
//
//	GET    /api/domains                          own domains (admins: own too; all are under /api/admin/domains)
//	POST   /api/domains                          {name} add (IDN ok); checks tier MaxDomains, platform/reserved, claims
//	                                             (a name pending for someone else becomes a parallel claim, see claims.go)
//	GET    /api/domains/limits                   tier limits and usage of the caller
//	GET    /api/domains/mobileconfig             Apple configuration profile for the caller (?email=)
//	GET    /api/domains/{id}                     one domain
//	DELETE /api/domains/{id}                     refuses while mailboxes exist
//	POST   /api/domains/{id}/verify              look for the TXT token now; on success verified + DKIM key
//	GET    /api/domains/{id}/dns                 records to publish now, with the last stored check results
//	POST   /api/domains/{id}/dns/check           check all records live, store and return the report
//	GET    /api/domains/{id}/dkim                DKIM keys and rotation state (dkimrotate.go)
//	POST   /api/domains/{id}/dkim/rotate         {ed25519?} new key(s) under new selectors, "pending"
//	POST   /api/domains/{id}/dkim/verify         look the pending records up in DNS now
//	POST   /api/domains/{id}/dkim/activate       switch signing, only if DNS shows every pending record (409 otherwise)
//	DELETE /api/domains/{id}/dkim/pending        cancel a rotation
//	GET    /api/domains/security                 admins: MTA-STS policy, mta-sts hosts, TLS-RPT, DKIM timing (mtasts.go)
//	PUT    /api/domains/security                 admins: {mtaStsMode, dkimMaxAgeDays, dkimGraceDays}
//	GET    /api/domains/{id}/mailboxes           mailboxes (users) on the domain
//	POST   /api/domains/{id}/mailboxes           {localPart, displayName, password, quotaBytes}
//	PATCH  /api/domains/{id}/mailboxes/{uid}     {displayName?, quotaBytes?, suspended?}
//	POST   /api/domains/{id}/mailboxes/{uid}/password {password}
//	DELETE /api/domains/{id}/mailboxes/{uid}
//	GET    /api/domains/{id}/aliases             aliases, forward-only addresses and the catch-all ("*")
//	POST   /api/domains/{id}/aliases             {localPart ("*" = catch-all), targets[]}
//	PUT    /api/domains/{id}/aliases/{aid}       {targets[], enabled}
//	DELETE /api/domains/{id}/aliases/{aid}
//	GET    /api/domains/{id}/limits              limits that apply on the domain (owner's plan / platform tier)
//	GET    /api/domains/{id}/admins              domain administrators (admins.go has the permission rules)
//	POST   /api/domains/{id}/admins              {email}
//	DELETE /api/domains/{id}/admins/{uid}
//	GET    /api/domains/{id}/admins/invites      pending invitations (invites.go)
//	DELETE /api/domains/{id}/admins/invites/{iid}
//	GET    /api/domains/invites                  the caller's invitations; POST .../{iid}/accept, .../{iid}/decline
//
// Outside /api (client autoconfiguration, public): GET
// /.well-known/autoconfig/mail/config-v1.1.xml and /mail/config-v1.1.xml
// (Thunderbird), GET|POST /autodiscover/autodiscover.xml (Outlook POX), GET
// /.well-known/mta-sts.txt (Host: mta-sts.<domain>; see mtasts.go for HTTPS
// and the reverse proxy). MTASTSHosts lists the mta-sts hosts for a
// certificate manager.
//
// Environment: UPLANCEMAIL_DOMAINS_MX_HOST (default Hostname),
// _SPF (mechanism to require, default "a:<mx host>"), _WEB_HOST (CNAME target
// for autoconfig/autodiscover/mta-sts; default the first UPLANCEMAIL_WEB_REDIRECT_FROM host,
// else the PublicURL host or the MX host), _CLIENT_HOST (IMAP/SMTP host told to clients; default MX host),
// _DMARC_RUA (report address; default postmaster@<domain>), _RECHECK
// (background check interval, default 30m; "off" disables), _MAX_MAILBOXES
// (default per-tier mailbox limit, default 10), _RESERVED (extra domains
// nobody may add, comma separated), _MTA_STS_MODE (testing|enforce|none;
// the admin setting wins), _MTA_STS_MX (extra mx patterns of the policy),
// _MTA_STS_MAX_AGE (policy max_age), _TLSRPT_RUA (rua= of the suggested
// _smtp._tls records; default the DMARC report mailbox), _DKIM_MAX_AGE
// (rotation reminder, default 365d), _DKIM_GRACE (old key stays published,
// default 7d), _DNS_SERVER (resolver for checks; default
// UPLANCEMAIL_INBOUND_DNS_SERVER, else the system resolver),
// _PLATFORM_ADMIN_TIER (tier name whose limits bind domain administrators of
// platform domains; the setting "domains.platform_admin_tier" wins; default
// the signup tier), _PAIRED (pairs of platform domains whose addresses go
// together, "uplance.cloud:uplance.email"; internal/paired).
package domains

import (
	"context"
	"embed"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/outbound/sendpool"
	"uplancemail/internal/paired"
	"uplancemail/internal/store"
	"uplancemail/internal/tlsprov"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

func init() {
	app.Register(app.Module{
		Name:       "domains",
		Migrations: app.SubFS(migrationsFS, "migrations"),
		Init: func(a *app.App) error {
			pairs, err := paired.FromConfig(a.Cfg)
			if err != nil {
				return err // UPLANCEMAIL_DOMAINS_PAIRED
			}
			paired.Install(a.Store, pairs) // the store enforces them (internal/store/paired.go)
			s := newService(a)
			s.routes()
			a.Delivery.SetForwardCheck(func(ctx context.Context, ad *store.Address, target string) (bool, error) {
				return forwardConfirmed(ctx, a.Store, ad, target)
			})
			s.registerCertNames()
			current = s
			return nil
		},
		Start: func(ctx context.Context, a *app.App) error {
			s := current
			if s == nil {
				return nil
			}
			if s.recheck > 0 && (resolverOverride != nil || !a.Cfg.Offline()) {
				a.Go("domains.recheck", func() error { s.recheckLoop(ctx); return nil })
			}
			// DKIM key housekeeping needs no network: retire keys whose grace
			// period ended, remind about old keys.
			a.Go("domains.dkim", func() error { s.dkimLoop(ctx); return nil })
			return nil
		},
	})
}

// current is the service of the running app (one per process; tests run
// apps one after another).
var current *service

type service struct {
	a          *app.App
	st         *store.Store
	dns        Resolver
	now        func() time.Time
	mxHost     string
	spfMech    string
	spfInclude string // _spf.<platform domain> (sendpool.SPFInclude)
	webHost    string
	client     string
	dmarcRUA   string
	recheck    time.Duration
	reserved   []string

	platformTierName string // UPLANCEMAIL_DOMAINS_PLATFORM_ADMIN_TIER (see admins.go)

	verifyMu sync.Mutex // serializes "who verified a name first" (domains row vs. claims)
	poolMu   sync.Mutex // serializes storage pool changes (owner quota vs. domain mailboxes)
	// beforePoolWrite runs just before a pool change is written (tests:
	// a grant that starts or ends between the read and the write).
	beforePoolWrite func()
	dkimMu          sync.Mutex // serializes DKIM rotation steps (dkimrotate.go)

	certNames tlsprov.ExtraNames // native HTTPS: gets the mta-sts hosts (mtasts.go); nil behind a proxy
}

func newService(a *app.App) *service {
	env := func(k string) string { return envOf(a.Cfg, k) }
	s := &service{a: a, st: a.Store, now: time.Now}
	s.mxHost = mxHostOf(a.Cfg)
	// Customer domains include the host that lists every address the
	// server sends from (main and sending pools; docs/BULK.md); the older
	// "a:<mx host>" is still accepted (checkSPF).
	s.spfInclude = sendpool.SPFInclude(a.Cfg.Getenv, s.mxHost)
	s.spfMech = firstNonEmpty(env("SPF"), "include:"+s.spfInclude)
	s.webHost = webHostOf(a.Cfg)
	s.client = trimDot(firstNonEmpty(env("CLIENT_HOST"), s.mxHost))
	s.dmarcRUA = env("DMARC_RUA")
	s.platformTierName = env("PLATFORM_ADMIN_TIER")
	s.recheck = 30 * time.Minute
	if v := env("RECHECK"); v == "off" || v == "0" {
		s.recheck = 0
	} else if d, err := time.ParseDuration(v); err == nil && d >= time.Minute {
		s.recheck = d
	}
	defaultMaxMailboxes = 10
	if n, err := strconv.ParseInt(env("MAX_MAILBOXES"), 10, 64); err == nil && n >= store.Unlimited {
		defaultMaxMailboxes = n
	}
	for _, r := range strings.Split(env("RESERVED"), ",") {
		if n, err := store.NormalizeDomain(r); err == nil {
			s.reserved = append(s.reserved, n)
		}
	}
	switch {
	case resolverOverride != nil:
		s.dns = resolverOverride
	case a.Cfg.Offline():
		s.dns = offlineResolver{}
	default:
		s.dns = netResolver{r: newNetResolver(firstNonEmpty(env("DNS_SERVER"), strings.TrimSpace(a.Cfg.Getenv("UPLANCEMAIL_INBOUND_DNS_SERVER"))))}
	}
	return s
}

// newNetResolver asks server (host[:port], the recursive resolver the rest
// of the app uses, e.g. the unbound sidecar) or, when empty, the system
// resolver.
func newNetResolver(server string) *net.Resolver {
	if server == "" {
		return net.DefaultResolver
	}
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, "53")
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return d.DialContext(ctx, network, server)
	}}
}

func firstNonEmpty(v ...string) string {
	for _, x := range v {
		if x != "" {
			return x
		}
	}
	return ""
}

// recheckLoop verifies pending domains and refreshes the stored DNS reports.
func (s *service) recheckLoop(ctx context.Context) {
	first := time.NewTimer(time.Minute)
	defer first.Stop()
	select {
	case <-ctx.Done():
		return
	case <-first.C:
	}
	t := time.NewTicker(s.recheck)
	defer t.Stop()
	for {
		s.recheckAll(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// recheckAll runs one background pass over all user domains (and looks for
// the records of pending DKIM keys on every domain).
func (s *service) recheckAll(ctx context.Context) {
	list, err := s.st.ListDomains(ctx, 0)
	if err != nil {
		s.a.Log.Warn("domains: recheck: list", "err", err)
		return
	}
	for _, d := range list {
		if ctx.Err() != nil {
			return
		}
		if d.Verified() {
			s.checkPendingDKIM(ctx, d)
		}
		if d.Kind != store.DomainUser {
			continue
		}
		if !d.Verified() {
			// Pending claims are retried for two weeks; after that only "verify now" does.
			if time.Since(d.CreatedAt) > 14*24*time.Hour {
				continue
			}
			if ok, _, _ := s.tryVerify(ctx, d, 0, "system"); ok {
				if d, err = s.st.DomainByID(ctx, d.ID); err != nil {
					continue
				}
			}
		}
		rep := s.Check(ctx, d)
		if err := s.saveReport(ctx, d.ID, rep); err != nil {
			s.a.Log.Warn("domains: recheck: save", "domain", d.Name, "err", err)
		}
	}
	// Parallel claims of the same names, retried for two weeks too.
	claims, err := s.queryClaims(ctx, `created_at > ?`, time.Now().Add(-14*24*time.Hour).UnixMilli())
	if err != nil {
		s.a.Log.Warn("domains: recheck: claims", "err", err)
		return
	}
	for _, c := range claims {
		if ctx.Err() != nil {
			return
		}
		if _, _, err := s.verifyClaim(ctx, c, 0, "system"); err != nil {
			s.a.Log.Warn("domains: recheck: claim", "domain", c.Name, "err", err)
		}
	}
}
