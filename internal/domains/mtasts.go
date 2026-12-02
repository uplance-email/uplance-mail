package domains

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"

	"uplancemail/internal/domains/mailsec"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
	"uplancemail/internal/tlsprov"
)

// MTA-STS for hosted domains (RFC 8461).
//
// GET /.well-known/mta-sts.txt with Host: mta-sts.<domain> answers the
// policy of PolicyFor for every verified domain (platform and users' own),
// 404 for anything else. The policy is the same for all domains (mode from
// the admin setting / UPLANCEMAIL_DOMAINS_MTA_STS_MODE, mx = our MX host(s)).
// The id of the _mta-sts TXT record each domain publishes is a digest of the
// policy text, so it changes whenever the mode, the MX hosts or max_age
// change; the DNS page shows the current id and flags a record whose id is
// outdated. A domain may instead CNAME _mta-sts.<domain> to
// _mta-sts.<MX host> (RFC 8461 section 8.2) once an admin publishes the
// current id there; then nobody else needs to touch DNS when the policy
// changes.
//
// HTTPS: senders fetch the policy only over HTTPS with a certificate valid
// for mta-sts.<domain>. In the default deployment the app speaks plain HTTP
// behind the reverse proxy (Coolify / Traefik / Caddy), so the proxy must
// route every mta-sts.<domain> host to the app and hold a certificate for it
// (Traefik: a Host rule per platform domain or a HostRegexp for customer
// domains; Caddy: on-demand TLS). With native HTTPS (tls-mode acme,
// internal/app/https.go) this module adds the hosts whose DNS points here to
// the certificate itself (tlsprov.ExtraNames) and asks for a new one when a
// domain's mta-sts host starts resolving to us. MTASTSHosts lists the names.

func (s *service) mtaSTS(w http.ResponseWriter, r *http.Request) error {
	host := requestHost(r)
	name, ok := strings.CutPrefix(host, "mta-sts.")
	if !ok || s.hostedDomain(r.Context(), name) == nil {
		return httpapi.ErrNotFound
	}
	p := PolicyFor(r.Context(), s.st, s.a.Cfg)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = io.WriteString(w, p.Text)
	return nil
}

// MTASTSHost is one mta-sts.<domain> name this server serves a policy for.
type MTASTSHost struct {
	Host   string `json:"host"`   // mta-sts.<domain>
	Domain string `json:"domain"` // the hosted domain
	Kind   string `json:"kind"`   // platform | user
	// DNS is the status of the domain's mta-sts host record (CNAME or A to
	// the web host) in its last stored DNS check: ok, warn, error, unknown,
	// or "" when never checked. A certificate request only succeeds once it
	// is ok.
	DNS string `json:"dns"`
}

// MTASTSHostList lists the mta-sts.<domain> host of every verified domain,
// sorted by host.
func MTASTSHostList(ctx context.Context, st *store.Store) ([]MTASTSHost, error) {
	list, err := st.ListDomains(ctx, 0)
	if err != nil {
		return nil, err
	}
	out := make([]MTASTSHost, 0, len(list))
	for _, d := range list {
		if !d.Verified() {
			continue
		}
		h := MTASTSHost{Host: "mta-sts." + d.Name, Domain: d.Name, Kind: d.Kind}
		rep, err := loadStoredReport(ctx, st, d.ID)
		if err != nil {
			return nil, err
		}
		if rec := rep.record("mta-sts-host"); rec != nil {
			h.DNS = rec.Status
		}
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out, nil
}

// MTASTSHosts returns the mta-sts.<domain> names of the running server
// whose DNS (last stored check) points to this server: the names a
// certificate manager should cover. nil when the domains module is not
// running.
func MTASTSHosts(ctx context.Context) []string {
	s := current
	if s == nil {
		return nil
	}
	return s.certHosts(ctx)
}

func (s *service) certHosts(ctx context.Context) []string {
	list, err := MTASTSHostList(ctx, s.st)
	if err != nil {
		s.a.Log.Warn("domains: mta-sts hosts", "err", err)
		return nil
	}
	var out []string
	for _, h := range list {
		if h.DNS == StatusOK {
			out = append(out, h.Host)
		}
	}
	return out
}

// registerCertNames hands the mta-sts hosts to a TLS provider that obtains
// its own certificate (native HTTPS with ACME); behind a reverse proxy
// (other tls-modes) nothing happens.
func (s *service) registerCertNames() {
	n, ok := s.a.TLS.(tlsprov.ExtraNames)
	if !ok {
		return
	}
	s.certNames = n
	n.AddNames(s.certHosts)
}

// noteHostStatus asks the certificate manager to look again when a domain's
// mta-sts host just started to point here.
func (s *service) noteHostStatus(before, after string) {
	if s.certNames != nil && after == StatusOK && before != StatusOK {
		s.certNames.Refresh()
	}
}

func loadStoredReport(ctx context.Context, st *store.Store, domainID int64) (*DNSReport, error) {
	var raw string
	err := st.Reader().QueryRowContext(ctx, `SELECT report FROM domains_checks WHERE domain_id = ?`, domainID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rep DNSReport
	if json.Unmarshal([]byte(raw), &rep) != nil {
		return nil, nil
	}
	return &rep, nil
}

// record returns the record with key k (nil if none; rep may be nil).
func (rep *DNSReport) record(k string) *DNSRecord {
	if rep == nil {
		return nil
	}
	for i := range rep.Records {
		if rep.Records[i].Key == k {
			return &rep.Records[i]
		}
	}
	return nil
}

// ---------------------------------------------------------------- admin settings

// MXMismatch is a verified domain whose MX (last stored check) is not
// covered by the policy: enforcing MTA-STS would make senders refuse it.
type MXMismatch struct {
	Domain string   `json:"domain"`
	MX     []string `json:"mx"`
}

// SecurityDTO is GET /api/domains/security (admins).
type SecurityDTO struct {
	Settings SecuritySettings `json:"settings"` // as stored (zero = default)
	Policy   MTASTSPolicy     `json:"policy"`   // what is served now
	// SharedName is a record admins may publish once with the current id
	// (TXT v=STSv1; id=...) so that domains can CNAME their _mta-sts name to
	// it and never update the id themselves.
	SharedName   string       `json:"sharedName"`
	SharedValue  string       `json:"sharedValue"`
	EnvMode      string       `json:"envMode"` // UPLANCEMAIL_DOMAINS_MTA_STS_MODE ("" = unset)
	WebHost      string       `json:"webHost"` // CNAME target of mta-sts.<domain>
	MXHost       string       `json:"mxHost"`
	Hosts        []MTASTSHost `json:"hosts"`
	MXMismatches []MXMismatch `json:"mxMismatches"`
	TLSRPTRua    []string     `json:"tlsRptRua"` // rua= of the _smtp._tls records (for a domain without its own report mailbox)
	DKIMMaxAge   int          `json:"dkimMaxAgeDays"`
	DKIMGrace    int          `json:"dkimGraceDays"`
	NativeHTTPS  bool         `json:"nativeHttps"` // the app obtains certificates for the hosts itself
	ProxyNotice  string       `json:"proxyNotice"`
}

func (s *service) securityDTO(ctx context.Context) (*SecurityDTO, error) {
	hosts, err := MTASTSHostList(ctx, s.st)
	if err != nil {
		return nil, err
	}
	maxAge, grace := dkimTiming(ctx, s.st, s.a.Cfg)
	p := PolicyFor(ctx, s.st, s.a.Cfg)
	mism, err := s.mxMismatches(ctx, p)
	if err != nil {
		return nil, err
	}
	dto := &SecurityDTO{Settings: loadSecurity(ctx, s.st), Policy: p, SharedName: "_mta-sts." + s.mxHost, SharedValue: p.TXT(),
		EnvMode: envOf(s.a.Cfg, "MTA_STS_MODE"), WebHost: s.webHost, MXHost: s.mxHost, Hosts: hosts, MXMismatches: mism,
		TLSRPTRua: mailsec.TLSRPTRua(ctx, s.st, s.a.Cfg, "<domain>"), DKIMMaxAge: days(maxAge), DKIMGrace: days(grace),
		NativeHTTPS: s.certNames != nil}
	if dto.NativeHTTPS {
		dto.ProxyNotice = "This server obtains the HTTPS certificate itself; it adds each host below once its DNS points here."
	} else {
		dto.ProxyNotice = "The policy is served over HTTPS by the reverse proxy (Coolify / Traefik): it must route each host " +
			"below to this server and hold a valid certificate for it, or senders ignore the policy."
	}
	return dto, nil
}

// mxMismatches lists verified domains whose last checked MX hosts are not
// all covered by p.
func (s *service) mxMismatches(ctx context.Context, p MTASTSPolicy) ([]MXMismatch, error) {
	list, err := s.st.ListDomains(ctx, 0)
	if err != nil {
		return nil, err
	}
	out := []MXMismatch{}
	for _, d := range list {
		if !d.Verified() {
			continue
		}
		rep, err := loadStoredReport(ctx, s.st, d.ID)
		if err != nil {
			return nil, err
		}
		rec := rep.record("mx")
		if rec == nil {
			continue
		}
		var bad []string
		for _, f := range rec.Found {
			host := f
			if _, h, ok := strings.Cut(f, " "); ok {
				host = h
			}
			if !p.Matches(host) {
				bad = append(bad, host)
			}
		}
		if len(bad) > 0 {
			out = append(out, MXMismatch{Domain: d.Name, MX: bad})
		}
	}
	return out, nil
}

func (s *service) securityGet(w http.ResponseWriter, r *http.Request) error {
	dto, err := s.securityDTO(r.Context())
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, dto)
	return nil
}

func (s *service) securityPut(w http.ResponseWriter, r *http.Request) error {
	var in SecuritySettings
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if bad := validateSecurity(&in); len(bad) > 0 {
		return httpapi.Invalid(bad)
	}
	ctx := r.Context()
	before := PolicyFor(ctx, s.st, s.a.Cfg)
	b, _ := json.Marshal(in)
	if err := s.st.SetSetting(ctx, SecuritySetting, string(b)); err != nil {
		return err
	}
	after := PolicyFor(ctx, s.st, s.a.Cfg)
	s.audit(r, "domains.security", "", map[string]any{"mtaStsMode": in.MTASTSMode, "dkimMaxAgeDays": in.DKIMMaxAgeDays,
		"dkimGraceDays": in.DKIMGraceDays, "policyId": after.ID, "policyChanged": before.ID != after.ID})
	return s.securityGet(w, r)
}
