package acme

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	legoacme "github.com/go-acme/lego/v4/acme"

	"uplancemail/internal/dane"
	"uplancemail/internal/tlsprov"
)

// issuer obtains a certificate for domains. The production implementation
// is lego (lego.go); tests use a fake. It must answer challenges through the
// Provider (HTTP-01) or DNS (DNS-01) and never block past ctx for long.
type issuer interface {
	Obtain(ctx context.Context, domains []string) (certPEM, keyPEM []byte, err error)
}

// Provider is the tls-mode "acme" certificate source. It implements
// tlsprov.Provider and lego's challenge.Provider (HTTP-01).
type Provider struct {
	opts   Options
	files  files
	log    *slog.Logger
	cfg    *tls.Config
	issuer issuer           // nil until Start (lego) unless a test sets it
	now    func() time.Time // clock, replaced in tests
	dns    dane.Resolver    // validating resolver for the DANE next-key check (dane.go), replaced in tests

	fallback *tls.Certificate                // self-signed, served until the first issuance
	cert     atomic.Pointer[tls.Certificate] // issued certificate (Leaf set)

	tokMu  sync.Mutex
	tokens map[string]string // HTTP-01 token -> key authorization

	srcMu   sync.Mutex
	sources []tlsprov.NameSource // extra names (tlsprov.ExtraNames)
	pending int                  // sources from AddPendingNames that are not ready yet
	kick    chan struct{}        // Refresh: re-check now
}

var _ tlsprov.ExtraNames = (*Provider)(nil)

// New builds the provider from the tls-mode parameters: it reads the
// settings, loads the stored certificate and prepares the self-signed
// stand-in. It does not contact the CA (that is the module's Start).
func New(p tlsprov.Params) (*Provider, error) {
	getenv := p.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	opts, err := loadOptions(p.Hostname, getenv)
	if err != nil {
		return nil, err
	}
	log := p.Logger
	if log == nil {
		log = slog.Default()
	}
	dir := filepath.Join(p.DataDir, "acme", caDirName(opts.CAURL))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("acme: %w", err)
	}
	ss, err := tlsprov.SelfSigned(opts.Domains...)
	if err != nil {
		return nil, err
	}
	pr := &Provider{opts: opts, files: files{dir: dir}, log: log, now: time.Now, dns: dane.NewClient(opts.DNSServer),
		fallback: &ss.TLSConfig().Certificates[0], tokens: map[string]string{}, kick: make(chan struct{}, 1)}
	switch cert, err := pr.files.loadCert(); {
	case err == nil:
		pr.cert.Store(cert)
		log.Info("acme: loaded certificate", "names", cert.Leaf.DNSNames, "notAfter", cert.Leaf.NotAfter.UTC())
	case errors.Is(err, os.ErrNotExist):
		log.Info("acme: no certificate yet; serving a self-signed one until issuance", "names", opts.Domains)
	default:
		log.Warn("acme: stored certificate unusable; it will be replaced", "err", err)
	}
	pr.cfg = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: pr.getCertificate}
	return pr, nil
}

// TLSConfig implements tlsprov.Provider.
func (p *Provider) TLSConfig() *tls.Config { return p.cfg }

func (p *Provider) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if c := p.cert.Load(); c != nil {
		return c, nil
	}
	return p.fallback, nil
}

// Present implements challenge.Provider for HTTP-01.
func (p *Provider) Present(domain, token, keyAuth string) error {
	p.tokMu.Lock()
	defer p.tokMu.Unlock()
	p.tokens[token] = keyAuth
	return nil
}

// CleanUp implements challenge.Provider for HTTP-01.
func (p *Provider) CleanUp(domain, token, keyAuth string) error {
	p.tokMu.Lock()
	defer p.tokMu.Unlock()
	delete(p.tokens, token)
	return nil
}

func (p *Provider) keyAuth(token string) (string, bool) {
	p.tokMu.Lock()
	defer p.tokMu.Unlock()
	v, ok := p.tokens[token]
	return v, ok
}

// AddNames implements tlsprov.ExtraNames: the certificate also covers the
// names src returns (validated, deduplicated, at most maxNames in total).
func (p *Provider) AddNames(src tlsprov.NameSource) {
	p.srcMu.Lock()
	p.sources = append(p.sources, src)
	p.srcMu.Unlock()
	p.Refresh()
}

// AddPendingNames implements tlsprov.ExtraNames: like AddNames, but the
// first order waits (at most startWait) until ready is called. Calling ready
// more than once is harmless.
func (p *Provider) AddPendingNames(src tlsprov.NameSource) (ready func()) {
	p.srcMu.Lock()
	p.sources = append(p.sources, src)
	p.pending++
	p.srcMu.Unlock()
	p.Refresh()
	var once sync.Once
	return func() {
		once.Do(func() {
			p.srcMu.Lock()
			p.pending--
			p.srcMu.Unlock()
			p.Refresh()
		})
	}
}

func (p *Provider) pendingSources() int {
	p.srcMu.Lock()
	defer p.srcMu.Unlock()
	return p.pending
}

// Refresh implements tlsprov.ExtraNames: the renewal loop re-checks now.
func (p *Provider) Refresh() {
	select {
	case p.kick <- struct{}{}:
	default:
	}
}

const (
	// extrasRetry is how long names from AddNames sources are left out after
	// an order that included them failed (one of them may not point at us).
	extrasRetry = 24 * time.Hour
	// extrasEvery spaces out orders that only add extra names. Customers
	// decide how often new names appear (add a domain, delete it, add the
	// next), and every certificate also holds our own names, so it counts
	// against the CA's limit per registered domain (Let's Encrypt: 50 a
	// week): unspaced, they could use it up and our renewal would be refused.
	extrasEvery = 24 * time.Hour
	// maxNames is Let's Encrypt's limit of names per certificate.
	maxNames = 100
)

// names returns the names the certificate must cover now: the configured
// ones plus the extra names, unless those failed within extrasRetry.
// extras reports whether any extra name was added.
func (p *Provider) names(ctx context.Context, st state) (names []string, extras bool) {
	names = append([]string(nil), p.opts.Domains...)
	p.srcMu.Lock()
	sources := append([]tlsprov.NameSource(nil), p.sources...)
	p.srcMu.Unlock()
	if len(sources) == 0 {
		return names, false
	}
	if !st.ExtrasFailedAt.IsZero() && p.now().Sub(st.ExtrasFailedAt) < extrasRetry {
		p.log.Info("acme: extra names left out: an order with them failed", "failedAt", st.ExtrasFailedAt.UTC(),
			"againAt", st.ExtrasFailedAt.Add(extrasRetry).UTC())
		return names, false
	}
	seen := map[string]bool{}
	for _, n := range names {
		seen[n] = true
	}
	for _, src := range sources {
		for _, n := range src(ctx) {
			n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
			if n == "" || seen[n] {
				continue
			}
			if err := validName(n, p.opts.Challenge); err != nil {
				p.log.Info("acme: extra name skipped", "name", n, "err", err)
				continue
			}
			if t, bad := st.BadExtras[n]; bad && p.now().Sub(t) < extrasRetry {
				// The CA refused it less than a day ago.
				p.log.Info("acme: extra name left out: the CA refused it", "name", n, "againAt", t.Add(extrasRetry).UTC())
				continue
			}
			if len(names) >= maxNames {
				p.log.Warn("acme: too many names for one certificate; extra names left out", "max", maxNames)
				return names, extras
			}
			seen[n] = true
			names = append(names, n)
			extras = true
		}
	}
	return names, extras
}

// ---------------------------------------------------------------- renewal

// Upper bound between two checks, so clock jumps or a deleted file are noticed.
const maxSleep = 12 * time.Hour

// backoffSteps are the waits after the 1st, 2nd, ... consecutive failure.
// Four attempts fit in the first hour, below Let's Encrypt's 5 failed
// validations per name and hour.
var backoffSteps = []time.Duration{2 * time.Minute, 10 * time.Minute, 30 * time.Minute, time.Hour,
	3 * time.Hour, 6 * time.Hour, maxSleep}

// startWait bounds how long the first check after start waits for the
// sources added with AddPendingNames (wkd resolves the openpgpkey hosts
// first; that check gives up after 2 minutes itself). An order made before
// they are known leaves their names out, and extrasEvery then keeps them off
// the certificate for a day. A source that never reports ready must not
// keep the server on its stored or self-signed certificate, hence the bound.
var startWait = 3 * time.Minute

// run checks and renews until ctx ends.
func (p *Provider) run(ctx context.Context) {
	if !p.awaitPending(ctx) {
		return
	}
	for {
		wait := p.step(ctx)
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		case <-p.kick:
			t.Stop()
		}
	}
}

// awaitPending waits until every source from AddPendingNames is ready, at
// most startWait. It reports false when ctx ended meanwhile.
func (p *Provider) awaitPending(ctx context.Context) bool {
	n := p.pendingSources()
	if n == 0 {
		return ctx.Err() == nil
	}
	p.log.Info("acme: first check waits for names still being looked up", "sources", n, "atMost", startWait.String())
	t := time.NewTimer(startWait)
	defer t.Stop()
	for p.pendingSources() > 0 {
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			p.log.Warn("acme: name sources not ready in time; checking without their names", "sources", p.pendingSources())
			return true
		case <-p.kick: // ready and AddNames kick; look again
		}
	}
	return ctx.Err() == nil
}

// step makes at most one issuance attempt and returns how long to sleep.
func (p *Provider) step(ctx context.Context) time.Duration {
	now := p.now()
	st := p.files.loadState()
	var leaf *x509.Certificate
	if c := p.cert.Load(); c != nil {
		leaf = c.Leaf
	}
	names, extras := p.names(ctx, st)
	need, why := needsRenewal(leaf, names, now, p.opts.RenewBefore)
	var newExtras []string // extra names the current certificate lacks
	if extras && leaf != nil {
		newExtras = missingNames(leaf, names[len(p.opts.Domains):])
	}
	if need && leaf != nil && len(missingNames(leaf, p.opts.Domains)) == 0 && now.Before(renewAt(leaf, p.opts.RenewBefore)) {
		if next := leaf.NotBefore.Add(extrasEvery); now.Before(next) {
			p.log.Info("acme: new extra names wait for the next order", "reason", why, "names", newExtras,
				"issued", leaf.NotBefore.UTC(), "at", next.UTC())
			return clampSleep(next.Sub(now))
		}
	}
	if !need {
		if st.Failures > 0 {
			// Renewed by someone else (restored backup).
			p.files.saveState(state{ExtrasFailedAt: st.ExtrasFailedAt, BadExtras: p.liveBad(st.BadExtras)})
		}
		return clampSleep(renewAt(leaf, p.opts.RenewBefore).Sub(now))
	}
	if st.NextAttempt.After(now) {
		p.log.Info("acme: waiting before the next attempt", "reason", why, "failures", st.Failures, "next", st.NextAttempt.UTC())
		return clampSleep(st.NextAttempt.Sub(now))
	}
	if len(newExtras) > 0 {
		p.log.Info("acme: re-ordering the certificate with extra names", "added", newExtras)
	}
	p.log.Info("acme: requesting certificate", "reason", why, "names", names, "challenge", p.opts.Challenge, "ca", p.opts.CAURL)
	err := p.obtain(ctx, names)
	if ctx.Err() != nil {
		return time.Minute // shutting down; run returns
	}
	if err != nil {
		st.Failures++
		st.LastFailure = now
		st.LastError = truncate(err.Error(), 2000)
		delay := backoff(st.Failures, err, now)
		st.NextAttempt = now.Add(delay)
		if bad := refusedNames(err, names[len(p.opts.Domains):]); len(bad) > 0 {
			// The CA says which extra names it could not validate (not
			// pointing at us, a CAA record, ...): only they are left out, so
			// that one customer's host cannot keep all others off the
			// certificate.
			st.BadExtras = p.liveBad(st.BadExtras)
			if st.BadExtras == nil {
				st.BadExtras = map[string]time.Time{}
			}
			for _, n := range bad {
				st.BadExtras[n] = now
			}
			p.log.Warn("acme: the CA refused extra names; the next attempt leaves them out",
				"names", bad, "againAt", now.Add(extrasRetry).UTC())
		} else if extras {
			// One extra name may not point at us: never let it block the
			// certificate of the configured names.
			st.ExtrasFailedAt = now
			p.log.Warn("acme: request with extra names failed; the next attempt uses the configured names only",
				"extrasAgainAt", now.Add(extrasRetry).UTC())
		}
		p.files.saveState(st)
		p.log.Error("acme: certificate request failed", "err", err, "failures", st.Failures, "retryIn", delay.String())
		return delay
	}
	if extras {
		p.files.saveState(state{BadExtras: p.liveBad(st.BadExtras)})
	} else {
		p.files.saveState(state{ExtrasFailedAt: st.ExtrasFailedAt, BadExtras: p.liveBad(st.BadExtras)})
	}
	c := p.cert.Load()
	p.log.Info("acme: certificate installed", "names", c.Leaf.DNSNames, "notAfter", c.Leaf.NotAfter.UTC())
	return clampSleep(renewAt(c.Leaf, p.opts.RenewBefore).Sub(p.now()))
}

// refusedNames returns the extra names that err, a failed order, blames:
// lego lists the names whose validation failed one per line, as "[name] ..."
// (challenges) or "name: ..." (authorizations, finalization).
func refusedNames(err error, extras []string) []string {
	msg := "\n" + err.Error()
	var bad []string
	for _, n := range extras {
		if strings.Contains(msg, "\n["+n+"] ") || strings.Contains(msg, "\n"+n+": ") {
			bad = append(bad, n)
		}
	}
	return bad
}

// liveBad drops the entries of a BadExtras map that are older than
// extrasRetry (nil when none is left).
func (p *Provider) liveBad(m map[string]time.Time) map[string]time.Time {
	var out map[string]time.Time
	for n, t := range m {
		if p.now().Sub(t) < extrasRetry {
			if out == nil {
				out = map[string]time.Time{}
			}
			out[n] = t
		}
	}
	return out
}

// obtain asks the issuer (abandoning it when ctx ends), validates and
// stores the result and swaps it in.
func (p *Provider) obtain(ctx context.Context, names []string) error {
	type result struct {
		cert, key []byte
		err       error
	}
	ch := make(chan result, 1)
	go func() {
		c, k, err := p.issuer.Obtain(ctx, names)
		ch <- result{c, k, err}
	}()
	var r result
	select {
	case <-ctx.Done():
		return ctx.Err()
	case r = <-ch:
	}
	if r.err != nil {
		return r.err
	}
	return p.install(r.cert, r.key, names)
}

// install validates a PEM chain + key for names, writes it and makes it
// current.
func (p *Provider) install(certPEM, keyPEM []byte, names []string) error {
	cert, err := parseCert(certPEM, keyPEM)
	if err != nil {
		return err
	}
	if missing := missingNames(cert.Leaf, names); len(missing) > 0 {
		return fmt.Errorf("acme: issued certificate lacks %v", missing)
	}
	if err := p.files.saveCert(certPEM, keyPEM); err != nil {
		return err
	}
	p.cert.Store(cert)
	// A pending next key (dane.go) is used up once it is the current key.
	if k, err := p.files.readKey(fileNextKey); err == nil {
		if s, ok := k.(crypto.Signer); ok && spkiMatches(s.Public(), cert.Leaf) {
			_ = os.Remove(p.files.path(fileNextKey))
		}
	}
	p.log.Info("acme: certificate installed; DANE record", "name", dane.Name(names[0], 25), "tlsa", dane.RecordFor(cert.Leaf).String())
	return nil
}

func parseCert(certPEM, keyPEM []byte) (*tls.Certificate, error) {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("acme: certificate: %w", err)
	}
	if cert.Leaf == nil {
		if cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return nil, fmt.Errorf("acme: certificate: %w", err)
		}
	}
	return &cert, nil
}

// renewThreshold is how long before expiry a certificate is renewed: the
// configured window, but at most a third of the lifetime so short-lived
// certificates (e.g. 6 or 45 days) are not renewed continuously.
func renewThreshold(leaf *x509.Certificate, before time.Duration) time.Duration {
	if third := leaf.NotAfter.Sub(leaf.NotBefore) / 3; third > 0 && third < before {
		return third
	}
	return before
}

func renewAt(leaf *x509.Certificate, before time.Duration) time.Time {
	return leaf.NotAfter.Add(-renewThreshold(leaf, before))
}

// needsRenewal decides whether to request a certificate now and says why.
func needsRenewal(leaf *x509.Certificate, domains []string, now time.Time, before time.Duration) (bool, string) {
	switch {
	case leaf == nil:
		return true, "no certificate"
	case len(missingNames(leaf, domains)) > 0:
		return true, fmt.Sprintf("certificate lacks %v", missingNames(leaf, domains))
	case !now.Before(leaf.NotAfter):
		return true, "certificate expired"
	case !now.Before(renewAt(leaf, before)):
		return true, "certificate expires " + leaf.NotAfter.UTC().Format(time.RFC3339)
	}
	return false, ""
}

func missingNames(leaf *x509.Certificate, domains []string) []string {
	var missing []string
	for _, d := range domains {
		found := false
		for _, n := range leaf.DNSNames {
			if strings.EqualFold(n, d) {
				found = true
				break
			}
		}
		if !found {
			missing = append(missing, d)
		}
	}
	return missing
}

// backoff is the wait after the n-th consecutive failure. A rate-limit
// answer waits at least its Retry-After and never less than an hour, except
// Let's Encrypt's "503 Service busy", which is load shedding: the normal
// steps (and any Retry-After) apply.
func backoff(n int, err error, now time.Time) time.Duration {
	if n < 1 {
		n = 1
	}
	d := backoffSteps[min(n, len(backoffSteps))-1]
	if limited, retry := rateLimited(err, now); limited {
		if serviceBusy(err) {
			return max(d, retry)
		}
		d = max(d, retry, time.Hour)
	}
	return d
}

// serviceBusy reports an ACME 503 (the CA shedding load), as opposed to an
// account or certificate rate limit.
func serviceBusy(err error) bool {
	var pd *legoacme.ProblemDetails
	if errors.As(err, &pd) && pd.HTTPStatus == 503 {
		return true
	}
	s := err.Error()
	return strings.Contains(s, ":: 503 ::") || strings.Contains(s, "Service busy")
}

// rateLimited reports whether err is an ACME rateLimited problem and the
// server's Retry-After (0 if absent or unparsable).
func rateLimited(err error, now time.Time) (bool, time.Duration) {
	if err == nil {
		return false, 0
	}
	var rl *legoacme.RateLimitedError
	if errors.As(err, &rl) {
		return true, parseRetryAfter(rl.RetryAfter, now)
	}
	var pd *legoacme.ProblemDetails
	if errors.As(err, &pd) && pd.Type == legoacme.RateLimitedErr {
		return true, 0
	}
	return strings.Contains(err.Error(), legoacme.RateLimitedErr), 0
}

func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if s, err := strconv.Atoi(v); err == nil && s > 0 {
		return time.Duration(s) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil && t.After(now) {
		return t.Sub(now)
	}
	return 0
}

func clampSleep(d time.Duration) time.Duration {
	return min(max(d, time.Minute), maxSleep)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// caDirName turns a directory URL into a file-system-safe name, e.g.
// acme-v02.api.letsencrypt.org or pebble_14000_dir.
func caDirName(caURL string) string {
	u, err := url.Parse(caURL)
	name := caURL
	if err == nil && u.Host != "" {
		name = u.Host + u.Path
		if strings.HasSuffix(u.Host, "letsencrypt.org") {
			name = u.Host
		}
	}
	var b strings.Builder
	for _, c := range strings.ToLower(name) {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '.', c == '-':
			b.WriteRune(c)
		default:
			b.WriteByte('_')
		}
	}
	return strings.Trim(b.String(), "_.")
}
