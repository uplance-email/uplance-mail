package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	legoacme "github.com/go-acme/lego/v4/acme"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"

	"uplancemail/internal/apptest"
	"uplancemail/internal/config"
	"uplancemail/internal/tlsprov"
)

func envOf(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestLoadOptions(t *testing.T) {
	o, err := loadOptions("mail.uplance.cloud", envOf(nil))
	if err != nil {
		t.Fatal(err)
	}
	if o.CAURL != lego.LEDirectoryProduction || o.Challenge != ChallengeHTTP || o.RenewBefore != 30*24*time.Hour ||
		o.KeyType != "ec256" || len(o.Domains) != 1 || o.Domains[0] != "mail.uplance.cloud" {
		t.Fatalf("defaults: %+v", o)
	}

	o, err = loadOptions("Mail.Uplance.Cloud.", envOf(map[string]string{
		envDomains:     "mail.casacloner.com, MAIL.uplance.cloud mail.casacloner.com.;autoconfig.casacloner.com",
		envStaging:     "1",
		envCFToken:     "tok",
		envRenewBefore: "20d",
		envKeyType:     "RSA2048",
		envEmail:       "admin@uplance.cloud",
	}))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"mail.uplance.cloud", "mail.casacloner.com", "autoconfig.casacloner.com"}
	if fmt.Sprint(o.Domains) != fmt.Sprint(want) {
		t.Errorf("domains = %v, want %v", o.Domains, want)
	}
	if o.CAURL != lego.LEDirectoryStaging || o.Challenge != ChallengeDNS || o.RenewBefore != 20*24*time.Hour ||
		o.KeyType != "rsa2048" || o.Email != "admin@uplance.cloud" {
		t.Errorf("options: %+v", o)
	}

	o, err = loadOptions("mail.uplance.cloud", envOf(map[string]string{envCFToken: "tok", envChallenge: "http",
		envCAURL: "https://acme.example/dir", envStaging: "1", envRenewBefore: "720h"}))
	if err != nil || o.Challenge != ChallengeHTTP || o.CAURL != "https://acme.example/dir" || o.RenewBefore != 720*time.Hour {
		t.Errorf("explicit http-01 / CA URL: %+v %v", o, err)
	}
	if _, err := loadOptions("mail.uplance.cloud", envOf(map[string]string{envDomains: "*.uplance.cloud", envCFToken: "t"})); err != nil {
		t.Errorf("wildcard with dns-01: %v", err)
	}

	for name, env := range map[string]map[string]string{
		"dns without token":   {envChallenge: "dns-01"},
		"bad challenge":       {envChallenge: "tls-alpn-01"},
		"wildcard on http-01": {envDomains: "*.uplance.cloud"},
		"bad name":            {envDomains: "bad_name.example.com"},
		"single label":        {envDomains: "localhost"},
		"test tld":            {envDomains: "mail.test"},
		"bad renew":           {envRenewBefore: "soon"},
		"tiny renew":          {envRenewBefore: "5m"},
		"bad key":             {envKeyType: "ed25519"},
		"http CA":             {envCAURL: "http://acme.example/dir"},
	} {
		if _, err := loadOptions("mail.uplance.cloud", envOf(env)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCADirName(t *testing.T) {
	for in, want := range map[string]string{
		lego.LEDirectoryProduction:          "acme-v02.api.letsencrypt.org",
		lego.LEDirectoryStaging:             "acme-staging-v02.api.letsencrypt.org",
		"https://localhost:14000/dir":       "localhost_14000_dir",
		"https://acme.zerossl.com/v2/DV90/": "acme.zerossl.com_v2_dv90",
	} {
		if got := caDirName(in); got != want {
			t.Errorf("caDirName(%s) = %q, want %q", in, got, want)
		}
	}
}

// makeCert returns a self-signed PEM certificate + key for names.
func makeCert(t *testing.T, names []string, notBefore, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]},
		DNSNames: names, NotBefore: notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
}

func certLeaf(t *testing.T, names []string, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	certPEM, keyPEM := makeCert(t, names, notBefore, notAfter)
	c, err := parseCert(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return c.Leaf
}

func TestNeedsRenewal(t *testing.T) {
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	names := []string{"mail.uplance.cloud", "mail.casacloner.com"}
	cert90 := certLeaf(t, names, now.Add(-10*day), now.Add(80*day))
	cases := []struct {
		name string
		leaf *x509.Certificate
		now  time.Time
		want bool
	}{
		{"none", nil, now, true},
		{"fresh 90-day", cert90, now, false},
		{"31 days left", cert90, now.Add(49 * day), false},
		{"29 days left", cert90, now.Add(51 * day), true},
		{"expired", cert90, now.Add(81 * day), true},
		{"missing SAN", certLeaf(t, names[:1], now.Add(-day), now.Add(89*day)), now, true},
		// 6-day certificate: renew with 2 days left, not continuously.
		{"short-lived fresh", certLeaf(t, names, now.Add(-day), now.Add(5*day)), now, false},
		{"short-lived due", certLeaf(t, names, now.Add(-5*day), now.Add(day)), now, true},
	}
	for _, c := range cases {
		got, why := needsRenewal(c.leaf, names, c.now, 30*day)
		if got != c.want || got && why == "" {
			t.Errorf("%s: needsRenewal = %v (%q), want %v", c.name, got, why, c.want)
		}
	}
	if at := renewAt(cert90, 30*day); !at.Equal(now.Add(50 * day)) {
		t.Errorf("renewAt = %v", at)
	}
}

func TestBackoff(t *testing.T) {
	now := time.Now()
	plain := errors.New("connection refused")
	want := []time.Duration{2 * time.Minute, 10 * time.Minute, 30 * time.Minute, time.Hour, 3 * time.Hour, 6 * time.Hour, 12 * time.Hour, 12 * time.Hour}
	for i, w := range want {
		if got := backoff(i+1, plain, now); got != w {
			t.Errorf("backoff(%d) = %v, want %v", i+1, got, w)
		}
	}
	// Four attempts (initial + 3 retries) fit in the first hour: below the
	// CA's 5 failed validations per name and hour.
	if sum := want[0] + want[1] + want[2]; sum >= time.Hour {
		t.Errorf("first retries span %v", sum)
	}

	var rl error = &legoacme.RateLimitedError{ProblemDetails: &legoacme.ProblemDetails{Type: legoacme.RateLimitedErr, Detail: "too many"}, RetryAfter: "7200"}
	wrapped := fmt.Errorf("acme: obtain: %w", errors.Join(errors.New("x"), fmt.Errorf("mail.uplance.cloud: %w", rl)))
	if got := backoff(1, wrapped, now); got != 2*time.Hour {
		t.Errorf("rate limited with Retry-After 7200: %v", got)
	}
	pd := fmt.Errorf("x: %w", &legoacme.ProblemDetails{Type: legoacme.RateLimitedErr})
	if got := backoff(1, pd, now); got != time.Hour {
		t.Errorf("rate limited, no Retry-After: %v", got)
	}
	if got := backoff(6, errors.New("urn:ietf:params:acme:error:rateLimited: slow down"), now); got != 6*time.Hour {
		t.Errorf("rate limited text, 6th failure: %v", got)
	}
	// Let's Encrypt load shedding is not a rate limit: retry on the normal steps.
	busy := errors.New("acme: error: 503 :: POST :: https://acme-v02.api.letsencrypt.org/acme/chall/1/2/x :: urn:ietf:params:acme:error:rateLimited :: Service busy; retry later.")
	if got := backoff(1, busy, now); got != 2*time.Minute {
		t.Errorf("service busy, 1st failure: %v", got)
	}
	busyPD := fmt.Errorf("x: %w", &legoacme.ProblemDetails{Type: legoacme.RateLimitedErr, HTTPStatus: 503})
	if got := backoff(2, busyPD, now); got != 10*time.Minute {
		t.Errorf("service busy problem, 2nd failure: %v", got)
	}
	date := now.Add(3 * time.Hour).UTC().Format(http.TimeFormat)
	if got := parseRetryAfter(date, now); got < 2*time.Hour+59*time.Minute || got > 3*time.Hour {
		t.Errorf("Retry-After date: %v", got)
	}
}

// fakeIssuer hands out certificates made by the test.
type fakeIssuer struct {
	mu    sync.Mutex
	calls int
	err   error
	make  func(domains []string) ([]byte, []byte)
}

func (f *fakeIssuer) Obtain(_ context.Context, domains []string) ([]byte, []byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, nil, f.err
	}
	c, k := f.make(domains)
	return c, k, nil
}

func newTestProvider(t *testing.T, dataDir string, env map[string]string) *Provider {
	t.Helper()
	p, err := New(tlsprov.Params{Hostname: "mail.uplance.cloud", DataDir: dataDir, Getenv: envOf(env),
		Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// served returns the certificate a TLS client sees.
func served(t *testing.T, p *Provider) *x509.Certificate {
	t.Helper()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		srv := tls.Server(c1, p.TLSConfig())
		_ = srv.Handshake()
	}()
	cl := tls.Client(c2, &tls.Config{InsecureSkipVerify: true, ServerName: "mail.uplance.cloud"})
	if err := cl.Handshake(); err != nil {
		t.Fatal(err)
	}
	return cl.ConnectionState().PeerCertificates[0]
}

func TestIssueRenewAndHotSwap(t *testing.T) {
	dir := t.TempDir()
	env := map[string]string{envDomains: "mail.casacloner.com"}
	p := newTestProvider(t, dir, env)
	now := time.Now().Truncate(time.Second) // x509 times have second precision
	p.now = func() time.Time { return now }
	if got := served(t, p); got.Subject.Organization[0] != "Uplance Mail (dev)" {
		t.Fatalf("before issuance want the self-signed stand-in, got %v", got.Subject)
	}

	day := 24 * time.Hour
	fi := &fakeIssuer{make: func(d []string) ([]byte, []byte) { return makeCert(t, d, now.Add(-time.Hour), now.Add(90*day)) }}
	p.issuer = fi
	wait := p.step(context.Background())
	if fi.calls != 1 || wait != maxSleep {
		t.Fatalf("first step: calls=%d wait=%v", fi.calls, wait)
	}
	first := served(t, p)
	if fmt.Sprint(first.DNSNames) != "[mail.uplance.cloud mail.casacloner.com]" {
		t.Fatalf("served %v", first.DNSNames)
	}
	for _, f := range []string{fileCert, fileCertKey} {
		if _, err := os.Stat(filepath.Join(p.files.dir, f)); err != nil {
			t.Errorf("%s not stored: %v", f, err)
		}
	}
	if filepath.Base(p.files.dir) != "acme-v02.api.letsencrypt.org" || filepath.Base(filepath.Dir(p.files.dir)) != "acme" {
		t.Errorf("stored under %s", p.files.dir)
	}

	// Not due: no call, sleep until the renewal point (capped).
	now = now.Add(59 * day)
	// 59 days in, the renewal point is 60 days in: one day, capped at 12 h.
	if wait := p.step(context.Background()); fi.calls != 1 || wait != maxSleep {
		t.Fatalf("not due: calls=%d wait=%v", fi.calls, wait)
	}
	now = now.Add(day - 2*time.Hour)
	if wait := p.step(context.Background()); fi.calls != 1 || wait != 2*time.Hour {
		t.Fatalf("2 h before the renewal point: calls=%d wait=%v", fi.calls, wait)
	}

	// Due: renewed and swapped without touching TLSConfig.
	now = now.Add(3 * time.Hour)
	cfg := p.TLSConfig()
	p.step(context.Background())
	if fi.calls != 2 {
		t.Fatalf("not renewed: calls=%d", fi.calls)
	}
	if p.TLSConfig() != cfg {
		t.Error("TLSConfig changed identity")
	}
	if second := served(t, p); second.SerialNumber.Cmp(first.SerialNumber) == 0 {
		t.Error("handshake still serves the old certificate")
	}

	// A restart loads the stored certificate and needs nothing.
	p2 := newTestProvider(t, dir, env)
	p2.now = p.now
	p2.issuer = &fakeIssuer{err: errors.New("must not be called")}
	if c := p2.cert.Load(); c == nil || c.Leaf.SerialNumber.Cmp(p.cert.Load().Leaf.SerialNumber) != 0 {
		t.Fatal("restart did not load the stored certificate")
	}
	p2.step(context.Background())
	if p2.issuer.(*fakeIssuer).calls != 0 {
		t.Error("restart re-requested a valid certificate")
	}

	// A new SAN triggers a request at once.
	env[envDomains] = "mail.casacloner.com,autoconfig.uplance.cloud"
	p3 := newTestProvider(t, dir, env)
	p3.now, p3.issuer = p.now, fi
	p3.step(context.Background())
	if fi.calls != 3 || len(served(t, p3).DNSNames) != 3 {
		t.Errorf("SAN change: calls=%d", fi.calls)
	}
}

func TestFailureBackoffPersists(t *testing.T) {
	dir := t.TempDir()
	p := newTestProvider(t, dir, nil)
	now := time.Now()
	p.now = func() time.Time { return now }
	fi := &fakeIssuer{err: errors.New("acme: obtain: 403 :: urn:ietf:params:acme:error:unauthorized :: invalid response from http://mail.uplance.cloud/.well-known/acme-challenge/x: 404")}
	p.issuer = fi

	if wait := p.step(context.Background()); wait != 2*time.Minute || fi.calls != 1 {
		t.Fatalf("first failure: wait=%v calls=%d", wait, fi.calls)
	}
	st := p.files.loadState()
	if st.Failures != 1 || !strings.Contains(st.LastError, "404") || !st.NextAttempt.Equal(now.Add(2*time.Minute)) {
		t.Fatalf("state = %+v", st)
	}
	// Within the backoff (also after a restart): no request.
	p2 := newTestProvider(t, dir, nil)
	p2.now, p2.issuer = p.now, fi
	now = now.Add(time.Minute)
	if wait := p2.step(context.Background()); fi.calls != 1 || wait != time.Minute {
		t.Fatalf("during backoff: calls=%d wait=%v", fi.calls, wait)
	}
	// After it: second failure, longer wait.
	now = now.Add(2 * time.Minute)
	if wait := p2.step(context.Background()); fi.calls != 2 || wait != 10*time.Minute {
		t.Fatalf("second failure: calls=%d wait=%v", fi.calls, wait)
	}
	// Rate limited: at least an hour.
	now = now.Add(11 * time.Minute)
	fi.err = &legoacme.RateLimitedError{ProblemDetails: &legoacme.ProblemDetails{Type: legoacme.RateLimitedErr}}
	if wait := p2.step(context.Background()); wait != time.Hour {
		t.Fatalf("rate limited: wait=%v", wait)
	}
	// Success clears the state.
	now = now.Add(time.Hour)
	fi.err = nil
	fi.make = func(d []string) ([]byte, []byte) {
		return makeCert(t, d, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	}
	p2.step(context.Background())
	if _, err := os.Stat(filepath.Join(p2.files.dir, fileState)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("state not cleared: %v", err)
	}
}

func TestInstallRejectsWrongCertificate(t *testing.T) {
	p := newTestProvider(t, t.TempDir(), map[string]string{envDomains: "mail.casacloner.com"})
	now := time.Now()
	c, k := makeCert(t, []string{"mail.uplance.cloud"}, now, now.Add(24*time.Hour))
	if err := p.install(c, k, p.opts.Domains); err == nil || !strings.Contains(err.Error(), "mail.casacloner.com") {
		t.Errorf("missing SAN accepted: %v", err)
	}
	_, k2 := makeCert(t, []string{"mail.uplance.cloud"}, now, now.Add(24*time.Hour))
	if err := p.install(c, k2, p.opts.Domains); err == nil {
		t.Error("mismatched key accepted")
	}
	if p.cert.Load() != nil {
		t.Error("rejected certificate installed")
	}
	// A corrupt stored pair falls back to self-signed instead of failing startup.
	if err := os.WriteFile(filepath.Join(p.files.dir, fileCert), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p.files.dir, fileCertKey), k, 0o600); err != nil {
		t.Fatal(err)
	}
	p2 := newTestProvider(t, filepath.Dir(filepath.Dir(p.files.dir)), map[string]string{envDomains: "mail.casacloner.com"})
	if p2.cert.Load() != nil {
		t.Error("corrupt certificate loaded")
	}
}

func TestAccountStorage(t *testing.T) {
	f := files{dir: t.TempDir()}
	a, err := loadAccount(f, "admin@uplance.cloud")
	if err != nil || a.key == nil || a.Registration != nil {
		t.Fatalf("new account: %+v %v", a, err)
	}
	a.Registration = &registration.Resource{URI: "https://ca.example/acct/1"}
	if err := saveAccount(f, a); err != nil {
		t.Fatal(err)
	}
	b, err := loadAccount(f, "admin@uplance.cloud")
	if err != nil || b.Registration == nil || b.Registration.URI != "https://ca.example/acct/1" {
		t.Fatalf("reload: %+v %v", b, err)
	}
	if !b.key.(*ecdsa.PrivateKey).Equal(a.key.(*ecdsa.PrivateKey)) {
		t.Error("account key changed")
	}
	c, err := loadAccount(f, "other@uplance.cloud")
	if err != nil || c.Registration != nil {
		t.Errorf("email change should re-register: %+v %v", c, err)
	}
}

func TestModuleServesChallenge(t *testing.T) {
	e := apptest.Start(t, apptest.WithConfig(func(c *config.Config) {
		c.TLSMode = "acme"
		c.Hostname = "mail.example.com"
	}), apptest.WithEnv(envDomains, "mail.example.org"))
	p, ok := e.App.TLS.(*Provider)
	if !ok {
		t.Fatalf("a.TLS is %T", e.App.TLS)
	}
	if p.issuer != nil {
		t.Error("offline Start created an issuer")
	}
	_ = p.Present("mail.example.com", "tok-123_ABC", "tok-123_ABC.thumb")
	get := func(path string) (int, string) {
		resp, err := http.Get(e.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := get("/.well-known/acme-challenge/tok-123_ABC"); code != 200 || body != "tok-123_ABC.thumb" {
		t.Errorf("challenge: %d %q", code, body)
	}
	_ = p.CleanUp("mail.example.com", "tok-123_ABC", "")
	if code, _ := get("/.well-known/acme-challenge/tok-123_ABC"); code != 404 {
		t.Errorf("after cleanup: %d", code)
	}
	// Until the first issuance the self-signed stand-in covers all names.
	if got := served(t, p); fmt.Sprint(got.DNSNames) != "[mail.example.com mail.example.org]" {
		t.Errorf("stand-in names %v", got.DNSNames)
	}
}

// runUntil runs p.run until n orders were made (or 10 s passed) and returns
// the names of each order.
func runUntil(t *testing.T, p *Provider, fi *fakeIssuer, ordered func() [][]string, n int, during func()) [][]string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.run(ctx); close(done) }()
	if during != nil {
		during()
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		fi.mu.Lock()
		calls := fi.calls
		fi.mu.Unlock()
		if calls >= n || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	return ordered()
}

// At start the first order waits for the sources that learn their names
// asynchronously (wkd after its DNS check) and includes them: an order made
// a moment too early would leave them off the certificate for a day
// (extrasEvery). This holds on the very first start (no certificate yet) and
// after a restart with one.
func TestFirstOrderWaitsForPendingNames(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprint("restart=", restart), func(t *testing.T) {
			p := newTestProvider(t, t.TempDir(), map[string]string{envDomains: "mail.casacloner.com"})
			now := time.Now().Truncate(time.Second)
			p.now = func() time.Time { return now }
			day := 24 * time.Hour
			var mu sync.Mutex
			var orders [][]string
			fi := &fakeIssuer{make: func(d []string) ([]byte, []byte) {
				mu.Lock()
				orders = append(orders, append([]string(nil), d...))
				mu.Unlock()
				// Issued two days ago, like the certificate a real restart
				// finds: extrasEvery does not hold the next order back.
				return makeCert(t, d, now.Add(-2*day), now.Add(88*day))
			}}
			ordered := func() [][]string {
				mu.Lock()
				defer mu.Unlock()
				return append([][]string(nil), orders...)
			}
			p.issuer = fi
			want := 1
			if restart {
				p.step(context.Background()) // the certificate of the configured names
				want = 2
			}
			// Known at once (Init): the pay host. Known after a check: wkd.
			p.AddNames(func(context.Context) []string { return []string{"pay.example.org"} })
			var wkdMu sync.Mutex
			var wkd []string
			ready := p.AddPendingNames(func(context.Context) []string {
				wkdMu.Lock()
				defer wkdMu.Unlock()
				return append([]string(nil), wkd...)
			})
			got := runUntil(t, p, fi, ordered, want, func() {
				// Nothing is ordered while the check runs, however long.
				time.Sleep(200 * time.Millisecond)
				if n := len(ordered()); n != want-1 {
					t.Errorf("ordered before the pending source was ready: %v", ordered())
				}
				wkdMu.Lock()
				wkd = []string{"openpgpkey.example.org"}
				wkdMu.Unlock()
				ready()
				ready() // harmless twice
			})
			if len(got) != want {
				t.Fatalf("orders %v", got)
			}
			last := fmt.Sprint(got[want-1])
			if !strings.Contains(last, "pay.example.org") || !strings.Contains(last, "openpgpkey.example.org") {
				t.Errorf("the first order after start left a name out: %s", last)
			}
			if p.pendingSources() != 0 {
				t.Errorf("pending %d", p.pendingSources())
			}
		})
	}
}

// A pending source that never reports ready holds the first order back for
// startWait only: then the certificate is ordered with the names known.
func TestPendingNamesWaitIsBounded(t *testing.T) {
	defer func(old time.Duration) { startWait = old }(startWait)
	startWait = 100 * time.Millisecond
	p := newTestProvider(t, t.TempDir(), map[string]string{envDomains: "mail.casacloner.com"})
	var mu sync.Mutex
	var orders [][]string
	fi := &fakeIssuer{make: func(d []string) ([]byte, []byte) {
		mu.Lock()
		orders = append(orders, append([]string(nil), d...))
		mu.Unlock()
		return makeCert(t, d, time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour))
	}}
	p.issuer = fi
	p.AddPendingNames(func(context.Context) []string { return nil }) // never ready
	got := runUntil(t, p, fi, func() [][]string {
		mu.Lock()
		defer mu.Unlock()
		return append([][]string(nil), orders...)
	}, 1, nil)
	if len(got) != 1 || fmt.Sprint(got[0]) != "[mail.uplance.cloud mail.casacloner.com]" {
		t.Fatalf("orders %v", got)
	}
}
