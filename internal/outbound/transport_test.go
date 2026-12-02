package outbound

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"

	"uplancemail/internal/dkimkeys"
	_ "uplancemail/internal/domains" // its migrations create domains_dkim_keys (Ed25519 keys)
	"uplancemail/internal/store"
)

// tlsSetup is a harness whose fake MX presents a certificate for
// mx.secure.test that the delivery trusts (roots), so MTA-STS enforce can
// succeed.
func tlsSetup(t *testing.T) (*harness, *fetchCounter) {
	t.Helper()
	cfg := selfSigned(t, "mx.secure.test")
	h := setup(t, cfg)
	leaf, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	f := &fetchCounter{policies: map[string]string{}}
	h.q.setNet(netDeps{resolver: h.res, dialer: fakeDialer{h.mx.addr}, fetcher: f, roots: roots, allowPrivate: true})
	return h, f
}

// fetchCounter is a PolicyFetcher that counts fetches.
type fetchCounter struct {
	mu       sync.Mutex
	policies map[string]string
	n        map[string]int
	err      error
}

func (f *fetchCounter) set(domain, policy string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.policies[domain] = policy
}

func (f *fetchCounter) count(domain string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.n[domain]
}

func (f *fetchCounter) FetchPolicy(_ context.Context, domain string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.n == nil {
		f.n = map[string]int{}
	}
	f.n[domain]++
	if f.err != nil {
		return nil, f.err
	}
	if p, ok := f.policies[domain]; ok {
		return []byte(p), nil
	}
	return nil, errors.New("HTTP 404")
}

func (h *harness) tlsResults(domain string) map[string]int {
	h.t.Helper()
	rows, err := h.st.Reader().Query(`SELECT policy_type || '|' || mx_host || '|' || result_type, sessions FROM outbound_tls_results WHERE domain = ?`, domain)
	if err != nil {
		h.t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			h.t.Fatal(err)
		}
		out[k] += n
	}
	return out
}

func TestMTASTSEnforceAndTesting(t *testing.T) {
	h, f := tlsSetup(t)
	for _, d := range []string{"secure.test", "badcert.test", "loose.test"} {
		h.res.txt["_mta-sts."+d] = []string{"v=STSv1; id=1"}
	}
	h.res.mx["secure.test"] = []*net.MX{{Host: "mx.secure.test.", Pref: 10}}
	h.res.mx["badcert.test"] = []*net.MX{{Host: "mx.badcert.test.", Pref: 10}} // the MX's certificate is for mx.secure.test
	h.res.mx["loose.test"] = []*net.MX{{Host: "mx.loose.test.", Pref: 10}}
	h.res.mx["plain.test"] = []*net.MX{{Host: "mx.plain.test.", Pref: 10}}
	f.set("secure.test", "version: STSv1\nmode: enforce\nmx: *.secure.test\nmax_age: 86400\n")
	f.set("badcert.test", "version: STSv1\nmode: enforce\nmx: mx.badcert.test\nmax_age: 86400\n")
	f.set("loose.test", "version: STSv1\nmode: testing\nmx: mx.other.test\nmax_age: 86400\n")

	// A host whose TLS failed before is normally tried in plaintext; never under enforce.
	h.q.tlsBad.mark("mx.secure.test", time.Now())
	rec, err := h.userSubmit("alice@example.test", []string{"a@secure.test", "b@badcert.test", "c@loose.test", "d@plain.test"},
		simpleMsg("alice@example.test", "a@secure.test", "sts"))
	if err != nil {
		t.Fatal(err)
	}
	h.waitRcpt(rec.ID, "a@secure.test", func(s rcptState) bool { return s.status == "delivered" })
	for _, m := range h.mx.received() {
		if m.rcpts[0] == "a@secure.test" && !m.tls {
			t.Error("enforced domain delivered without TLS")
		}
	}
	// Enforce with a certificate that does not match the MX name: deferred.
	if s := h.waitRcpt(rec.ID, "b@badcert.test", func(s rcptState) bool { return s.attempts > 0 }); s.status != "queued" ||
		s.lastStatus != "4.7.5" || !strings.Contains(s.lastError, "MTA-STS") {
		t.Errorf("enforce with a bad certificate must defer: %+v", s)
	}
	// Testing: MX outside the policy and a certificate for another name are delivered, but recorded.
	h.waitRcpt(rec.ID, "c@loose.test", func(s rcptState) bool { return s.status == "delivered" })
	h.waitRcpt(rec.ID, "d@plain.test", func(s rcptState) bool { return s.status == "delivered" })

	waitFor(t, "TLS results", func() bool { return len(h.tlsResults("plain.test")) > 0 && len(h.tlsResults("loose.test")) > 0 })
	if got := h.tlsResults("secure.test"); got["sts|mx.secure.test|success"] != 1 || len(got) != 1 {
		t.Errorf("secure.test results: %v", got)
	}
	if got := h.tlsResults("badcert.test"); got["sts|mx.badcert.test|certificate-host-mismatch"] != 1 {
		t.Errorf("badcert.test results: %v", got)
	}
	if got := h.tlsResults("loose.test"); got["sts|mx.loose.test|certificate-host-mismatch"] != 1 {
		t.Errorf("loose.test results: %v", got)
	}
	// Without a policy an unverified certificate is still a TLS session.
	if got := h.tlsResults("plain.test"); got["no-policy-found|mx.plain.test|success"] != 1 {
		t.Errorf("plain.test results: %v", got)
	}
	if n := h.count(`SELECT count(*) FROM outbound_tls_results WHERE policy LIKE '%127.0.0.1%' OR mx_host LIKE '%127.0.0.1%' OR domain LIKE '%127.0.0.1%'`); n != 0 {
		t.Error("an IP address was stored")
	}

	// The admin view.
	h.env.Admin("root@example.test", pw)
	c := h.env.Login("root@example.test", pw)
	var sum TLSSummaryDTO
	if code := c.Get("/api/admin/outbound/tls?days=7", &sum); code != http.StatusOK || sum.Success < 2 || sum.Failure < 2 || sum.Policies != 3 ||
		sum.Rows[0].ResultType == "success" {
		t.Fatalf("tls summary: HTTP %d %+v", code, sum)
	}
}

// Enforce: an MX the policy does not list is never tried, also with TLS.
func TestMTASTSEnforceMXMismatch(t *testing.T) {
	h, f := tlsSetup(t)
	h.res.txt["_mta-sts.mism.test"] = []string{"v=STSv1; id=1"}
	h.res.mx["mism.test"] = []*net.MX{{Host: "mx.secure.test.", Pref: 10}}
	f.set("mism.test", "version: STSv1\nmode: enforce\nmx: mail.mism.test\nmax_age: 86400\n")
	rec, err := h.userSubmit("alice@example.test", []string{"a@mism.test"}, simpleMsg("alice@example.test", "a@mism.test", "x"))
	if err != nil {
		t.Fatal(err)
	}
	if s := h.waitRcpt(rec.ID, "a@mism.test", func(s rcptState) bool { return s.attempts > 0 }); s.status != "queued" || s.lastStatus != "4.7.5" {
		t.Fatalf("mismatching MX: %+v", s)
	}
	if len(h.mx.received()) != 0 {
		t.Fatal("delivered to an MX outside the policy")
	}
	waitFor(t, "TLS results", func() bool { return len(h.tlsResults("mism.test")) > 0 })
	if got := h.tlsResults("mism.test"); got["sts|mx.secure.test|validation-failure"] != 1 {
		t.Errorf("results: %v", got)
	}
}

// The policy cache follows the TXT id and max_age (RFC 8461 5.1) and
// survives a restart.
func TestMTASTSCache(t *testing.T) {
	h := setup(t, nil)
	f := &fetchCounter{policies: map[string]string{"c.test": "version: STSv1\nmode: enforce\nmx: mx.c.test\nmax_age: 3600\n"}}
	n := netDeps{resolver: h.res, dialer: fakeDialer{h.mx.addr}, fetcher: f, allowPrivate: true}
	now := time.Now()
	q := &Queue{st: h.st, log: slog.New(slog.DiscardHandler), now: func() time.Time { return now }}
	ctx := context.Background()
	h.res.txt["_mta-sts.c.test"] = []string{"v=STSv1; id=one"}

	p, fail := q.sts.lookup(ctx, q, n, "c.test")
	if p == nil || p.Mode != "enforce" || p.ID != "one" || fail != "" || f.count("c.test") != 1 {
		t.Fatalf("first lookup: %+v %q %d", p, fail, f.count("c.test"))
	}
	// Same id: cached, no fetch.
	if p, _ = q.sts.lookup(ctx, q, n, "c.test"); p == nil || f.count("c.test") != 1 {
		t.Fatalf("same id refetched (%d)", f.count("c.test"))
	}
	// New id: fetched again.
	h.res.txt["_mta-sts.c.test"] = []string{"v=STSv1; id=two"}
	f.set("c.test", "version: STSv1\nmode: testing\nmx: mx.c.test\nmax_age: 3600\n")
	if p, _ = q.sts.lookup(ctx, q, n, "c.test"); p == nil || p.Mode != "testing" || p.ID != "two" || f.count("c.test") != 2 {
		t.Fatalf("new id: %+v %d", p, f.count("c.test"))
	}
	// The TXT record disappears: the cached policy stays in force until max_age ...
	delete(h.res.txt, "_mta-sts.c.test")
	now = now.Add(30 * time.Minute)
	if p, _ = q.sts.lookup(ctx, q, n, "c.test"); p == nil || p.ID != "two" {
		t.Fatal("cached policy dropped before max_age")
	}
	// ... and is restored from the database by a new process.
	q2 := &Queue{st: h.st, log: q.log, now: q.now}
	if p, _ = q2.sts.lookup(ctx, q2, n, "c.test"); p == nil || p.ID != "two" || f.count("c.test") != 2 {
		t.Fatalf("after restart: %+v %d", p, f.count("c.test"))
	}
	// After max_age without a record: no policy.
	now = now.Add(time.Hour)
	if p, _ = q.sts.lookup(ctx, q, n, "c.test"); p != nil {
		t.Fatal("expired policy still in force")
	}
	// A failed fetch of a new id keeps a still valid policy and is reported.
	h.res.txt["_mta-sts.c.test"] = []string{"v=STSv1; id=three"}
	f.set("c.test", "version: STSv1\nmode: enforce\nmx: mx.c.test\nmax_age: 3600\n")
	if p, _ = q.sts.lookup(ctx, q, n, "c.test"); p == nil || p.ID != "three" {
		t.Fatal("refetch")
	}
	h.res.txt["_mta-sts.c.test"] = []string{"v=STSv1; id=four"}
	f.mu.Lock()
	f.err = errors.New("connection refused")
	f.mu.Unlock()
	p, fail = q.sts.lookup(ctx, q, n, "c.test")
	if p == nil || p.ID != "three" || fail != resultSTSFetch {
		t.Fatalf("failed fetch: %+v %q", p, fail)
	}
	// Retried at most every 10 minutes.
	before := f.count("c.test")
	q.sts.lookup(ctx, q, n, "c.test")
	if f.count("c.test") != before {
		t.Fatal("failed fetch retried at once")
	}
	// An invalid policy is reported as such.
	f.mu.Lock()
	f.err = nil
	f.mu.Unlock()
	f.set("c.test", "version: STSv1\nmode: sometimes\n")
	now = now.Add(11 * time.Minute)
	if _, fail = q.sts.lookup(ctx, q, n, "c.test"); fail != resultSTSInvalid {
		t.Fatalf("invalid policy: %q", fail)
	}
}

// The HTTPS fetch: valid certificate, no redirects, text/plain, size limit.
func TestPolicyFetcherLimits(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("version: STSv1\nmode: testing\nmx: a.test\nmax_age: 86400\n"))
	})
	mux.HandleFunc("/big", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write(bytes.Repeat([]byte("x"), maxPolicySize+10))
	})
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ok", http.StatusFound) })
	mux.HandleFunc("/html", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("version: STSv1"))
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	ctx := context.Background()
	f := newHTTPPolicyFetcher(&net.Dialer{Timeout: 5 * time.Second})
	// The test server's certificate is not trusted: sts-webpki-invalid.
	_, err := f.get(ctx, srv.URL+"/ok")
	if err == nil || fetchFailure(err, false) != resultSTSWebPKI {
		t.Fatalf("untrusted certificate: %v (%s)", err, fetchFailure(err, false))
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	f.client.Transport.(*http.Transport).TLSClientConfig.RootCAs = pool
	if b, err := f.get(ctx, srv.URL+"/ok"); err != nil || !strings.HasPrefix(string(b), "version: STSv1") {
		t.Fatalf("ok: %v %q", err, b)
	}
	for path, want := range map[string]string{"/big": "larger than", "/redirect": "HTTP 302", "/html": "content type"} {
		if _, err := f.get(ctx, srv.URL+path); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", path, err)
		} else if fetchFailure(err, false) != resultSTSFetch {
			t.Errorf("%s classified as %s", path, fetchFailure(err, false))
		}
	}
}

func TestTLSFailureTypes(t *testing.T) {
	if r := tlsFailure(x509.HostnameError{Host: "a"}); r != resultHostMismatch {
		t.Error(r)
	}
	if r := tlsFailure(x509.CertificateInvalidError{Reason: x509.Expired}); r != resultCertExpired {
		t.Error(r)
	}
	if r := tlsFailure(x509.UnknownAuthorityError{}); r != resultCertNotTrusted {
		t.Error(r)
	}
	if r := tlsFailure(nil); r != resultValidation {
		t.Error(r)
	}
	if r := fetchFailure(errors.New("x"), true); r != resultSTSInvalid {
		t.Error(r)
	}
}

// With an active Ed25519 key the message carries two DKIM signatures that
// both verify (RFC 8463).
func TestEd25519DualSigning(t *testing.T) {
	h := setup(t, selfSigned(t, "mx.remote.test"))
	ctx := context.Background()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	edPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	edTXT, err := dkimkeys.TXTRecord(edPEM)
	if err != nil {
		t.Fatal(err)
	}
	dom, _ := h.st.DomainByName(ctx, "example.test")
	err = h.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO domains_dkim_keys (domain_id, selector, algorithm, state, private_key, public_txt, created_at)
			VALUES (?, 'ed1', 'ed25519', 'active', ?, ?, ?)`, dom.ID, edPEM, edTXT, time.Now().UnixMilli())
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.userSubmit("alice@example.test", []string{"carol@remote.test"}, simpleMsg("alice@example.test", "carol@remote.test", "two sigs")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "remote delivery", func() bool { return len(h.mx.received()) == 1 })
	got := h.mx.received()[0]
	vs, err := dkim.VerifyWithOptions(bytes.NewReader(got.data), &dkim.VerifyOptions{LookupTXT: func(name string) ([]string, error) {
		switch name {
		case "sel1._domainkey.example.test":
			return []string{h.txt}, nil
		case "ed1._domainkey.example.test":
			return []string{edTXT}, nil
		}
		return nil, notFound(name)
	}})
	if err != nil || len(vs) != 2 {
		t.Fatalf("verifications: %v %+v", err, vs)
	}
	for _, v := range vs {
		if v.Err != nil || v.Domain != "example.test" {
			t.Errorf("signature: %+v", v)
		}
	}
	if !bytes.Contains(got.data, []byte("a=ed25519-sha256")) || !bytes.Contains(got.data, []byte("a=rsa-sha256")) {
		t.Error("expected one ed25519-sha256 and one rsa-sha256 signature")
	}
}
