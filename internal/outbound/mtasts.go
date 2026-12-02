package outbound

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"uplancemail/internal/store"
)

// PolicyFetcher downloads https://mta-sts.<domain>/.well-known/mta-sts.txt.
type PolicyFetcher interface {
	FetchPolicy(ctx context.Context, domain string) ([]byte, error)
}

type httpPolicyFetcher struct{ client *http.Client }

// Limits of a policy fetch (RFC 8461 3.3: a policy is small text; senders
// should not wait long for it).
const (
	maxPolicySize = 64 << 10
	policyTimeout = 30 * time.Second
)

// newHTTPPolicyFetcher builds the MTA-STS client on d, the shared safe
// dialer (no proxy: the dialer's address filter must see the real target).
// The server certificate must be valid for mta-sts.<domain> (WebPKI, system
// roots; the default transport verifies it), redirects are not followed and
// the whole request has policyTimeout.
func newHTTPPolicyFetcher(d Dialer) *httpPolicyFetcher {
	tr := &http.Transport{DialContext: d.DialContext, Proxy: nil, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 15 * time.Second,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, MaxIdleConns: 10, IdleConnTimeout: time.Minute, ForceAttemptHTTP2: true,
		MaxResponseHeaderBytes: 32 << 10}
	return &httpPolicyFetcher{client: &http.Client{Transport: tr, Timeout: policyTimeout,
		// RFC 8461 3.3: redirects must not be followed.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (f *httpPolicyFetcher) FetchPolicy(ctx context.Context, domain string) ([]byte, error) {
	return f.get(ctx, "https://mta-sts."+domain+"/.well-known/mta-sts.txt")
}

func (f *httpPolicyFetcher) get(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "UplanceMail-MTA-STS/1")
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mta-sts: HTTP %d", resp.StatusCode)
	}
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mt != "text/plain" {
		return nil, fmt.Errorf("mta-sts: content type %q", mt)
	}
	if resp.ContentLength > maxPolicySize {
		return nil, fmt.Errorf("mta-sts: policy larger than %d bytes", maxPolicySize)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxPolicySize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxPolicySize {
		return nil, fmt.Errorf("mta-sts: policy larger than %d bytes", maxPolicySize)
	}
	return b, nil
}

// stsPolicy is a parsed MTA-STS policy.
type stsPolicy struct {
	ID      string
	Mode    string // enforce, testing, none
	MX      []string
	MaxAge  time.Duration
	Expires time.Time
}

// matches reports whether an MX host is allowed by the policy.
func (p *stsPolicy) matches(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, pat := range p.MX {
		pat = strings.ToLower(strings.TrimSuffix(pat, "."))
		if rest, ok := strings.CutPrefix(pat, "*."); ok {
			if i := strings.IndexByte(host, '.'); i > 0 && host[i+1:] == rest {
				return true
			}
		} else if host == pat {
			return true
		}
	}
	return false
}

func parsePolicy(b []byte) (*stsPolicy, error) {
	p := &stsPolicy{}
	var version string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "version":
			version = v
		case "mode":
			p.Mode = v
		case "mx":
			p.MX = append(p.MX, v)
		case "max_age":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				return nil, errors.New("mta-sts: bad max_age")
			}
			p.MaxAge = time.Duration(min(n, 31557600)) * time.Second
		}
	}
	if version != "STSv1" {
		return nil, errors.New("mta-sts: bad version")
	}
	switch p.Mode {
	case "enforce", "testing":
		if len(p.MX) == 0 {
			return nil, errors.New("mta-sts: no mx")
		}
	case "none":
	default:
		return nil, errors.New("mta-sts: bad mode")
	}
	if p.MaxAge <= 0 {
		return nil, errors.New("mta-sts: missing max_age")
	}
	return p, nil
}

// stsTXTID returns the id of the domain's _mta-sts TXT record ("" if none).
func stsTXTID(txts []string) string {
	var id string
	n := 0
	for _, t := range txts {
		if !strings.HasPrefix(t, "v=STSv1") {
			continue
		}
		n++
		for _, f := range strings.Split(t, ";") {
			if k, v, ok := strings.Cut(strings.TrimSpace(f), "="); ok && k == "id" {
				id = strings.TrimSpace(v)
			}
		}
	}
	if n != 1 { // RFC 8461 3.1: several records = no policy
		return ""
	}
	return id
}

// stsCache keeps policies in memory, backed by outbound_mtasts.
type stsCache struct {
	mu       sync.Mutex
	loaded   bool
	policies map[string]*stsPolicy
	failed   map[string]time.Time // last failed fetch, to avoid hammering
}

func (c *stsCache) load(ctx context.Context, st *store.Store) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loaded {
		return
	}
	c.loaded = true
	c.policies, c.failed = map[string]*stsPolicy{}, map[string]time.Time{}
	rows, err := st.Reader().QueryContext(ctx, `SELECT domain, policy_id, mode, mx, max_age, expires_at FROM outbound_mtasts`)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var d, mx string
		var exp, age int64
		p := &stsPolicy{}
		if rows.Scan(&d, &p.ID, &p.Mode, &mx, &age, &exp) == nil {
			p.MX, p.MaxAge, p.Expires = strings.Fields(mx), time.Duration(age)*time.Second, time.UnixMilli(exp)
			c.policies[d] = p
		}
	}
}

// lookup returns the policy in force for domain, or nil (RFC 8461 section
// 5.1): the _mta-sts TXT id is looked up on every call; a cached policy with
// the same id stays in force until its max_age runs out, a new id makes it
// fetch the policy (at most every 10 minutes after a failed fetch). A failed
// fetch keeps a still valid cached policy and otherwise means "no policy"
// (fail open, as the RFC prescribes for policies not yet known). fail is
// the TLS-RPT result type of a failed fetch, "" otherwise.
func (c *stsCache) lookup(ctx context.Context, q *Queue, n netDeps, domain string) (p *stsPolicy, fail string) {
	c.load(ctx, q.st)
	now := q.now()
	c.mu.Lock()
	cached := c.policies[domain]
	if cached != nil && !now.Before(cached.Expires) {
		cached = nil
	}
	lastFail := c.failed[domain]
	c.mu.Unlock()

	tctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	txts, err := n.resolver.LookupTXT(tctx, "_mta-sts."+domain)
	cancel()
	id := ""
	if err == nil {
		id = stsTXTID(txts)
	}
	if id == "" || (cached != nil && cached.ID == id) || now.Sub(lastFail) < 10*time.Minute {
		return cached, "" // no (new) policy announced: a still valid cached one stays in force
	}
	fctx, cancel := context.WithTimeout(ctx, policyTimeout+5*time.Second)
	body, err := n.fetcher.FetchPolicy(fctx, domain)
	cancel()
	parseErr := false
	if err == nil {
		if p, err = parsePolicy(body); err != nil {
			parseErr = true
		}
	}
	if err != nil {
		q.log.Info("MTA-STS policy fetch failed", "domain", domain, "err", err)
		c.mu.Lock()
		c.failed[domain] = now
		c.mu.Unlock()
		return cached, fetchFailure(err, parseErr)
	}
	p.ID, p.Expires = id, now.Add(p.MaxAge)
	c.mu.Lock()
	c.policies[domain] = p
	delete(c.failed, domain)
	c.mu.Unlock()
	err = q.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO outbound_mtasts (domain, policy_id, mode, mx, max_age, fetched_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (domain) DO UPDATE SET policy_id = excluded.policy_id, mode = excluded.mode,
			mx = excluded.mx, max_age = excluded.max_age, fetched_at = excluded.fetched_at, expires_at = excluded.expires_at`,
			domain, p.ID, p.Mode, strings.Join(p.MX, "\n"), int64(p.MaxAge/time.Second), now.UnixMilli(), p.Expires.UnixMilli())
		return err
	})
	if err != nil {
		q.log.Warn("MTA-STS cache write failed", "domain", domain, "err", err)
	}
	return p, ""
}
