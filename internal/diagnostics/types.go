package diagnostics

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"time"

	"uplancemail/internal/logip"
)

// Check statuses. "unknown" = the check could not be run or answered
// (offline, timeout, resolver refused); it never means a problem was found.
const (
	OK      = "ok"
	Warn    = "warn"
	Fail    = "fail"
	Unknown = "unknown"
)

func rank(s string) int {
	switch s {
	case Fail:
		return 3
	case Warn:
		return 2
	case Unknown:
		return 1
	}
	return 0
}

// worst returns the most severe status of checks ("ok" for none).
func worst(cs []Check) string {
	out := OK
	for _, c := range cs {
		if rank(c.Status) > rank(out) {
			out = c.Status
		}
	}
	return out
}

// Check is one diagnostic: what we found, what it should be, and the exact
// record (or action) that fixes it.
type Check struct {
	ID       string   `json:"id"`
	Group    string   `json:"group"`
	Title    string   `json:"title"`
	Status   string   `json:"status"`
	Summary  string   `json:"summary"`  // one line for humans
	Found    []string `json:"found"`    // what we saw (records, banners, certificate facts)
	Expected string   `json:"expected"` // what it should be
	Fix      string   `json:"fix"`      // exact record / action; "" when ok
}

func newCheck(id, group, title string) Check {
	return Check{ID: id, Group: group, Title: title, Status: OK, Found: []string{}}
}

func (c *Check) set(status, summary string) {
	c.Status, c.Summary = status, summary
}

// unknownErr marks the check as not answerable because of err.
func (c *Check) unknownErr(what string, err error) {
	c.Status = Unknown
	c.Summary = what + ": " + errText(err)
}

// errText is an error for a report: addresses in it (a dial error names
// the peer and our own end) are replaced, as reports are stored and shown.
func errText(err error) string {
	if err == nil {
		return ""
	}
	return logip.Scrub(err.Error())
}

// Report is the result of one diagnostics run.
type Report struct {
	Subject    string    `json:"subject"` // domain name, server hostname, "dnsbl"
	CheckedAt  time.Time `json:"checkedAt"`
	DurationMs int64     `json:"durationMs"`
	Status     string    `json:"status"`
	Checks     []Check   `json:"checks"`
}

// HTTPResult is a fetched URL.
type HTTPResult struct {
	Status int
	Header http.Header
	Body   []byte
}

// Net is every outside contact the checks make; tests replace all of it.
type Net struct {
	DNS  Resolver
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Get fetches a URL over HTTPS with certificate verification (MTA-STS
	// policy, clock check). Bodies are capped at 64 KiB.
	Get func(ctx context.Context, url string) (*HTTPResult, error)
	// PublicGet is Get for URLs a user controls (a domain's MTA-STS
	// policy host): it connects to public addresses only, so a domain
	// cannot point the check at loopback or the internal network.
	PublicGet func(ctx context.Context, url string) (*HTTPResult, error)
	// Roots verifies served certificates; nil = system roots.
	Roots *x509.CertPool
	Now   func() time.Time
}

// getPublic fetches a URL named by a domain's records (see PublicGet).
func (n *Net) getPublic(ctx context.Context, u string) (*HTTPResult, error) {
	if n.PublicGet == nil {
		return nil, errors.New("no network for user-controlled URLs")
	}
	return n.PublicGet(ctx, u)
}
