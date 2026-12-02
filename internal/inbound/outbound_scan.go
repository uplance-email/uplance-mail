package inbound

// Reusable pieces of the inbound content checks for the outbound spam scan
// (internal/outbound/spamscan.go): content heuristics, the clamd client, the
// configured resolver and domain (URI) block list lookups. Nothing here is
// used by the inbound pipeline itself; it only wraps what the pipeline uses,
// so inbound behaviour does not change.

import (
	"context"
	"io"
	"net/netip"
	"net/url"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"uplancemail/internal/config"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
)

// Score is one contribution to a spam score.
type Score struct {
	Points float64 `json:"points"`
	Reason string  `json:"reason"`
}

// ContentScores runs the inbound content heuristics on a parsed body:
// HTML-only mail, IP/userinfo links, link text that shows another domain
// than its href (url=text-mismatch), executable and macro attachments.
func ContentScores(b *mailmsg.Body) []Score {
	if b == nil {
		return nil
	}
	in := contentScores(b)
	out := make([]Score, len(in))
	for i, s := range in {
		out[i] = Score(s)
	}
	return out
}

// OrgDomain is the organizational domain (public suffix + 1) of d.
func OrgDomain(d string) string { return orgDomain(d) }

// IsDangerousAttachment reports a file name or type that runs code when
// opened (the list inbound scores as attach=executable).
func IsDangerousAttachment(filename, contentType string) bool {
	name := strings.ToLower(strings.TrimRight(strings.TrimSpace(filename), ". "))
	ct := strings.ToLower(contentType)
	return dangerousExt[path.Ext(name)] || ct == "application/x-msdownload" || ct == "application/x-ms-dos-executable"
}

// IsMacroAttachment reports an Office document type that carries macros.
func IsMacroAttachment(filename string) bool {
	name := strings.ToLower(strings.TrimRight(strings.TrimSpace(filename), ". "))
	return macroExt[path.Ext(name)]
}

// LinkHosts returns the distinct lowercase host names of the http(s) links
// in the text and HTML parts (hrefs and bare URLs), at most max of them, in
// order of appearance. IP-literal hosts are left out.
func LinkHosts(b *mailmsg.Body, max int) []string {
	if b == nil || max <= 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		if len(out) >= max {
			return
		}
		u, err := url.Parse(strings.TrimSpace(htmlUnescape(raw)))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return
		}
		h := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		if h == "" || !strings.Contains(h, ".") || isNumericHost(h) {
			return
		}
		if _, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
			return
		}
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	for _, m := range anchorRe.FindAllStringSubmatch(b.HTML, 500) {
		add(m[1] + m[2] + m[3])
	}
	for _, raw := range urlRe.FindAllString(b.HTML, 500) {
		add(raw)
	}
	for _, raw := range urlRe.FindAllString(b.Text, 500) {
		add(raw)
	}
	return out
}

// NewResolver returns the resolver inbound uses (UPLANCEMAIL_INBOUND_DNS_SERVER,
// else the system resolver), or nil when the process must stay offline.
func NewResolver(cfg *config.Config) Resolver { return newResolver(cfg) }

// ClamdScan streams r to clamd at addr (INSTREAM). It returns the signature
// name when clamd found something, "" when the stream is clean.
func ClamdScan(ctx context.Context, addr string, r io.Reader) (string, error) {
	return clamdScan(ctx, addr, r)
}

// ClamdAddr returns the clamd address of the stored inbound settings (or
// UPLANCEMAIL_INBOUND_CLAMD_ADDR before an admin saved any); "" = none.
func ClamdAddr(ctx context.Context, st *store.Store, getenv func(string) string) string {
	s, _ := loadSettings(ctx, st, getenv)
	if s == nil {
		return ""
	}
	return s.ClamdAddr
}

// DomainList is a domain (URI) block list such as Spamhaus DBL, SURBL or
// URIBL: the registered domain of a link is looked up as <domain>.<zone>.
type DomainList struct {
	Zone   string  `json:"zone"`
	Weight float64 `json:"weight"` // spam score added per listed domain
}

// DefaultDomainLists are the usual public URI block lists. All of them refuse
// queries from public resolvers: point UPLANCEMAIL_INBOUND_DNS_SERVER at a
// local recursive resolver.
var DefaultDomainLists = []DomainList{
	{Zone: "dbl.spamhaus.org", Weight: 6},
	{Zone: "multi.surbl.org", Weight: 5},
	{Zone: "multi.uribl.com", Weight: 4},
}

// DomainListHit is one listed domain.
type DomainListHit struct {
	Domain string  `json:"domain"`
	Zone   string  `json:"zone"`
	Weight float64 `json:"weight"`
	Answer string  `json:"answer"`
}

// domainListRefused reports the answers that are not listings but errors:
// Spamhaus 127.255.255.x (refused/rate limited/typo) and 127.0.1.255 (IP
// queried in the DBL), SURBL/URIBL 127.0.0.1 (query refused / blocked).
func domainListRefused(a netip.Addr) bool {
	v := a.As4()
	switch {
	case v[1] == 255 && v[2] == 255:
		return true
	case v[1] == 0 && v[2] == 1 && v[3] == 255:
		return true
	case v[1] == 0 && v[2] == 0 && v[3] == 1:
		return true
	}
	return false
}

// LookupDomainLists looks the registered domains of hosts up in every list,
// concurrently, each query with a 3 s deadline (bounded by ctx). Errors and
// NXDOMAIN are "not listed" (fail open); refusal answers are reported to
// refused and never counted. Each domain counts at most once per list.
func LookupDomainLists(ctx context.Context, r Resolver, hosts []string, lists []DomainList, refused func(zone, answer string)) []DomainListHit {
	hits := []DomainListHit{}
	if r == nil || len(lists) == 0 {
		return hits
	}
	seen := map[string]bool{}
	var domains []string
	for _, h := range hosts {
		d := orgDomain(h)
		if d == "" || !strings.Contains(d, ".") || seen[d] {
			continue
		}
		seen[d] = true
		domains = append(domains, d)
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for _, d := range domains {
		for _, l := range lists {
			wg.Add(1)
			go func(d string, l DomainList) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					return
				}
				defer func() { <-sem }()
				qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
				defer cancel()
				addrs, err := r.LookupHost(qctx, d+"."+l.Zone+".")
				if err != nil {
					return
				}
				for _, a := range addrs {
					ans, err := netip.ParseAddr(a)
					if err != nil || !ans.Is4() || ans.As4()[0] != 127 {
						continue
					}
					if domainListRefused(ans) {
						if refused != nil {
							refused(l.Zone, a)
						}
						return
					}
					mu.Lock()
					hits = append(hits, DomainListHit{Domain: d, Zone: l.Zone, Weight: l.Weight, Answer: a})
					mu.Unlock()
					return
				}
			}(d, l)
		}
	}
	wg.Wait()
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Zone != hits[j].Zone {
			return hits[i].Zone < hits[j].Zone
		}
		return hits[i].Domain < hits[j].Domain
	})
	return hits
}
