// Package sendpool parses the sending pools of UPLANCEMAIL_OUTBOUND_POOLS:
// named sets of extra IPv4 source addresses for bulk customers (docs/BULK.md).
// It has no dependencies on the rest of the server so that the outbound
// module (which sends through them), admin (which assigns them) and the DNS
// checks of domains and diagnostics (which check SPF for them) read the same
// configuration.
//
// Format: pools separated by whitespace or "|", each "name=ip/ehlo-host"
// with more addresses after ";" or ",":
//
//	bulk=203.0.113.57/out1.mail.example.com;203.0.113.58/out2.mail.example.com
//
// The host is the EHLO name used from that address and must be its PTR
// name. Only IPv4: receivers judge IPv6 senders by /64 and many refuse bulk
// mail over IPv6 without a long history.
package sendpool

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Env is the configuration variable.
const Env = "UPLANCEMAIL_OUTBOUND_POOLS"

// IP is one source address of a pool with its EHLO name.
type IP struct {
	Addr netip.Addr
	Host string // EHLO name = the PTR of Addr; also the key of its warm-up state
}

// Pool is a named set of source addresses. The first one is the default
// active address; the others are reserve (no round robin: spreading one
// sender's volume over many addresses looks like snowshoe spam).
type Pool struct {
	Name string
	IPs  []IP
}

// Host returns the pool's address with EHLO name host, if any.
func (p *Pool) Host(host string) (IP, bool) {
	for _, ip := range p.IPs {
		if ip.Host == host {
			return ip, true
		}
	}
	return IP{}, false
}

var (
	nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	hostRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)
)

// Parse reads a pool specification (see the package comment). An empty
// spec means no pools.
func Parse(spec string) ([]Pool, error) {
	var pools []Pool
	seenIP := map[netip.Addr]bool{}
	seenHost := map[string]bool{}
	seenName := map[string]bool{}
	tokens := strings.FieldsFunc(spec, func(r rune) bool {
		return r == ';' || r == ',' || r == '|' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	for _, tok := range tokens {
		entry := tok
		if name, rest, ok := strings.Cut(tok, "="); ok {
			name = strings.ToLower(strings.TrimSpace(name))
			if !nameRe.MatchString(name) {
				return nil, fmt.Errorf("%s: pool name %q: use a-z, 0-9 and -, at most 32 characters", Env, name)
			}
			if seenName[name] {
				return nil, fmt.Errorf("%s: pool %q is listed twice", Env, name)
			}
			seenName[name] = true
			pools = append(pools, Pool{Name: name})
			entry = rest
		}
		if len(pools) == 0 {
			return nil, fmt.Errorf("%s: %q comes before any pool name (want name=ip/host)", Env, tok)
		}
		addr, host, ok := strings.Cut(entry, "/")
		if !ok {
			return nil, fmt.Errorf("%s: %q: want ip/ehlo-host", Env, entry)
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(addr))
		if err != nil || !ip.Unmap().Is4() || ip.IsUnspecified() {
			return nil, fmt.Errorf("%s: %q is not an IPv4 address (pools send over IPv4 only)", Env, addr)
		}
		ip = ip.Unmap()
		host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
		if !hostRe.MatchString(host) {
			return nil, fmt.Errorf("%s: %q is not a host name (the EHLO name, matching the address's PTR)", Env, host)
		}
		if seenIP[ip] || seenHost[host] {
			return nil, fmt.Errorf("%s: %s / %s is listed twice", Env, ip, host)
		}
		seenIP[ip], seenHost[host] = true, true
		p := &pools[len(pools)-1]
		p.IPs = append(p.IPs, IP{Addr: ip, Host: host})
	}
	for _, p := range pools {
		if len(p.IPs) == 0 {
			return nil, fmt.Errorf("%s: pool %q has no address", Env, p.Name)
		}
	}
	return pools, nil
}

// SPFIncludeEnv names the host whose SPF record lists every address the
// server sends from (main and pools); customer domains include it.
const SPFIncludeEnv = "UPLANCEMAIL_DOMAINS_SPF_INCLUDE"

// SPFInclude returns that host: the variable, else "_spf." + the platform
// domain, i.e. the MX host without its first label (mail.uplance.cloud →
// _spf.uplance.cloud; a two-label host is used as it is).
func SPFInclude(getenv func(string) string, mxHost string) string {
	if v := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(getenv(SPFIncludeEnv))), "."); v != "" {
		return v
	}
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(mxHost)), ".")
	if strings.Count(h, ".") >= 2 {
		h = h[strings.IndexByte(h, '.')+1:]
	}
	if h == "" {
		return ""
	}
	return "_spf." + h
}

// Queryer is what CountSuppressions reads through (store.Store.Reader()).
type Queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// CountSuppressions counts the recipients on a paying account's suppression
// list: unsubscribed, and undeliverable (an earlier permanent bounce). The
// outbound module, which owns the table, installs it when it is linked; nil
// otherwise (counts 0). A hook instead of an import keeps admin from
// linking the whole mail stack.
var CountSuppressions func(ctx context.Context, db Queryer, userID int64) (unsubscribed, undeliverable int64, err error)

// FromEnv parses the pools from getenv (config.Config.Getenv).
func FromEnv(getenv func(string) string) ([]Pool, error) {
	return Parse(getenv(Env))
}

// Find returns the pool called name.
func Find(pools []Pool, name string) (*Pool, bool) {
	for i := range pools {
		if pools[i].Name == name {
			return &pools[i], true
		}
	}
	return nil, false
}

// Names lists the configured pool names in order; a configuration that
// does not parse has none (the outbound module refuses to start with it).
func Names(getenv func(string) string) []string {
	pools, err := FromEnv(getenv)
	if err != nil {
		return []string{}
	}
	out := make([]string, 0, len(pools))
	for _, p := range pools {
		out = append(out, p.Name)
	}
	return out
}
