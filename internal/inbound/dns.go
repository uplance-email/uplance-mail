package inbound

import (
	"context"
	"errors"
	"net"
	"time"

	"uplancemail/internal/config"
)

// Resolver is every DNS lookup the inbound checks make. *net.Resolver
// implements it; tests use a fake. It is a superset of spf.DNSResolver.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// testResolver, when set (by tests in this package), replaces the real
// resolver even in offline mode.
var testResolver Resolver

// newResolver returns the resolver for cfg, or nil when the process must not
// use the network (a.Cfg.Offline()): checks then report "none".
func newResolver(cfg *config.Config) Resolver {
	if testResolver != nil {
		return testResolver
	}
	if cfg.Offline() {
		return nil
	}
	if server := cfg.Getenv(envDNSServer); server != "" {
		if _, _, err := net.SplitHostPort(server); err != nil {
			server = net.JoinHostPort(server, "53")
		}
		d := &net.Dialer{Timeout: 5 * time.Second}
		return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, server)
		}}
	}
	return net.DefaultResolver
}

// isNotFound reports an authoritative "no such name / no records" answer.
func isNotFound(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

// isTemporary reports a DNS failure worth retrying (timeout, SERVFAIL).
func isTemporary(err error) bool {
	var de *net.DNSError
	if errors.As(err, &de) {
		return de.IsTemporary || de.IsTimeout
	}
	return errors.Is(err, context.DeadlineExceeded)
}
