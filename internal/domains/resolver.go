package domains

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
)

// Resolver is the DNS the domains feature needs. A name that does not exist
// (NXDOMAIN, no records of the type) is an empty answer with a nil error;
// errors mean the lookup itself failed (timeout, SERVFAIL, offline).
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupCNAME(ctx context.Context, name string) (string, error)
	LookupHost(ctx context.Context, name string) ([]string, error) // A and AAAA
}

// ErrOffline is what the offline resolver answers: no DNS in offline mode.
var ErrOffline = errors.New("DNS lookups are disabled (offline mode)")

// resolverOverride replaces the resolver chosen in Init (tests only; see
// export_test.go).
var resolverOverride Resolver

// netResolver uses the system resolver.
type netResolver struct{ r *net.Resolver }

func notFound(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

func (n netResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	v, err := n.r.LookupTXT(ctx, name)
	if notFound(err) {
		return nil, nil
	}
	return v, err
}

func (n netResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	v, err := n.r.LookupMX(ctx, name)
	if notFound(err) {
		return nil, nil
	}
	return v, err
}

func (n netResolver) LookupCNAME(ctx context.Context, name string) (string, error) {
	v, err := n.r.LookupCNAME(ctx, name)
	if notFound(err) {
		return "", nil
	}
	// LookupCNAME returns the name itself when there is no CNAME.
	if err == nil && strings.EqualFold(strings.TrimSuffix(v, "."), strings.TrimSuffix(name, ".")) {
		return "", nil
	}
	return v, err
}

func (n netResolver) LookupHost(ctx context.Context, name string) ([]string, error) {
	v, err := n.r.LookupHost(ctx, name)
	if notFound(err) {
		return nil, nil
	}
	return v, err
}

// offlineResolver fails every lookup.
type offlineResolver struct{}

func (offlineResolver) LookupTXT(context.Context, string) ([]string, error)  { return nil, ErrOffline }
func (offlineResolver) LookupMX(context.Context, string) ([]*net.MX, error)  { return nil, ErrOffline }
func (offlineResolver) LookupCNAME(context.Context, string) (string, error)  { return "", ErrOffline }
func (offlineResolver) LookupHost(context.Context, string) ([]string, error) { return nil, ErrOffline }

// FakeResolver is an in-memory zone for tests. Names are matched without
// the trailing dot, case-insensitively. Safe for concurrent use.
type FakeResolver struct {
	mu    sync.Mutex
	txt   map[string][]string
	mx    map[string][]*net.MX
	cname map[string]string
	host  map[string][]string
	Err   error // returned by every lookup when set
}

func NewFakeResolver() *FakeResolver {
	return &FakeResolver{txt: map[string][]string{}, mx: map[string][]*net.MX{}, cname: map[string]string{}, host: map[string][]string{}}
}

// SetHost replaces the addresses (A/AAAA) of name.
func (f *FakeResolver) SetHost(name string, addrs ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.host[fqdnKey(name)] = addrs
}

func (f *FakeResolver) LookupHost(_ context.Context, name string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.host[fqdnKey(name)]...), f.Err
}

func fqdnKey(name string) string { return strings.ToLower(strings.TrimSuffix(name, ".")) }

// SetTXT replaces the TXT records of name.
func (f *FakeResolver) SetTXT(name string, values ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.txt[fqdnKey(name)] = values
}

// SetMX replaces the MX records of name (host, preference pairs).
func (f *FakeResolver) SetMX(name string, mx ...*net.MX) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mx[fqdnKey(name)] = mx
}

// SetCNAME sets (target "" removes) the CNAME of name.
func (f *FakeResolver) SetCNAME(name, target string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if target == "" {
		delete(f.cname, fqdnKey(name))
		return
	}
	f.cname[fqdnKey(name)] = target
}

func (f *FakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.txt[fqdnKey(name)]...), f.Err
}

func (f *FakeResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*net.MX(nil), f.mx[fqdnKey(name)]...), f.Err
}

func (f *FakeResolver) LookupCNAME(_ context.Context, name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cname[fqdnKey(name)], f.Err
}
