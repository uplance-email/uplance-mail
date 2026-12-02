package inbound

import (
	"context"
	"net"
	"strings"
	"sync"
)

// fakeDNS answers from maps keyed by lowercase name without trailing dot.
// Missing names are NXDOMAIN; names in fail answer SERVFAIL (temporary).
type fakeDNS struct {
	mu   sync.Mutex
	txt  map[string][]string
	a    map[string][]string // LookupHost / LookupIPAddr
	ptr  map[string][]string // LookupAddr, keyed by IP string
	mx   map[string][]*net.MX
	fail map[string]bool
	asks []string
}

func newFakeDNS() *fakeDNS {
	return &fakeDNS{txt: map[string][]string{}, a: map[string][]string{}, ptr: map[string][]string{}, mx: map[string][]*net.MX{}, fail: map[string]bool{}}
}

func norm(name string) string { return strings.TrimSuffix(strings.ToLower(name), ".") }

func (f *fakeDNS) lookup(kind, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asks = append(f.asks, kind+" "+norm(name))
	if f.fail[norm(name)] {
		return &net.DNSError{Err: "server misbehaving", Name: name, IsTemporary: true}
	}
	return nil
}

func nx(name string) error { return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true} }

func (f *fakeDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	if err := f.lookup("TXT", name); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if v, ok := f.txt[norm(name)]; ok {
		return v, nil
	}
	return nil, nx(name)
}

func (f *fakeDNS) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	if err := f.lookup("MX", name); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if v, ok := f.mx[norm(name)]; ok {
		return v, nil
	}
	return nil, nx(name)
}

func (f *fakeDNS) LookupHost(_ context.Context, name string) ([]string, error) {
	if err := f.lookup("A", name); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if v, ok := f.a[norm(name)]; ok {
		return v, nil
	}
	return nil, nx(name)
}

func (f *fakeDNS) LookupIPAddr(ctx context.Context, name string) ([]net.IPAddr, error) {
	hosts, err := f.LookupHost(ctx, name)
	if err != nil {
		return nil, err
	}
	var out []net.IPAddr
	for _, h := range hosts {
		out = append(out, net.IPAddr{IP: net.ParseIP(h)})
	}
	return out, nil
}

func (f *fakeDNS) LookupAddr(_ context.Context, addr string) ([]string, error) {
	if err := f.lookup("PTR", addr); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if v, ok := f.ptr[addr]; ok {
		return v, nil
	}
	return nil, nx(addr)
}
