package netlimit

import (
	"fmt"
	"net"
	"testing"
)

// One party holding an IPv6 /48 (65536 /64 clients) or many IPv4 hosts of
// one /24 must not fill the total on its own (re-audit L1): with the web
// defaults (256 per client, 8192 total, 1024 per network) the network is
// refused at its cap and an unrelated client still gets in.
func TestPerNetworkCapKeepsTotalForOthers(t *testing.T) {
	for _, tc := range []struct {
		name string
		addr func(host, conn int) string
	}{
		{"ipv6 /48", func(host, conn int) string { return fmt.Sprintf("2001:db8:1:%x::%x", host, conn+1) }},
		{"ipv4 /24", func(host, conn int) string { return fmt.Sprintf("192.0.2.%d", host+1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := New(256, 8192, "")
			l.PerNetwork = 1024
			var keys []string
			refused := 0
			for host := 0; host < 32; host++ {
				for i := 0; i < 256; i++ {
					k := ClientKey(&net.TCPAddr{IP: net.ParseIP(tc.addr(host, i))})
					if l.Acquire(k) {
						keys = append(keys, k)
					} else {
						refused++
					}
				}
			}
			if len(keys) != 1024 {
				t.Fatalf("network admitted %d connections, want its cap 1024 (%d refused)", len(keys), refused)
			}
			victim := ClientKey(&net.TCPAddr{IP: net.ParseIP("198.51.100.7")})
			if !l.Acquire(victim) {
				t.Fatal("unrelated client refused: one network filled the total")
			}
			l.Release(victim)
			// Releasing frees the network budget again.
			l.Release(keys[0])
			if !l.Acquire(keys[0]) {
				t.Fatal("release did not free a network slot")
			}
			for _, k := range keys {
				l.Release(k)
			}
			if total, _ := l.Open(victim); total != 0 || len(l.byNet) != 0 || len(l.byIP) != 0 {
				t.Fatalf("counters not back to zero: total %d, networks %d, clients %d", total, len(l.byNet), len(l.byIP))
			}
		})
	}
}

// Trusted proxies stay exempt from the per-network cap, and their
// connections do not use up the budget of their network.
func TestPerNetworkCapExemptPeers(t *testing.T) {
	l := New(1, 100, "")
	l.PerNetwork = 2
	for i := 0; i < 5; i++ {
		if !l.acquire("192.0.2.1", false) {
			t.Fatalf("exempt connection %d refused", i+1)
		}
	}
	for _, k := range []string{"192.0.2.2", "192.0.2.3"} {
		if !l.Acquire(k) {
			t.Fatalf("%s refused: exempt peer used up the network budget", k)
		}
	}
	if l.Acquire("192.0.2.4") {
		t.Fatal("per-network cap not enforced")
	}
	l.release("192.0.2.1", false)
	if l.Acquire("192.0.2.4") {
		t.Fatal("releasing an exempt connection freed a network slot")
	}
}
