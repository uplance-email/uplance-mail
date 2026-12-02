package outbound

import (
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"

	"uplancemail/internal/netsafe"
)

// isPublicIP reports whether ip is a global unicast address we may connect to.
func isPublicIP(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	return isPublicAddr(a)
}

// isPublicAddr: the shared list in internal/netsafe.
func isPublicAddr(a netip.Addr) bool { return netsafe.IsPublic(a) }

// errBlockedAddr is returned when a connection to a non-global address is refused.
type errBlockedAddr struct{ addr string }

func (e *errBlockedAddr) Error() string {
	return fmt.Sprintf("refusing to connect to non-public address %s", e.addr)
}

// safeControl is a net.Dialer Control hook: it runs after name resolution
// for every address actually dialed, so neither DNS answers nor redirects
// can point us at internal services.
func safeControl(network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return &errBlockedAddr{address}
	}
	a, err := netip.ParseAddr(host)
	if err != nil || !isPublicAddr(a) {
		return &errBlockedAddr{host}
	}
	return nil
}

// newSafeDialer is the one dialer shared by SMTP delivery and the MTA-STS
// HTTPS client.
func newSafeDialer(o Options) *net.Dialer {
	d := &net.Dialer{Timeout: o.DialTimeout, KeepAlive: 30 * time.Second, Control: safeControl}
	if o.SourceIP != nil {
		d.LocalAddr = &net.TCPAddr{IP: o.SourceIP}
	}
	return d
}

// newSourceDialer is the safe dialer bound to a sending pool's address
// (pools.go): the connection leaves from src, whatever SourceIP says. The
// host routes it out of the right interface (source routing).
func newSourceDialer(o Options, src net.IP) *net.Dialer {
	d := newSafeDialer(o)
	d.LocalAddr = &net.TCPAddr{IP: src}
	return d
}
