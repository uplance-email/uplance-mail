package imgproxy

import (
	"errors"
	"net"
	"net/netip"
	"syscall"

	"uplancemail/internal/netsafe"
)

// isPublicAddr reports whether a is a global unicast address we may connect
// to (the shared list in internal/netsafe).
func isPublicAddr(a netip.Addr) bool { return netsafe.IsPublic(a) }

var errBlockedDial = errors.New("imgproxy: non-public address")

// safeControl checks the address actually dialed once more, below every
// check of the fetcher.
func safeControl(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !isPublicAddr(ap.Addr()) {
		return errBlockedDial
	}
	return nil
}

func newDialer() *net.Dialer {
	return &net.Dialer{Timeout: dialTimeout, Control: safeControl}
}

// IsPublicAddr reports whether a is a global unicast address that a fetch
// on behalf of a user may connect to. Shared with internal/keylookup (WKD).
func IsPublicAddr(a netip.Addr) bool { return isPublicAddr(a) }

// SafeDialControl is a net.Dialer Control function that refuses every
// address IsPublicAddr does not allow, checked on the address actually
// dialed. Shared with internal/keylookup (WKD).
func SafeDialControl(network, address string, c syscall.RawConn) error {
	return safeControl(network, address, c)
}
