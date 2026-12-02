// Package netlimit caps concurrent TCP connections per client and in total
// for the mail listeners (inbound SMTP, submission, IMAP) and the web
// listeners (HTTP, HTTPS).
//
// A client is an IPv4 address or an IPv6 /64 (one customer line). An
// optional cap per network (IPv4 /24, IPv6 /48) stops one party with many
// addresses from filling the total on its own. Excess connections get a one-line protocol refusal and are closed before any
// protocol (or TLS) work happens.
package netlimit

import (
	"crypto/tls"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Limiter counts open connections. The zero value is not usable; use New.
type Limiter struct {
	perIP, total int

	// Refusal is written to a connection that is over a limit, e.g.
	// "421 4.7.0 Too many connections\r\n". Plain text even on implicit-TLS
	// ports: the client only needs the connection closed.
	Refusal string

	// WarnPrivatePeers logs one ERROR (per process) through Logger when a
	// peer address is loopback or private. In production that almost always
	// means a NAT (e.g. Docker's userland proxy) hides the real client
	// addresses, which breaks per-IP limits, DNSBL and SPF checks.
	WarnPrivatePeers bool
	Logger           *slog.Logger

	// NoPerIPLimit, if set, exempts peers it returns true for from the
	// per-client cap (they still count towards the total): a trusted
	// reverse proxy carries many clients on one address.
	NoPerIPLimit func(netip.Addr) bool

	// PerNetwork, if positive, caps the connections of all clients in one
	// IPv4 /24 or IPv6 /48 together: a /48 holds 65536 /64 clients, enough
	// to fill the total from one allocation. Peers exempt by NoPerIPLimit
	// are exempt from this cap too.
	PerNetwork int

	mu    sync.Mutex
	byIP  map[string]int
	byNet map[string]int
	count int
}

// New returns a limiter allowing perIP connections per client and total
// overall.
func New(perIP, total int, refusal string) *Limiter {
	return &Limiter{perIP: perIP, total: total, Refusal: refusal, byIP: make(map[string]int), byNet: make(map[string]int)}
}

// Wrap returns a listener whose Accept enforces the limits.
func (l *Limiter) Wrap(ln net.Listener) net.Listener { return &listener{Listener: ln, l: l} }

// Open reports the number of open connections (total and for one client key).
func (l *Limiter) Open(key string) (total, client int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.count, l.byIP[key]
}

// Acquire counts one connection for key; false if a limit is reached.
func (l *Limiter) Acquire(key string) bool { return l.acquire(key, true) }

func (l *Limiter) acquire(key string, perIP bool) bool {
	nk := ""
	if perIP {
		nk = networkKey(key)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.count >= l.total || perIP && l.byIP[key] >= l.perIP ||
		perIP && l.PerNetwork > 0 && nk != "" && l.byNet[nk] >= l.PerNetwork {
		return false
	}
	l.count++
	l.byIP[key]++
	if nk != "" {
		l.byNet[nk]++
	}
	return true
}

// Release undoes one Acquire.
func (l *Limiter) Release(key string) { l.release(key, true) }

func (l *Limiter) release(key string, perIP bool) {
	nk := ""
	if perIP {
		nk = networkKey(key)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.count--
	if l.byIP[key]--; l.byIP[key] <= 0 {
		delete(l.byIP, key)
	}
	if nk != "" {
		if l.byNet[nk]--; l.byNet[nk] <= 0 {
			delete(l.byNet, nk)
		}
	}
}

// networkKey maps a client key (see ClientKey) to its network: the /24 of
// an IPv4 address, the /48 of an IPv6 one; "" for keys that are no address.
// Connections of exempt peers are not counted per network: a trusted proxy
// must not use up the budget of its neighbours.
func networkKey(key string) string {
	ip, err := netip.ParseAddr(key)
	if err != nil {
		return ""
	}
	bits := 48
	if ip.Is4() {
		bits = 24
	}
	p, _ := ip.Prefix(bits)
	return p.String()
}

type listener struct {
	net.Listener
	l *Limiter
}

func (ln *listener) Accept() (net.Conn, error) {
	for {
		c, err := ln.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if ln.l.WarnPrivatePeers {
			warnPrivate(ln.l.Logger, c.RemoteAddr())
		}
		key := ClientKey(c.RemoteAddr())
		perIP := true
		if ln.l.NoPerIPLimit != nil {
			if ip, ok := AddrIP(c.RemoteAddr()); ok && ln.l.NoPerIPLimit(ip) {
				perIP = false
			}
		}
		if !ln.l.acquire(key, perIP) {
			// Writing to a TLS connection would start a handshake with the
			// client we are refusing: just close those.
			if _, isTLS := c.(*tls.Conn); !isTLS && ln.l.Refusal != "" {
				_ = c.SetWriteDeadline(time.Now().Add(time.Second))
				_, _ = c.Write([]byte(ln.l.Refusal))
			}
			c.Close()
			continue
		}
		return &conn{Conn: c, release: func() { ln.l.release(key, perIP) }}, nil
	}
}

type conn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *conn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

// ClientKey reduces a peer address to its limit identity: the IPv4 address,
// or the /64 of an IPv6 address.
func ClientKey(addr net.Addr) string {
	ip, ok := AddrIP(addr)
	if !ok {
		return addr.String()
	}
	if ip.Is6() {
		p, _ := ip.Prefix(64)
		return p.Addr().String()
	}
	return ip.String()
}

// AddrIP extracts the (unmapped) IP of a TCP peer.
func AddrIP(addr net.Addr) (netip.Addr, bool) {
	if ta, ok := addr.(*net.TCPAddr); ok {
		ip, ok := netip.AddrFromSlice(ta.IP)
		return ip.Unmap(), ok
	}
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

// ---------------------------------------------------------------- greeting timeout

// GreetingTimeout wraps a listener so that every connection must introduce
// itself (SMTP HELO/EHLO; for implicit TLS this includes the handshake)
// within d. Servers like go-smtp set a fresh, long read deadline before each
// read; the wrapper clamps those deadlines to accept time + d until the
// protocol handler calls Greeted.
func GreetingTimeout(ln net.Listener, d time.Duration) net.Listener {
	return &greetingListener{Listener: ln, timeout: d}
}

// Greeted lifts the greeting deadline of a connection accepted through
// GreetingTimeout (c may be the *tls.Conn on top of it). Other connections
// are ignored.
func Greeted(c net.Conn) {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	if gc, ok := c.(*greetingConn); ok {
		gc.greeted.Store(true)
	}
}

type greetingListener struct {
	net.Listener
	timeout time.Duration
}

func (l *greetingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	gc := &greetingConn{Conn: c, until: time.Now().Add(l.timeout)}
	_ = c.SetReadDeadline(gc.until)
	return gc, nil
}

type greetingConn struct {
	net.Conn
	until   time.Time
	greeted atomic.Bool
}

func (c *greetingConn) clamp(t time.Time) time.Time {
	if !c.greeted.Load() && (t.IsZero() || t.After(c.until)) {
		return c.until
	}
	return t
}

func (c *greetingConn) SetReadDeadline(t time.Time) error { return c.Conn.SetReadDeadline(c.clamp(t)) }

func (c *greetingConn) SetDeadline(t time.Time) error {
	if err := c.Conn.SetWriteDeadline(t); err != nil {
		return err
	}
	return c.Conn.SetReadDeadline(c.clamp(t))
}

// ---------------------------------------------------------------- implicit TLS

// UnderTLS applies wrap to ln's raw TCP connections even when ln is a
// tls.NewListener (implicit TLS, e.g. port 465): connections are unwrapped,
// pass through wrap (limits, greeting timeout) and are put back into a fresh
// *tls.Conn with cfg, so servers that detect TLS by type assertion still do.
// The handshake has not started when Accept returns, so nothing is lost.
func UnderTLS(ln net.Listener, cfg *tls.Config, wrap func(net.Listener) net.Listener) net.Listener {
	raw := &unwrapTLS{Listener: ln}
	return &rewrapTLS{Listener: wrap(raw), raw: raw, cfg: cfg}
}

type unwrapTLS struct {
	net.Listener
	tls atomic.Bool
}

func (u *unwrapTLS) Accept() (net.Conn, error) {
	c, err := u.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*tls.Conn); ok {
		u.tls.Store(true)
		return tc.NetConn(), nil
	}
	return c, nil
}

type rewrapTLS struct {
	net.Listener
	raw *unwrapTLS
	cfg *tls.Config
}

func (r *rewrapTLS) Accept() (net.Conn, error) {
	c, err := r.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if r.raw.tls.Load() && r.cfg != nil {
		return tls.Server(c, r.cfg), nil
	}
	return c, nil
}

// ---------------------------------------------------------------- private peers

var privateOnce sync.Once

func warnPrivate(log *slog.Logger, addr net.Addr) {
	// Loopback peers are tools and health checks on the host itself; NAT
	// in front of the server shows up as a private (bridge) address.
	ip, ok := AddrIP(addr)
	if !ok || !ip.IsPrivate() {
		return
	}
	privateOnce.Do(func() {
		if log == nil {
			log = slog.Default()
		}
		log.Error("mail client connected from a private address: real client IPs are probably hidden by NAT "+
			"(Docker port publishing). Per-IP limits, DNSBL and SPF see the wrong address; publish the mail ports "+
			"in host mode or run with network_mode: host", "peer", ip.String())
	})
}
