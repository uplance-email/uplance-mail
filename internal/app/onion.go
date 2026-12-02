package app

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"uplancemail/internal/config"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/netlimit"
)

// The Tor onion service (docs/RAMOS.md, "Tor"). UPLANCEMAIL_ONION_ADDR is a
// plain-HTTP listener for the local tor daemon only (loopback, refused
// otherwise): torrc maps the onion service's port 80 to it with
// HiddenServiceExportCircuitID haproxy, so every connection starts with a
// PROXY v1 line whose source address names the Tor circuit
// (fc00:dead:beef:4dad::<circuit>). That address becomes the request's
// remote address: the limits per client then hold per circuit instead of
// one shared bucket for everyone who comes through Tor (auth.ClientKey keeps
// these addresses whole). It is no IP address of anyone and is never stored.
// The listener serves the whole app, no redirect to https (the onion
// service is encrypted end to end by Tor; Tor Browser treats .onion as a
// secure context, so Secure cookies work). UPLANCEMAIL_ONION_HOST (the
// .onion name) is announced with an Onion-Location header on the HTTPS
// pages, which Tor Browser offers to switch to.

// ListenOnion is the listener name of the onion service.
const ListenOnion = "onion"

// onionCircuits is the prefix tor uses for circuit ids in PROXY headers.
var onionCircuits = netip.MustParsePrefix("fc00:dead:beef:4dad::/64")

const proxyHeaderTimeout = 5 * time.Second

// EnvOnionMaxConn caps the open connections of the onion listener, all
// circuits together, those still sending their PROXY line included (tor
// itself caps the streams per circuit: HiddenServiceMaxStreams in torrc).
const (
	EnvOnionMaxConn     = "UPLANCEMAIL_ONION_MAX_CONN"
	defaultOnionMaxConn = 1024
)

// startOnion opens the onion listener when configured.
func (a *App) startOnion() error {
	addr := strings.TrimSpace(a.Cfg.Getenv("UPLANCEMAIL_ONION_ADDR"))
	if !config.Enabled(addr) {
		return nil
	}
	if err := checkOnionAddr(addr); err != nil {
		return err
	}
	l, err := a.Listen(ListenOnion, addr)
	if err != nil || l == nil {
		return err
	}
	a.onionSrv = a.newHTTPServer(a.API.Handler())
	// Every request of this listener is an onion request (httpapi.IsOnion),
	// whatever Host header it names.
	a.onionSrv.ConnContext = func(ctx context.Context, _ net.Conn) context.Context { return httpapi.WithOnion(ctx) }
	// Every connection comes from the local tor daemon (one address), so the
	// per-client cap of the limiter is the total; it counts a connection
	// from accept on, before its PROXY line, so slow headers cannot pile up.
	limit := envInt(a.Cfg, EnvOnionMaxConn, defaultOnionMaxConn)
	pl := newProxyListener(netlimit.New(limit, limit, httpRefusal).Wrap(l))
	a.Go(ListenOnion, func() error { return a.onionSrv.Serve(pl) })
	return nil
}

// checkOnionAddr refuses anything but a loopback address: only the local
// tor daemon may reach the onion listener (it trusts the PROXY header).
func checkOnionAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("onion: %w", err)
	}
	if ip, err := netip.ParseAddr(host); err != nil || !ip.IsLoopback() {
		return fmt.Errorf("onion: UPLANCEMAIL_ONION_ADDR must be a loopback address (got %q): only the local tor daemon may connect", addr)
	}
	return nil
}

// onionLocation announces the onion service on the HTTPS pages (not the API).
func onionLocation(onionHost string, next http.Handler) http.Handler {
	if onionHost == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Onion-Location", "http://"+onionHost+r.URL.RequestURI())
		}
		next.ServeHTTP(w, r)
	})
}

// proxyListener reads the PROXY v1 header of each connection (in its own
// goroutine, so a slow one never holds up the others) and hands out
// connections whose RemoteAddr is the header's source.
type proxyListener struct {
	net.Listener
	conns chan net.Conn
	errs  chan error
	done  chan struct{}
	once  sync.Once
}

func newProxyListener(l net.Listener) *proxyListener {
	p := &proxyListener{Listener: l, conns: make(chan net.Conn), errs: make(chan error, 1), done: make(chan struct{})}
	go p.loop()
	return p
}

func (p *proxyListener) loop() {
	var delay time.Duration
	for {
		c, err := p.Listener.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				// Out of file descriptors and the like: wait and go on, as
				// http.Server does (a returned error would end the service).
				delay = min(max(2*delay, 5*time.Millisecond), time.Second)
				select {
				case <-time.After(delay):
					continue
				case <-p.done:
					return
				}
			}
			select {
			case p.errs <- err:
			case <-p.done:
			}
			return
		}
		delay = 0
		go func() {
			pc, err := readProxyHeader(c)
			if err != nil {
				c.Close() // not from tor's onion service: no header, no service
				return
			}
			select {
			case p.conns <- pc:
			case <-p.done:
				pc.Close()
			}
		}()
	}
}

func (p *proxyListener) Accept() (net.Conn, error) {
	select {
	case c := <-p.conns:
		return c, nil
	case err := <-p.errs:
		return nil, err
	case <-p.done:
		return nil, net.ErrClosed
	}
}

func (p *proxyListener) Close() error {
	p.once.Do(func() { close(p.done) })
	return p.Listener.Close()
}

type proxyConn struct {
	net.Conn
	r      *bufio.Reader
	remote net.Addr
}

func (c *proxyConn) Read(b []byte) (int, error) { return c.r.Read(b) }
func (c *proxyConn) RemoteAddr() net.Addr       { return c.remote }

var errProxyHeader = errors.New("onion: no PROXY header")

// readProxyHeader parses "PROXY TCP6 <src> <dst> <sport> <dport>\r\n" (or
// TCP4). Anything else, or nothing within proxyHeaderTimeout, is refused.
func readProxyHeader(c net.Conn) (net.Conn, error) {
	_ = c.SetReadDeadline(time.Now().Add(proxyHeaderTimeout))
	r := bufio.NewReaderSize(c, 512)
	line, err := r.ReadString('\n')
	_ = c.SetReadDeadline(time.Time{})
	if err != nil || len(line) > 107 || !strings.HasSuffix(line, "\r\n") {
		return nil, errProxyHeader
	}
	f := strings.Fields(strings.TrimSuffix(line, "\r\n"))
	if len(f) != 6 || f[0] != "PROXY" || (f[1] != "TCP4" && f[1] != "TCP6") {
		return nil, errProxyHeader
	}
	src, err := netip.ParseAddrPort(net.JoinHostPort(f[2], f[4]))
	if err != nil {
		return nil, errProxyHeader
	}
	return &proxyConn{Conn: c, r: r, remote: net.TCPAddrFromAddrPort(src)}, nil
}

// IsOnionCircuit reports whether ip is a Tor circuit id from the onion
// listener (not an address of anyone).
func IsOnionCircuit(ip netip.Addr) bool { return onionCircuits.Contains(ip.Unmap()) }
