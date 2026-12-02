package app

// Native HTTPS: the app terminates TLS for the web UI, API and DAV itself,
// with the certificate of its tls-mode (normally its own ACME client), so it
// can run without a reverse proxy (deploy/ramos, docs/RAMOS.md).
//
//	UPLANCEMAIL_HTTPS_ADDR=:443   serve the web app over HTTPS here
//	UPLANCEMAIL_HTTP_ADDR=:80     then only answers ACME HTTP-01 challenges
//	                              (and Thunderbird autoconfig) and redirects
//	                              everything else to https://
//
// Unset (the default), nothing changes: HTTP_ADDR serves the whole app in
// plain HTTP behind a TLS-terminating proxy (Caddy/Traefik in Docker).
//
// The certificate must cover every web host name clients use:
// UPLANCEMAIL_HOSTNAME + UPLANCEMAIL_ACME_DOMAINS (e.g. mail.casacloner.com,
// mta-sts.<domain>, autoconfig.<domain> of the platform domains). Modules
// can add names at run time through tlsprov.ExtraNames (customer domains'
// mta-sts hosts, see internal/acme).
//
// No reverse proxy means no trusted proxies: UPLANCEMAIL_TRUSTED_PROXIES
// stays unset (default loopback only), so client IPs are the TCP peers.
// Requests on the HTTPS listener carry r.TLS (DAV's TLS requirement), the
// browser's Origin matches r.Host (CSRF check), cookies are Secure in prod,
// and every HTTPS response carries Strict-Transport-Security.

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"uplancemail/internal/config"
	"uplancemail/internal/netlimit"
)

const (
	// ListenHTTPS is the listener name of the native HTTPS server.
	ListenHTTPS = "https"
	// EnvHTTPSAddr enables native HTTPS on this address (e.g. ":443").
	EnvHTTPSAddr = "UPLANCEMAIL_HTTPS_ADDR"

	hstsHeader = "Strict-Transport-Security"
	hstsValue  = "max-age=31536000"
)

// HTTPSAddr returns the configured native HTTPS listen address, or "" when
// TLS terminates at a reverse proxy (UPLANCEMAIL_HTTPS_ADDR unset or "off").
func HTTPSAddr(cfg *config.Config) string {
	if v := strings.TrimSpace(cfg.Getenv(EnvHTTPSAddr)); config.Enabled(v) {
		return v
	}
	return ""
}

// ServesHTTPS reports whether the app terminates HTTPS itself. When it does,
// the plain HTTP listener only answers ACME HTTP-01 challenges and redirects.
func (a *App) ServesHTTPS() bool { return a.httpsAddr != "" }

// HTTPSAddr is the bound address of the native HTTPS listener ("" if off).
func (a *App) HTTPSAddr() string { return a.Addr(ListenHTTPS) }

// checkHTTPS validates the native HTTPS settings and returns the address.
func checkHTTPS(cfg *config.Config) (string, error) {
	addr := HTTPSAddr(cfg)
	if addr == "" {
		return "", nil
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return "", fmt.Errorf("config: %s=%q: want host:port, e.g. :443", EnvHTTPSAddr, addr)
	}
	if config.Enabled(cfg.HTTPAddr) && port != "0" && cfg.HTTPAddr == addr {
		return "", fmt.Errorf("config: %s and UPLANCEMAIL_HTTP_ADDR must differ (e.g. :443 and :80)", EnvHTTPSAddr)
	}
	if cfg.Env == config.EnvProd && cfg.PublicURL != "" {
		if u, err := url.Parse(cfg.PublicURL); err != nil || u.Scheme != "https" {
			return "", fmt.Errorf("config: UPLANCEMAIL_PUBLIC_URL must be an https:// URL when %s is set", EnvHTTPSAddr)
		}
	}
	return addr, nil
}

// warnHTTPS logs settings that work but are probably not intended.
func (a *App) warnHTTPS() {
	if a.httpsAddr == "" {
		return
	}
	for _, p := range a.Cfg.TrustedProxies {
		if !p.Addr().IsLoopback() {
			a.Log.Warn("UPLANCEMAIL_TRUSTED_PROXIES is set although the app terminates HTTPS itself; "+
				"peers in it can forge X-Forwarded-For. Unset it unless a proxy really forwards to this server.",
				"trusted", p.String())
			break
		}
	}
	if !config.Enabled(a.Cfg.HTTPAddr) {
		a.Log.Info("native HTTPS without a plain HTTP listener: http:// is not redirected and ACME HTTP-01 cannot be answered")
	}
}

// newHTTPServer is the http.Server shared by the HTTP and HTTPS listeners.
func (a *App) newHTTPServer(h http.Handler) *http.Server {
	// Read/WriteTimeout bound slow clients on ordinary requests (uploads up
	// to MaxMessageBytes and downloads must fit); event streams lift both
	// deadlines for themselves (httpapi.NewEventStream).
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 2 * time.Minute,
		ReadTimeout:  envDuration(a.Cfg, "UPLANCEMAIL_HTTP_READ_TIMEOUT", 5*time.Minute),
		WriteTimeout: envDuration(a.Cfg, "UPLANCEMAIL_HTTP_WRITE_TIMEOUT", 10*time.Minute),
		ErrorLog:     slog.NewLogLogger(a.Log.With("pkg", "http").Handler(), slog.LevelDebug)}
	// Long-lived responses (SSE) end when shutdown begins; ordinary
	// requests in flight are allowed to finish.
	srv.RegisterOnShutdown(a.API.CloseStreams)
	return srv
}

// Per-client, per-network and total caps on open web connections (audit
// M4). Generous: offices and CGNAT put many browsers behind one address, and
// each browser keeps a few connections (HTTP/2 multiplexes most requests on
// one). The network cap (IPv4 /24, IPv6 /48) keeps one allocation from
// filling the total on its own.
const (
	EnvHTTPMaxConnPerIP  = "UPLANCEMAIL_HTTP_MAX_CONN_PER_IP"
	EnvHTTPMaxConnPerNet = "UPLANCEMAIL_HTTP_MAX_CONN_PER_NET"
	EnvHTTPMaxConn       = "UPLANCEMAIL_HTTP_MAX_CONN"

	defaultHTTPMaxConnPerIP  = 256
	defaultHTTPMaxConnPerNet = 1024
	defaultHTTPMaxConn       = 8192
)

// webConnLimiter returns the connection limiter of one web listener (each
// listener has its own budget). Excess connections get refusal (if any) and
// are closed at once. Behind a reverse proxy (no native HTTPS) the trusted
// proxies carry every client, so they are exempt from the per-client and
// per-network caps.
func (a *App) webConnLimiter(refusal string) *netlimit.Limiter {
	lim := netlimit.New(envInt(a.Cfg, EnvHTTPMaxConnPerIP, defaultHTTPMaxConnPerIP),
		envInt(a.Cfg, EnvHTTPMaxConn, defaultHTTPMaxConn), refusal)
	lim.PerNetwork = envInt(a.Cfg, EnvHTTPMaxConnPerNet, defaultHTTPMaxConnPerNet)
	if a.httpsAddr == "" && len(a.Cfg.TrustedProxies) > 0 {
		proxies := a.Cfg.TrustedProxies
		lim.NoPerIPLimit = func(ip netip.Addr) bool {
			for _, p := range proxies {
				if p.Contains(ip) {
					return true
				}
			}
			return false
		}
	}
	return lim
}

// httpRefusal is written to a plain HTTP connection over the limits.
const httpRefusal = "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\nRetry-After: 10\r\n\r\n"

// startHTTPS binds the HTTPS listener and serves the whole app on it. It
// returns the public HTTPS port for redirects ("" = default 443).
func (a *App) startHTTPS() (string, error) {
	l, err := a.Listen(ListenHTTPS, a.httpsAddr)
	if err != nil || l == nil {
		return "", err
	}
	tlsCfg := a.TLS.TLSConfig().Clone() // GetCertificate keeps following renewals
	tlsCfg.NextProtos = []string{"h2", "http/1.1"}
	a.httpsSrv = a.newHTTPServer(onionLocation(strings.ToLower(strings.TrimSpace(a.Cfg.Getenv("UPLANCEMAIL_ONION_HOST"))), hsts(a.API.Handler())))
	a.httpsSrv.TLSConfig = tlsCfg
	// ServeTLS wraps l in TLS itself, so the limiter sees raw TCP and a
	// refused client is just closed (no handshake, no reply).
	l = a.webConnLimiter("").Wrap(l)
	a.Go(ListenHTTPS, func() error { return a.httpsSrv.ServeTLS(l, "", "") })
	return a.publicHTTPSPort(l.Addr()), nil
}

// publicHTTPSPort is the port redirects point to: the one in an https
// PUBLIC_URL (none = 443), else the bound port. "" means 443.
func (a *App) publicHTTPSPort(bound net.Addr) string {
	port := ""
	if u, err := url.Parse(a.Cfg.PublicURL); err == nil && u.Scheme == "https" && u.Host != "" {
		port = u.Port()
	} else if _, p, err := net.SplitHostPort(bound.String()); err == nil {
		port = p
	}
	if port == "443" {
		port = ""
	}
	return port
}

// hsts marks every HTTPS response: browsers then never use http:// again.
func hsts(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(hstsHeader, hstsValue)
		next.ServeHTTP(w, r)
	})
}

// Paths the plain HTTP listener still serves itself in native HTTPS mode.
const acmeChallengePrefix = "/.well-known/acme-challenge/"

// plainAutoconfig are Thunderbird's autoconfig URLs. Thunderbird falls back
// to http://autoconfig.<domain>/... when HTTPS fails, which it does for
// customer domains whose autoconfig host is not on our certificate. The
// document is public (server names and ports only).
var plainAutoconfig = map[string]bool{
	"/mail/config-v1.1.xml":                        true,
	"/.well-known/autoconfig/mail/config-v1.1.xml": true,
}

// redirectHandler serves the plain HTTP listener in native HTTPS mode: ACME
// HTTP-01 challenges (and Thunderbird autoconfig) go to the app, everything
// else is redirected to https:// on the same host.
func (a *App) redirectHandler(httpsPort string) http.Handler {
	api := a.API.Handler()
	fallback := a.Cfg.Hostname
	if u, err := url.Parse(a.Cfg.PublicURL); err == nil && u.Hostname() != "" {
		fallback = u.Hostname()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		get := r.Method == http.MethodGet || r.Method == http.MethodHead
		if strings.HasPrefix(r.URL.Path, acmeChallengePrefix) || (get && plainAutoconfig[r.URL.Path]) {
			api.ServeHTTP(&plainWriter{ResponseWriter: w}, r)
			return
		}
		host := redirectHost(r.Host, fallback)
		if httpsPort != "" {
			host = net.JoinHostPort(host, httpsPort)
		}
		code := http.StatusPermanentRedirect // keeps method and body
		if get {
			code = http.StatusMovedPermanently
		}
		w.Header().Set("Location", "https://"+host+r.URL.RequestURI())
		w.WriteHeader(code)
	})
}

// redirectHost is the host of the redirect target: the requested name if it
// is a DNS name, else (IP literal, garbage) the server's public host name.
func redirectHost(hostport, fallback string) string {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || len(host) > 253 {
		return fallback
	}
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return fallback
	}
	for _, c := range host {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return fallback
		}
	}
	return host
}

// plainWriter drops HSTS from responses sent over plain HTTP (RFC 6797
// 7.2: it must only be sent over secure transport). The API adds it when
// cookies are Secure because behind a proxy the client does use HTTPS.
type plainWriter struct{ http.ResponseWriter }

func (w *plainWriter) WriteHeader(code int) {
	w.Header().Del(hstsHeader)
	w.ResponseWriter.WriteHeader(code)
}

func (w *plainWriter) Write(b []byte) (int, error) {
	w.Header().Del(hstsHeader)
	return w.ResponseWriter.Write(b)
}

func (w *plainWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
