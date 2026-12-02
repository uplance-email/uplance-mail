package keylookup

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"uplancemail/internal/imgproxy"
	"uplancemail/internal/wkd"
)

// WKD client limits: the lookup runs while the user composes, so it must
// be quick, and it fetches on behalf of a user from hosts the user named,
// so it must not reach anything but public HTTPS servers.
const (
	wkdDialTimeout   = 3 * time.Second
	wkdHeaderTimeout = 4 * time.Second
	wkdTotalTimeout  = 6 * time.Second // both methods, redirects and bodies together
	wkdMaxRedirects  = 2
	wkdUserAgent     = "Mozilla/5.0 (compatible; WKD client)"
)

var (
	errWKDNotFound = errors.New("keylookup: no key in the WKD")
	errWKDBlocked  = errors.New("keylookup: WKD host is not public")
	errWKDFailed   = errors.New("keylookup: WKD request failed")
)

// The network seams: tests map names to a local TLS server.
type (
	resolveFunc func(ctx context.Context, host string) ([]netip.Addr, error)
	dialFunc    func(ctx context.Context, network, address string) (net.Conn, error)
)

type wkdClient struct {
	resolve  resolveFunc
	dial     dialFunc       // gets the vetted ip:port, never a name
	rootCAs  *x509.CertPool // nil: system roots
	maxBytes int64
}

func newWKDClient() *wkdClient {
	d := &net.Dialer{Timeout: wkdDialTimeout, Control: imgproxy.SafeDialControl}
	return &wkdClient{
		resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		dial:     d.DialContext,
		maxBytes: maxKeyBytes,
	}
}

// wkdURLs are the advanced and the direct method's URL for email
// (draft-koch-openpgp-webkey-service, section 3.1).
func wkdURLs(email string) (advanced, direct string, ok bool) {
	at := strings.LastIndexByte(email, '@')
	if at <= 0 {
		return "", "", false
	}
	local, domain := email[:at], email[at+1:]
	if !validDomain(domain) {
		return "", "", false
	}
	hash := wkd.Hash(local)
	q := "?l=" + url.QueryEscape(local)
	return "https://openpgpkey." + domain + "/.well-known/openpgpkey/" + domain + "/hu/" + hash + q,
		"https://" + domain + "/.well-known/openpgpkey/hu/" + hash + q, true
}

// fetch asks the recipient's domain for email's key: the advanced method,
// then the direct one. errWKDNotFound when both answer without a key.
func (c *wkdClient) fetch(ctx context.Context, email string) ([]byte, error) {
	adv, direct, ok := wkdURLs(email)
	if !ok {
		return nil, errWKDNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, wkdTotalTimeout)
	defer cancel()
	b, err := c.get(ctx, adv)
	if err == nil {
		return b, nil
	}
	b, err2 := c.get(ctx, direct)
	if err2 == nil {
		return b, nil
	}
	if errors.Is(err, errWKDNotFound) || errors.Is(err2, errWKDNotFound) {
		return nil, errWKDNotFound
	}
	return nil, err2
}

func (c *wkdClient) client() *http.Client {
	tr := &http.Transport{
		Proxy:                  nil,
		DialContext:            c.dialVetted,
		TLSClientConfig:        &tls.Config{RootCAs: c.rootCAs, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    wkdDialTimeout,
		ResponseHeaderTimeout:  wkdHeaderTimeout,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 16 << 10,
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > wkdMaxRedirects || req.URL.Scheme != "https" || req.URL.User != nil ||
				req.URL.Port() != "" && req.URL.Port() != "443" {
				return errWKDFailed
			}
			return nil
		},
	}
}

// dialVetted resolves the host, refuses it if any address is not public,
// and dials the first address that answers (exactly the address checked).
func (c *wkdClient) dialVetted(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || port != "443" {
		return nil, errWKDBlocked
	}
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else if addrs, err = c.resolve(ctx, host); err != nil || len(addrs) == 0 {
		return nil, errWKDFailed
	}
	for _, a := range addrs {
		if !imgproxy.IsPublicAddr(a) {
			return nil, errWKDBlocked
		}
	}
	var last error = errWKDFailed
	for _, a := range addrs {
		conn, err := c.dial(ctx, "tcp", netip.AddrPortFrom(a.Unmap(), 443).String())
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, last
}

func (c *wkdClient) get(ctx context.Context, raw string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, errWKDFailed
	}
	req.Header.Set("User-Agent", wkdUserAgent)
	req.Header.Set("Accept", "application/octet-stream")
	resp, err := c.client().Do(req)
	if err != nil {
		if errors.Is(err, errWKDBlocked) {
			return nil, errWKDBlocked
		}
		return nil, errWKDFailed
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, errWKDNotFound
	case resp.StatusCode != http.StatusOK:
		return nil, errWKDFailed
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBytes+1))
	if err != nil || int64(len(b)) > c.maxBytes || len(b) == 0 {
		return nil, errWKDFailed
	}
	return b, nil
}
