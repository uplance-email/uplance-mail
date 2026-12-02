package imgproxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

const (
	dialTimeout   = 3 * time.Second
	tlsTimeout    = 3 * time.Second
	headerTimeout = 5 * time.Second
	totalTimeout  = 5 * time.Second // connect, redirects and body together
	maxBodyBytes  = 10 << 20
	maxRedirects  = 3
	maxURLLen     = 8192
	userAgent     = "Mozilla/5.0 (compatible; ImageProxy)"
)

// resolveFunc and dialFunc are the network seams; tests map public-looking
// names and addresses to a local httptest server. dialFunc gets the vetted
// ip:port, never a host name.
type (
	resolveFunc func(ctx context.Context, host string) ([]netip.Addr, error)
	dialFunc    func(ctx context.Context, network, address string) (net.Conn, error)
)

type fetcher struct {
	resolve  resolveFunc
	dial     dialFunc
	rootCAs  *x509.CertPool // nil: system roots
	maxBytes int64
}

func newFetcher() *fetcher {
	return &fetcher{
		resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		dial:     newDialer().DialContext,
		maxBytes: maxBodyBytes,
	}
}

type image struct {
	contentType string
	body        []byte
}

// parseTarget parses and checks the "u" parameter.
func parseTarget(raw string) (*url.URL, error) {
	if raw == "" || len(raw) > maxURLLen {
		return nil, errNoURL
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errNoURL
	}
	if err := checkURL(u); err != nil {
		return nil, err
	}
	return u, nil
}

// checkURL allows absolute http(s) URLs on port 80 or 443 without user info.
func checkURL(u *url.URL) error {
	if u.Scheme != "http" && u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Hostname() == "" {
		return errNoURL
	}
	switch u.Port() {
	case "", "80", "443":
		return nil
	}
	return errNoURL
}

func targetPort(u *url.URL) uint16 {
	switch {
	case u.Port() == "80":
		return 80
	case u.Port() == "443", u.Port() == "" && u.Scheme == "https":
		return 443
	}
	return 80
}

// vet returns the addresses of host, or errBlocked when any of them is not
// public. An IP literal is checked the same way.
func (f *fetcher) vet(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		if !isPublicAddr(a) {
			return nil, errBlocked
		}
		return []netip.Addr{a.Unmap()}, nil
	}
	addrs, err := f.resolve(ctx, host)
	if err != nil || len(addrs) == 0 {
		return nil, errUpstream
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if !isPublicAddr(a) {
			return nil, errBlocked
		}
		out = append(out, a.Unmap())
	}
	return out, nil
}

// fetch loads the image at u, following at most maxRedirects redirects.
// Every error is an *httpapi.Error that names no URL.
func (f *fetcher) fetch(ctx context.Context, u *url.URL) (*image, error) {
	ctx, cancel := context.WithTimeout(ctx, totalTimeout)
	defer cancel()
	for redirects := 0; ; redirects++ {
		resp, err := f.get(ctx, u)
		if err != nil {
			return nil, err
		}
		switch resp.StatusCode {
		case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
			http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
			loc := resp.Header.Get("Location")
			resp.Body.Close()
			if redirects == maxRedirects {
				return nil, errRedirects
			}
			next, err := u.Parse(loc)
			if loc == "" || err != nil {
				return nil, errUpstream
			}
			if err := checkURL(next); err != nil {
				return nil, err
			}
			u = next
			continue
		}
		img, err := f.read(resp)
		resp.Body.Close()
		return img, err
	}
}

// get sends one request to u over a connection to a vetted address.
func (f *fetcher) get(ctx context.Context, u *url.URL) (*http.Response, error) {
	host := u.Hostname()
	addrs, err := f.vet(ctx, host)
	if err != nil {
		return nil, err
	}
	port := targetPort(u)
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var last error
			for _, a := range addrs {
				c, err := f.dial(ctx, "tcp", netip.AddrPortFrom(a, port).String())
				if err == nil {
					return c, nil
				}
				last = err
			}
			return nil, last
		},
		TLSClientConfig:        &tls.Config{ServerName: host, RootCAs: f.rootCAs, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    tlsTimeout,
		ResponseHeaderTimeout:  headerTimeout,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 64 << 10,
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errNoURL
	}
	req.Header = http.Header{"User-Agent": {userAgent}, "Accept": {"image/*"}}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return nil, errUpstream // the error text holds the URL; never pass it on
	}
	return resp, nil
}

// read takes the whole body (at most maxBytes) and decides its type.
func (f *fetcher) read(resp *http.Response) (*image, error) {
	if resp.StatusCode != http.StatusOK {
		return nil, errUpstream
	}
	if resp.ContentLength > f.maxBytes {
		return nil, errTooLarge
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, f.maxBytes+1))
	if err != nil {
		return nil, errUpstream
	}
	if int64(len(body)) > f.maxBytes {
		return nil, errTooLarge
	}
	ct := sniff(body, resp.Header.Get("Content-Type"))
	if ct == "" {
		return nil, errType
	}
	return &image{contentType: ct, body: body}, nil
}
