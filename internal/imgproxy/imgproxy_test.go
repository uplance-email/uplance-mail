package imgproxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"uplancemail/internal/httpapi"
)

var pngBody = append([]byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"), make([]byte, 64)...)

const svgBody = `<?xml version="1.0"?>
<!-- logo -->
<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"></svg>`

// fakeNet maps names to addresses and every dial of a known public address
// to the test server; dials of anything else fail and are recorded.
type fakeNet struct {
	mu     sync.Mutex
	names  map[string][]netip.Addr
	routes map[string]string // vetted ip:port -> test server address
	dials  []string
}

func (n *fakeNet) resolve(_ context.Context, host string) ([]netip.Addr, error) {
	if a, ok := n.names[host]; ok {
		return a, nil
	}
	return nil, errors.New("no such host")
}

func (n *fakeNet) dial(ctx context.Context, network, address string) (net.Conn, error) {
	n.mu.Lock()
	n.dials = append(n.dials, address)
	n.mu.Unlock()
	to, ok := n.routes[address]
	if !ok {
		return nil, fmt.Errorf("unexpected dial %s", address)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, to)
}

func upstream(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/img.png", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" || r.Header.Get("Referer") != "" || r.Header.Get("X-Secret") != "" ||
			r.Header.Get("User-Agent") != userAgent || r.Header.Get("Accept") != "image/*" {
			http.Error(w, "leaked headers", http.StatusTeapot)
			return
		}
		w.Header().Set("Content-Type", "text/html") // the body decides
		w.Write(pngBody)
	})
	mux.HandleFunc("/logo.svg", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
		w.Write([]byte(svgBody))
	})
	mux.HandleFunc("/logo.xml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		w.Write([]byte(svgBody))
	})
	mux.HandleFunc("/page.html", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Write([]byte("<html><script>alert(1)</script></html>"))
	})
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "2048")
		w.Write(append(pngBody, make([]byte, 2048-len(pngBody))...))
	})
	mux.HandleFunc("/big-chunked", func(w http.ResponseWriter, r *http.Request) {
		w.Write(pngBody)
		w.(http.Flusher).Flush()
		w.Write(make([]byte, 2048))
	})
	// /r/N redirects N more times, then to the image.
	mux.HandleFunc("/r/{n}", func(w http.ResponseWriter, r *http.Request) {
		var n int
		fmt.Sscan(r.PathValue("n"), &n)
		if n <= 1 {
			http.Redirect(w, r, "/img.png", http.StatusFound)
			return
		}
		http.Redirect(w, r, fmt.Sprintf("/r/%d", n-1), http.StatusFound)
	})
	mux.HandleFunc("/to-private", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://10.0.0.1/img.png", http.StatusFound)
	})
	mux.HandleFunc("/to-internal", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://internal.example/img.png", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/to-port", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://img.example:8080/img.png", http.StatusFound)
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts
}

func testService(t *testing.T) (*service, *fakeNet) {
	t.Helper()
	ts := upstream(t)
	n := &fakeNet{
		names: map[string][]netip.Addr{
			"img.example":      {netip.MustParseAddr("93.184.216.34")},
			"internal.example": {netip.MustParseAddr("192.168.1.5")},
			"mixed.example":    {netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("127.0.0.1")},
			"mapped.example":   {netip.MustParseAddr("::ffff:10.1.2.3")},
			"nat64.example":    {netip.MustParseAddr("64:ff9b::a00:1")},
		},
		routes: map[string]string{"93.184.216.34:80": ts.Listener.Addr().String()},
	}
	f := newFetcher()
	f.resolve, f.dial = n.resolve, n.dial
	s := newService(f, 1000, 1000)
	s.userID = func(*http.Request) int64 { return 1 }
	s.signer = testSigner(time.Now())
	return s, n
}

// call runs the handler like httpapi does: an error becomes its status.
// The link is signed for the session's user, as POST /api/proxy/sign does.
func call(s *service, target string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/api/proxy/image?u="+url.QueryEscape(target), nil)
	link, err := s.signer.Sign(context.Background(), s.userID(r), target, time.Hour)
	if err != nil {
		panic(err)
	}
	r = httptest.NewRequest(http.MethodGet, link, nil)
	r.Header.Set("Cookie", "session=secret")
	r.Header.Set("Referer", "https://mail.test/inbox")
	r.Header.Set("X-Secret", "1")
	w := httptest.NewRecorder()
	if err := s.serve(w, r); err != nil {
		var e *httpapi.Error
		if !errors.As(err, &e) {
			w.Code = 500
			w.Body = bytes.NewBufferString(err.Error())
			return w
		}
		w.Code = e.Status
		w.Body = bytes.NewBufferString(e.Code)
	}
	return w
}

func TestAcceptsImages(t *testing.T) {
	s, _ := testService(t)
	w := call(s, "http://img.example/img.png")
	if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), pngBody) {
		t.Fatalf("png: %d %q", w.Code, w.Body.String())
	}
	h := w.Header()
	for k, v := range map[string]string{
		"Content-Type":            "image/png",
		"Content-Length":          fmt.Sprint(len(pngBody)),
		"Cache-Control":           "private, max-age=86400",
		"X-Content-Type-Options":  "nosniff",
		"Content-Security-Policy": contentSecurity,
	} {
		if h.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, h.Get(k), v)
		}
	}

	w = call(s, "http://img.example/logo.svg")
	if w.Code != 200 || w.Header().Get("Content-Type") != "image/svg+xml" ||
		!strings.Contains(w.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("svg: %d %v", w.Code, w.Header())
	}
	if w := call(s, "http://img.example/logo.xml"); w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("svg as text/xml: %d %s", w.Code, w.Body)
	}
	if w := call(s, "http://img.example/page.html"); w.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("html: %d %s", w.Code, w.Body)
	}
}

func TestRefusesTargets(t *testing.T) {
	s, n := testService(t)
	for target, want := range map[string]int{
		"http://127.0.0.1/img.png":                 http.StatusForbidden,
		"http://[::1]/img.png":                     http.StatusForbidden,
		"http://169.254.169.254/latest/meta-data/": http.StatusForbidden,
		"http://[::ffff:127.0.0.1]/":               http.StatusForbidden,
		"http://0.0.0.0/":                          http.StatusForbidden,
		"http://internal.example/img.png":          http.StatusForbidden,
		"http://mixed.example/img.png":             http.StatusForbidden,
		"http://mapped.example/img.png":            http.StatusForbidden,
		"http://nat64.example/img.png":             http.StatusForbidden,
		"http://img.example/to-private":            http.StatusForbidden,
		"http://img.example/to-internal":           http.StatusForbidden,
		"http://img.example:8080/img.png":          http.StatusBadRequest,
		"http://img.example:22/img.png":            http.StatusBadRequest,
		"http://img.example/to-port":               http.StatusBadRequest,
		"ftp://img.example/img.png":                http.StatusBadRequest,
		"file:///etc/passwd":                       http.StatusBadRequest,
		"javascript:alert(1)":                      http.StatusBadRequest,
		"//img.example/img.png":                    http.StatusBadRequest,
		"http://user:pw@img.example/img.png":       http.StatusBadRequest,
		"":                                         http.StatusBadRequest,
		"http://unknown.example/img.png":           http.StatusBadGateway,
	} {
		if w := call(s, target); w.Code != want {
			t.Errorf("%q: %d %s, want %d", target, w.Code, w.Body, want)
		}
	}
	for _, d := range n.dials {
		if d != "93.184.216.34:80" {
			t.Errorf("dialed %s", d)
		}
	}
}

func TestRedirectLimit(t *testing.T) {
	s, _ := testService(t)
	if w := call(s, "http://img.example/r/3"); w.Code != 200 {
		t.Fatalf("3 redirects: %d %s", w.Code, w.Body)
	}
	if w := call(s, "http://img.example/r/4"); w.Code != http.StatusBadGateway || w.Body.String() != "too_many_redirects" {
		t.Fatalf("4 redirects: %d %s", w.Code, w.Body)
	}
}

func TestSizeLimit(t *testing.T) {
	s, _ := testService(t)
	s.f.maxBytes = 1024
	for _, p := range []string{"/big", "/big-chunked"} {
		if w := call(s, "http://img.example"+p); w.Code != http.StatusBadGateway || w.Body.String() != "too_large" {
			t.Errorf("%s: %d %s", p, w.Code, w.Body)
		}
	}
	if w := call(s, "http://img.example/img.png"); w.Code != 200 {
		t.Fatalf("small: %d %s", w.Code, w.Body)
	}
}

func TestRateLimit(t *testing.T) {
	s, _ := testService(t)
	s.lim = newLimiter(0.001, 2, perUserFetches)
	for i := range 2 {
		if w := call(s, "http://img.example/img.png"); w.Code != 200 {
			t.Fatalf("request %d: %d", i, w.Code)
		}
	}
	if w := call(s, "http://img.example/img.png"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("over the limit: %d", w.Code)
	}
	s.userID = func(*http.Request) int64 { return 2 }
	if w := call(s, "http://img.example/img.png"); w.Code != 200 {
		t.Fatalf("other user: %d", w.Code)
	}

	rel, ok := s.lim.acquire(3)
	for range perUserFetches - 1 {
		_, ok = s.lim.acquire(3)
	}
	if _, more := s.lim.acquire(3); !ok || more {
		t.Fatal("concurrency cap")
	}
	rel()
	if _, ok := s.lim.acquire(3); !ok {
		t.Fatal("release")
	}
}

func TestGlobalPoolWait(t *testing.T) {
	old := globalWait
	globalWait = 200 * time.Millisecond
	t.Cleanup(func() { globalWait = old })
	s, _ := testService(t)
	for range cap(s.global) {
		s.global <- struct{}{}
	}

	start := time.Now()
	if w := call(s, "http://img.example/img.png"); w.Code != http.StatusServiceUnavailable || w.Body.String() != "busy" {
		t.Fatalf("full pool: %d %s", w.Code, w.Body)
	}
	if d := time.Since(start); d < globalWait {
		t.Fatalf("answered 503 after %v, before waiting %v", d, globalWait)
	}

	// A slot freed while the request waits lets it through.
	go func() {
		time.Sleep(globalWait / 4)
		<-s.global
	}()
	if w := call(s, "http://img.example/img.png"); w.Code != 200 {
		t.Fatalf("slot freed while waiting: %d %s", w.Code, w.Body)
	}

	// A cancelled request stops waiting.
	s.global <- struct{}{} // full again
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start = time.Now()
	if err := s.takeGlobal(ctx); err == nil {
		t.Fatal("took a slot from a full pool")
	} else if time.Since(start) >= globalWait {
		t.Fatal("cancelled request waited the full time")
	}
}

func TestOffline(t *testing.T) {
	s, n := testService(t)
	s.offline = true
	if w := call(s, "http://img.example/img.png"); w.Code != http.StatusServiceUnavailable || len(n.dials) != 0 {
		t.Fatalf("offline: %d, dials %v", w.Code, n.dials)
	}
	// Offline does not skip the checks: a bad signature or no session is
	// still 403, not "offline".
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/proxy/image?u="+url.QueryEscape("http://img.example/img.png")+"&uid=1&e=9999999999&s=bad", nil)
	if err := s.serve(w, r); !isStatus(err, http.StatusForbidden) {
		t.Fatalf("offline, bad signature: %v", err)
	}
	s.userID = func(*http.Request) int64 { return 0 }
	if err := s.serve(w, r); !isStatus(err, http.StatusForbidden) {
		t.Fatalf("offline, no session: %v", err)
	}
}

func isStatus(err error, status int) bool {
	var e *httpapi.Error
	return errors.As(err, &e) && e.Status == status
}

// The default per-user rate lets a newsletter's images load at once: a
// burst of 60 and 10 per second after it.
func TestDefaultRate(t *testing.T) {
	l := newLimiter(defaultRate, defaultBurst, perUserFetches)
	n := 0
	for l.allow(7) {
		n++
		if n > 1000 {
			break
		}
	}
	if n < 60 || n > 61 {
		t.Fatalf("burst: %d requests, want 60", n)
	}
	if defaultRate < 10 {
		t.Fatalf("rate %v/s, want 10/s", defaultRate)
	}
}

func TestHTTPS(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(pngBody) }))
	defer ts.Close()
	n := &fakeNet{
		names:  map[string][]netip.Addr{"example.com": {netip.MustParseAddr("93.184.216.35")}, "other.example": {netip.MustParseAddr("93.184.216.35")}},
		routes: map[string]string{"93.184.216.35:443": ts.Listener.Addr().String()},
	}
	f := newFetcher()
	f.resolve, f.dial = n.resolve, n.dial
	f.rootCAs = ts.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	s := newService(f, 1000, 1000)
	s.userID = func(*http.Request) int64 { return 1 }
	s.signer = testSigner(time.Now())
	if w := call(s, "https://example.com/x.png"); w.Code != 200 {
		t.Fatalf("https: %d %s", w.Code, w.Body)
	}
	// The certificate is checked against the URL's host, not the address.
	if w := call(s, "https://other.example/x.png"); w.Code != http.StatusBadGateway {
		t.Fatalf("wrong certificate: %d %s", w.Code, w.Body)
	}
}

func TestSniff(t *testing.T) {
	avif := []byte("\x00\x00\x00\x1cftypmif1\x00\x00\x00\x00mif1avifmiaf")
	for _, c := range []struct {
		body, upstream, want string
	}{
		{"GIF89a\x01\x00", "", "image/gif"},
		{"\xff\xd8\xff\xe0\x00\x10JFIF", "", "image/jpeg"},
		{"RIFF\x00\x00\x00\x00WEBPVP8 ", "", "image/webp"},
		{"\x00\x00\x01\x00\x01\x00", "", "image/x-icon"},
		{string(avif), "", "image/avif"},
		{"\x00\x00\x00\x10ftypavis\x00\x00\x00\x00", "", "image/avif"},
		{"\x00\x00\x00\x10ftypmp42\x00\x00\x00\x00", "", ""},
		{"\xef\xbb\xbf<svg/>", "image/svg+xml", "image/svg+xml"},
		{`<!DOCTYPE svg [<!ENTITY x "y">]><svg></svg>`, "image/svg+xml", ""},
		{"<svgx>", "image/svg+xml", ""},
		{"<html><svg></svg></html>", "image/svg+xml", ""},
		{"<svg></svg>", "", ""},
		{"hello", "image/png", ""},
	} {
		if got := sniff([]byte(c.body), c.upstream); got != c.want {
			t.Errorf("sniff(%q, %q) = %q, want %q", c.body, c.upstream, got, c.want)
		}
	}
}

func TestIsPublicAddr(t *testing.T) {
	for _, s := range []string{
		"127.0.0.1", "10.1.1.1", "172.16.0.1", "192.168.0.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "0.1.2.3",
		"255.255.255.255", "224.0.0.1", "192.0.0.1", "198.18.0.1", "192.0.2.1", "203.0.113.1", "::", "::1",
		"fe80::1", "fd00::1", "ff02::1", "::ffff:192.168.0.1", "64:ff9b::c0a8:1", "2001:db8::1", "2002:a00:1::1",
	} {
		if isPublicAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s counted as public", s)
		}
	}
	for _, s := range []string{"93.184.216.34", "1.1.1.1", "2606:4700:4700::1111", "::ffff:1.1.1.1"} {
		if !isPublicAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s counted as non-public", s)
		}
	}
}
