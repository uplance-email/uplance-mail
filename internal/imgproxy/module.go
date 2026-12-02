// Package imgproxy fetches remote images of mail for the web app, so that
// opening a message never tells the sender our users' IP addresses and
// cannot reach anything inside our network. The sanitizers hold every remote
// <img> back; the app page loads the ones the reader allows through here.
//
// Routes:
//
//	GET  /api/proxy/image?u=<url>&uid=&e=&s=            a signed link (sign.go), only with a
//	                                                    session of the user it was signed for
//	POST /api/proxy/sign {urls: [...]} -> {urls: [...]} signed links for the session's user
//
// The message frame never requests this route: its HTML carries no remote
// image at all. When the reader allows images, the app's own page has their
// URLs signed for its user, fetches each link with the session cookie and
// hands the frame blob: URLs (docs/E2EE.md, stage D). So every fetch needs
// both: a signed link and a session whose user is the link's uid. A request
// without a session, and a link another account signed (any account can
// sign any URL), are answered 403 before anything is dialed: a link planted
// in a message, or in CSS that reaches a page, is never fetched.
// /sign takes at most 100 URLs (http/https, at most 2 KB each); an invalid
// one comes back as "" at its index.
//
// Limits: http and https on ports 80 and 443 only, no user info in the URL.
// The host is resolved here and refused when any address is not a public
// unicast address (netsafe.go); the connection goes to exactly that
// address, so DNS cannot be rebound in between. At most 3 redirects, each
// checked the same way. Dial 3s, TLS 3s, response header 5s, and 5s in all
// for the whole fetch (every redirect and the body included);
// at most 10 MB, never served cut short. The type is sniffed from the body:
// PNG, JPEG, GIF, WebP, BMP, ICO and AVIF; SVG only when the upstream says
// image/svg+xml and the body is SVG. Every answer carries the sandboxing API
// CSP. Upstream gets no cookies, no Referer and no client header.
//
// Per user: a token bucket (default 10 requests/s, burst 60) and at most 4
// fetches at a time, both answered with 429 (/sign has its own bucket,
// 1 call/s, burst 20); 64 fetches at a time for the whole server, where a
// request waits up to 2s for a free slot before it is answered 503. URLs are never logged. In offline mode
// (config.Offline) every request that passes the session and signature
// checks is answered 503 without touching the network.
//
// Environment: UPLANCEMAIL_IMGPROXY_RATE (requests per second, float) and
// UPLANCEMAIL_IMGPROXY_BURST (bucket size) override the per-user rate.
package imgproxy

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/httpapi"
)

// Environment variables of the per-user rate limit.
const (
	EnvRate  = "UPLANCEMAIL_IMGPROXY_RATE"
	EnvBurst = "UPLANCEMAIL_IMGPROXY_BURST"
)

const (
	defaultRate     = 10.0
	defaultBurst    = 60
	perUserFetches  = 4
	globalFetches   = 64
	signRate        = 1.0
	signBurst       = 20
	maxSignURLs     = 100
	maxSignURLLen   = 2048
	cacheControl    = "private, max-age=86400"
	contentSecurity = "default-src 'none'; sandbox; frame-ancestors 'none'"
)

func init() {
	app.Register(app.Module{
		Name: "imgproxy",
		Init: func(a *app.App) error {
			rate, burst := defaultRate, defaultBurst
			if v, err := strconv.ParseFloat(a.Cfg.Getenv(EnvRate), 64); err == nil && v > 0 {
				rate = v
			}
			if v, err := strconv.Atoi(a.Cfg.Getenv(EnvBurst)); err == nil && v > 0 {
				burst = v
			}
			s := newService(newFetcher(), rate, burst)
			s.offline = a.Cfg.Offline()
			s.signer = For(a.Store)
			// Public so that a request without a session gets 403 like a
			// bad link (requester), not 401; it still needs a session.
			a.API.Public("GET /api/proxy/image", s.serve)
			a.API.User("POST /api/proxy/sign", s.sign)
			return nil
		},
	})
}

var (
	errOffline   = &httpapi.Error{Status: http.StatusServiceUnavailable, Code: "offline", Message: "Remote images are not available"}
	errBusy      = &httpapi.Error{Status: http.StatusServiceUnavailable, Code: "busy", Message: "Too many image requests, try again later"}
	errRate      = &httpapi.Error{Status: http.StatusTooManyRequests, Code: "rate_limited", Message: "Too many image requests, try again later", RetryAfter: time.Second}
	errNoURL     = httpapi.BadRequest("invalid_url", "Missing or invalid image URL")
	errBlocked   = &httpapi.Error{Status: http.StatusForbidden, Code: "blocked_address", Message: "This address cannot be fetched"}
	errRedirects = &httpapi.Error{Status: http.StatusBadGateway, Code: "too_many_redirects", Message: "Too many redirects"}
	errUpstream  = &httpapi.Error{Status: http.StatusBadGateway, Code: "upstream_error", Message: "The image could not be loaded"}
	errTooLarge  = &httpapi.Error{Status: http.StatusBadGateway, Code: "too_large", Message: "The image is too large"}
	errType      = &httpapi.Error{Status: http.StatusUnsupportedMediaType, Code: "unsupported_type", Message: "Not a supported image"}
	errTooMany   = httpapi.BadRequest("too_many_urls", "At most 100 URLs per request")
	errNoSession = &httpapi.Error{Status: http.StatusForbidden, Code: "session_required", Message: "Remote images load only for the signed-in user"}
)

// globalWait is how long a request waits for a free global fetch slot; a
// variable so tests can shorten it.
var globalWait = 2 * time.Second

type service struct {
	f       *fetcher
	lim     *limiter
	signLim *limiter
	signer  *Signer
	global  chan struct{}
	offline bool
	userID  func(*http.Request) int64 // seam for tests
}

func newService(f *fetcher, rate float64, burst int) *service {
	return &service{
		f:       f,
		lim:     newLimiter(rate, burst, perUserFetches),
		signLim: newLimiter(signRate, signBurst, 1),
		global:  make(chan struct{}, globalFetches),
		userID: func(r *http.Request) int64 {
			if u := httpapi.UserFrom(r.Context()); u != nil {
				return u.ID
			}
			return 0
		},
	}
}

// requester is the user a request fetches for. Every fetch needs a signed
// link and a session whose user is the link's uid: an unsigned URL, a
// request without a session and a link another account signed are all
// refused (403), so nothing a message's HTML or CSS names can reach the
// network, and a tracker link an attacker signed for their own account does
// not load for anyone else. The message frame (opaque origin, no cookie)
// never gets proxy links; the app page fetches them (docs/E2EE.md).
func (s *service) requester(r *http.Request) (int64, error) {
	viewer := s.userID(r)
	if viewer == 0 {
		return 0, errNoSession
	}
	q := r.URL.Query()
	if !q.Has("s") || s.signer == nil {
		return 0, errSignature
	}
	uid, err := s.signer.Verify(r.Context(), q)
	if err != nil {
		return 0, err
	}
	if viewer != uid {
		return 0, errSignature
	}
	return uid, nil
}

func (s *service) serve(w http.ResponseWriter, r *http.Request) error {
	uid, err := s.requester(r)
	if err != nil {
		return err
	}
	if s.offline {
		return errOffline
	}
	if !s.lim.allow(uid) {
		return errRate
	}
	u, err := parseTarget(r.URL.Query().Get("u"))
	if err != nil {
		return err
	}
	release, ok := s.lim.acquire(uid)
	if !ok {
		return errRate
	}
	defer release()
	if err := s.takeGlobal(r.Context()); err != nil {
		return err
	}
	defer func() { <-s.global }()
	img, err := s.f.fetch(r.Context(), u)
	if err != nil {
		return err
	}
	h := w.Header()
	h.Set("Content-Type", img.contentType)
	h.Set("Content-Length", strconv.Itoa(len(img.body)))
	h.Set("Cache-Control", cacheControl)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", contentSecurity)
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(img.body) // a failed write is the client going away
	}
	return nil
}

// takeGlobal takes a global fetch slot, waiting up to globalWait for one.
func (s *service) takeGlobal(ctx context.Context) error {
	select {
	case s.global <- struct{}{}:
		return nil
	default:
	}
	t := time.NewTimer(globalWait)
	defer t.Stop()
	select {
	case s.global <- struct{}{}:
		return nil
	case <-t.C:
		return errBusy
	case <-ctx.Done():
		return errBusy
	}
}

type signRequest struct {
	URLs []string `json:"urls"`
}

type signResponse struct {
	URLs []string `json:"urls"`
}

// sign answers POST /api/proxy/sign: a signed link for every valid URL, ""
// for the others, in the same order. URLs are never logged.
func (s *service) sign(w http.ResponseWriter, r *http.Request) error {
	uid := s.userID(r)
	if uid == 0 {
		return httpapi.ErrUnauthorized
	}
	if !s.signLim.allow(uid) {
		return errRate
	}
	var req signRequest
	if err := httpapi.Decode(w, r, &req); err != nil {
		return err
	}
	if len(req.URLs) > maxSignURLs {
		return errTooMany
	}
	out, err := s.signAll(r.Context(), uid, req.URLs)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, signResponse{URLs: out})
	return nil
}

func (s *service) signAll(ctx context.Context, uid int64, urls []string) ([]string, error) {
	out := make([]string, len(urls))
	for i, u := range urls {
		if len(u) > maxSignURLLen {
			continue
		}
		if _, err := parseTarget(u); err != nil {
			continue
		}
		signed, err := s.signer.Sign(ctx, uid, u, DefaultTTL)
		if err != nil {
			return nil, err
		}
		out[i] = signed
	}
	return out, nil
}
