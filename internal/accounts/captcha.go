package accounts

// The captcha origin (UPLANCEMAIL_CAPTCHA_HOST, e.g. captcha.uplance.email).
// Cloudflare Turnstile cannot be loaded with subresource integrity, so its
// script must not run in the mail app's document, which holds the password
// while it is typed, the derived keys and later the unlocked keyring. The
// sign-up page frames one small page on an origin of its own instead (no
// mail app code, no session, no keys), served by this server for that host
// only (httpapi.Server.HandleHost), like the payment origin (internal/
// billing/pay.go):
//
//	GET /turnstile?lang=de|en&theme=dark|light   captchaweb/turnstile.html
//	GET /captcha.js, /captcha.css                static files (captchaweb/)
//
// Anything else on that host is a plain 404. The page posts the Turnstile
// token to the mail app's origin only (postMessage with that target), and
// the sign-up page takes messages from that frame and the captcha origin
// only (web/src/features/auth/Turnstile.tsx). The app's CSP then names
// Cloudflare nowhere; it may only frame the captcha origin.
//
// Without UPLANCEMAIL_CAPTCHA_HOST, development keeps the old inline mode
// (the script in the app, the app's CSP allowing Cloudflare). Production
// never does: with a Turnstile secret but no captcha host, public sign-up
// stays closed and the start logs why (newHandler), so a missing setting can
// never quietly drop the captcha.

import (
	"context"
	"embed"
	"html"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"uplancemail/internal/app"
	"uplancemail/internal/tlsprov"
)

//go:embed captchaweb
var captchaFS embed.FS

// EnvCaptchaHost names the captcha origin's host.
const EnvCaptchaHost = "UPLANCEMAIL_CAPTCHA_HOST"

// turnstileOrigin is where Turnstile's script and frames come from.
const turnstileOrigin = "https://challenges.cloudflare.com"

// captchaPageCSP is Cloudflare's list for Turnstile plus our own files; only
// the mail app may frame the page (filled in by captchaCSP).
const captchaPageCSP = "default-src 'none'; " +
	"script-src 'self' " + turnstileOrigin + "; " +
	"frame-src " + turnstileOrigin + "; " +
	"connect-src " + turnstileOrigin + "; " +
	"style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
	"base-uri 'none'; form-action 'none'; object-src 'none'; frame-ancestors "

// captchaInertCSP keeps the static files and the 404 inert.
const captchaInertCSP = "default-src 'none'; frame-ancestors 'none'; sandbox"

var (
	captchaHostRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	captchaStaticRe = regexp.MustCompile(`^/captcha\.(js|css)$`)
)

// captchaSite is the checked captcha origin: the host to claim, its origin
// (what the app frames and checks messages against) and the mail app's
// origins, the only ones that may frame the page and get its token: the
// public URL's, and the onion service's (UPLANCEMAIL_ONION_HOST) when there
// is one, since sign-up and booking pages are served there too. The former
// web hosts (UPLANCEMAIL_WEB_REDIRECT_FROM) redirect every page load to the
// public URL, so no form is framed from them.
type captchaSite struct {
	hostname, origin string
	parents          []string
}

// parentFor is the origin the page posts its token to: the one the framing
// page names (?parent=, its own location.origin) when it is allowed, else
// the public URL's. A false claim gets nothing: the browser drops a message
// whose target origin is not the parent's.
func (c captchaSite) parentFor(claimed string) string {
	for _, p := range c.parents {
		if claimed == p {
			return p
		}
	}
	return c.parents[0]
}

// onionNameRe is a v3 onion service name.
var onionNameRe = regexp.MustCompile(`^[a-z2-7]{56}\.onion$`)

// captchaSiteOf checks UPLANCEMAIL_CAPTCHA_HOST. The zero site and "" mean
// it is not set; a problem says what is wrong with it.
func captchaSiteOf(a *app.App, raw string) (captchaSite, string) {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" {
		return captchaSite{}, ""
	}
	host, port := raw, ""
	if h, p, err := net.SplitHostPort(raw); err == nil {
		host, port = h, p
	}
	host = strings.TrimSuffix(host, ".")
	if !captchaHostRe.MatchString(host) || (port != "" && !validPort(port)) {
		return captchaSite{}, EnvCaptchaHost + " is not a host name (e.g. captcha.uplance.email)"
	}
	pub, err := url.Parse(strings.TrimSpace(a.Cfg.PublicURL))
	if err != nil || pub.Host == "" || (pub.Scheme != "https" && pub.Scheme != "http") {
		return captchaSite{}, EnvCaptchaHost + " needs UPLANCEMAIL_PUBLIC_URL (the mail app's origin, which frames the captcha)"
	}
	// Never the mail app's own host: the captcha would share its origin, the
	// one thing this host is for, and the app would disappear behind it.
	for _, mail := range []string{strings.ToLower(pub.Hostname()), strings.ToLower(a.Cfg.Hostname)} {
		if mail != "" && host == mail {
			return captchaSite{}, EnvCaptchaHost + " must be a host of its own, not the mail app's " + mail
		}
	}
	scheme := "https"
	if pub.Scheme == "http" {
		scheme = "http" // development only (UPLANCEMAIL_PUBLIC_URL=http://…)
	}
	hostport := host
	if port != "" {
		hostport = net.JoinHostPort(host, port)
	}
	site := captchaSite{hostname: host, origin: scheme + "://" + hostport, parents: []string{pub.Scheme + "://" + pub.Host}}
	if onion := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(a.Cfg.Getenv("UPLANCEMAIL_ONION_HOST")), ".")); onionNameRe.MatchString(onion) {
		site.parents = append(site.parents, "http://"+onion) // the onion service is plain HTTP (internal/app/onion.go)
	}
	return site, ""
}

func validPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n > 0 && n < 65536
}

// captchaURL is the page the sign-up page frames ("" = inline or none).
func (h *handler) captchaURL() string {
	if h.captcha == nil || h.captchaSite.origin == "" {
		return ""
	}
	return h.captchaSite.origin + "/turnstile"
}

// registerCaptcha claims the captcha origin's host (and its certificate
// with native HTTPS and ACME) and tells the app's CSP what it may load:
// the captcha origin as a frame, or in development without one, Turnstile
// itself (the old inline mode).
func (h *handler) registerCaptcha() {
	switch {
	case h.captcha == nil:
	case h.captchaSite.hostname != "":
		h.api.HandleHost(h.captchaSite.hostname, http.HandlerFunc(h.captchaHost))
		h.api.SetCaptcha(h.captchaSite.origin, false)
		if n, ok := h.a.TLS.(tlsprov.ExtraNames); ok && h.a.ServesHTTPS() {
			name := h.captchaSite.hostname
			n.AddNames(func(context.Context) []string { return []string{name} })
		}
	case h.a.Cfg.IsDev():
		h.api.SetCaptcha("", true)
	}
}

// captchaHost serves the captcha origin.
func (h *handler) captchaHost(w http.ResponseWriter, r *http.Request) {
	hd := w.Header()
	hd.Del("Onion-Location")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Referrer-Policy", "no-referrer")
	if h.a.Cfg.CookieSecure {
		hd.Set("Strict-Transport-Security", "max-age=31536000")
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		captchaNotFound(w)
		return
	}
	p := r.URL.Path
	switch {
	case p == "/turnstile":
		b, err := fs.ReadFile(captchaFS, "captchaweb/turnstile.html")
		if err != nil {
			captchaNotFound(w)
			return
		}
		lang := "de"
		if r.URL.Query().Get("lang") == "en" {
			lang = "en"
		}
		theme := "dark"
		if r.URL.Query().Get("theme") == "light" {
			theme = "light"
		}
		page := strings.NewReplacer("__LANG__", lang, "__THEME__", theme,
			"__PARENT__", html.EscapeString(h.captchaSite.parentFor(r.URL.Query().Get("parent"))),
			"__SITEKEY__", html.EscapeString(h.cfg.turnstileSiteKey)).Replace(string(b))
		hd.Set("Content-Type", "text/html; charset=utf-8")
		// Framed by the mail app only: frame-ancestors, not X-Frame-Options.
		hd.Set("Content-Security-Policy", captchaPageCSP+strings.Join(h.captchaSite.parents, " "))
		hd.Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(page))
	case captchaStaticRe.MatchString(p):
		b, err := fs.ReadFile(captchaFS, "captchaweb"+p)
		if err != nil {
			captchaNotFound(w)
			return
		}
		ct := "text/css; charset=utf-8"
		if strings.HasSuffix(p, ".js") {
			ct = "text/javascript; charset=utf-8"
		}
		hd.Set("Content-Type", ct)
		hd.Set("Content-Security-Policy", captchaInertCSP)
		hd.Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(b)
	default:
		captchaNotFound(w)
	}
}

func captchaNotFound(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", captchaInertCSP)
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("Not found\n"))
}
