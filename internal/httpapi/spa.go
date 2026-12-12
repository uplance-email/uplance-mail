package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"path"
	"regexp"
	"strings"
)

// turnstileOrigin serves the Cloudflare Turnstile captcha used on /signup;
// in the app's CSP only in development's inline mode (SetCaptcha).
const turnstileOrigin = "https://challenges.cloudflare.com"

var inlineScriptRe = regexp.MustCompile(`(?is)<script(?:\s[^>]*)?>(.*?)</script>`)

// appCSP is the Content-Security-Policy of the web app's own pages.
//
// Scripts: only our own files, plus the inline scripts that are literally in
// the built index.html (the theme bootstrap), allowed by hash. With -web-dir
// (development, files change under us) inline scripts are allowed wholesale.
// Styles allow inline because React sets style attributes and mail HTML
// carries inline styles. Images/media come only from us (remote images in
// messages go through /api/proxy/image); message HTML
// itself must be rendered in a sandboxed iframe (srcdoc inherits this
// policy, and the sandbox keeps scripts off regardless).
func (s *Server) appCSP() string {
	script := "script-src 'self'"
	if s.cfg != nil && s.cfg.WebDir != "" {
		script += " 'unsafe-inline'"
	} else if s.web != nil {
		if index, err := fs.ReadFile(s.web, "index.html"); err == nil {
			for _, m := range inlineScriptRe.FindAllSubmatch(index, -1) {
				if len(m[1]) == 0 {
					continue // <script src=...>
				}
				sum := sha256.Sum256(m[1])
				script += " 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
			}
		}
	}
	// wasm-unsafe-eval: the browser derives keys with Argon2id in WebAssembly
	// (docs/E2EE.md, stage B); it allows compiling WASM, not eval().
	script += " 'wasm-unsafe-eval'"
	// The sign-up captcha runs on an origin of its own, which the app only
	// frames (internal/accounts/captcha.go). Only development without one
	// loads Turnstile's script into the app itself.
	s.routesMu.Lock()
	frame := "frame-src 'self' blob:"
	if s.captchaFrame != "" {
		frame += " " + s.captchaFrame
	}
	if s.captchaInline {
		script += " " + turnstileOrigin
		frame += " " + turnstileOrigin
	}
	s.routesMu.Unlock()
	return strings.Join([]string{
		"default-src 'self'",
		script,
		// Workers come only from our own files (Vite's worker chunks); the
		// Trusted Types default policy refuses blob: script URLs as well.
		"worker-src 'self'",
		"style-src 'self' 'unsafe-inline'",
		// Remote images only through the image proxy (/api/proxy/image), so
		// senders never see the reader's IP address (stage D).
		"img-src 'self' data: blob:",
		"media-src 'self' data: blob:",
		"font-src 'self' data:",
		"connect-src 'self'",
		frame,
		"object-src 'none'",
		"base-uri 'self'",
		"form-action 'self'",
		"frame-ancestors 'none'",
		// Trusted Types: HTML and script URLs reach the DOM's injection
		// sinks (innerHTML, srcdoc, DOMParser, script src, workers) only
		// through these named policies, each owned by one module of the web
		// app (web/src/lib/tt.ts lists them). A plain string is refused, so
		// code that skips the sanitizer cannot write HTML into the app's
		// document. (A flaw inside the sanitizer is what script-src is for:
		// no inline scripts or event handlers run.)
		"require-trusted-types-for 'script'",
		"trusted-types " + strings.Join(TrustedTypesPolicies, " "),
		// What the browser refuses is reported, shape only (cspreport.go).
		"report-uri /api/csp-report",
	}, "; ")
}

// TrustedTypesPolicies are the policy names the web app creates (web/src/lib/tt.ts);
// TestTrustedTypesPoliciesMatchWebApp keeps the two in step.
var TrustedTypesPolicies = []string{
	"uplance-quote", "uplance-parse", "uplance-frame", "uplance-static", "uplance-script", "default", "dompurify",
}

const placeholderPage = `<!doctype html>
<meta charset="utf-8">
<title>Uplance Mail</title>
<body style="font:16px/1.5 system-ui;max-width:40rem;margin:4rem auto;padding:0 1rem">
<h1>Uplance Mail</h1>
<p>The server is running, but no web UI build is embedded in this binary.</p>
<p>Development: run <code>npm run dev</code> in <code>web/</code> (it proxies <code>/api</code> to this server),
or run <code>npm run build</code> there and rebuild the server to embed the UI.</p>
`

// spaRoutesFile is the client's route table, written into the build by
// web/scripts/routes.ts from the route modules themselves (App.tsx and the
// features' routes.tsx): {"routes": ["/", "/admin/users/:id", "/mail/*", ...]}.
const spaRoutesFile = "spa-routes.json"

// spaRoutes are the client's route patterns, each split into segments.
type spaRoutes [][]string

// loadSPARoutes reads spaRoutesFile from the build; ok is false when the
// build has none (an older build, tests), and then every path is a page.
func loadSPARoutes(fsys fs.FS) (rs spaRoutes, ok bool) {
	data, err := fs.ReadFile(fsys, spaRoutesFile)
	if err != nil {
		return nil, false
	}
	var m struct{ Routes []string }
	if json.Unmarshal(data, &m) != nil || len(m.Routes) == 0 {
		return nil, false
	}
	for _, p := range m.Routes {
		rs = append(rs, pathSegments(p))
	}
	return rs, true
}

func pathSegments(p string) []string {
	var segs []string
	for _, seg := range strings.Split(p, "/") {
		if seg != "" {
			segs = append(segs, seg)
		}
	}
	return segs
}

// match reports whether a client route matches the URL path p.
func (rs spaRoutes) match(p string) bool {
	segs := pathSegments(p)
	for _, pattern := range rs {
		if matchRoute(pattern, segs) {
			return true
		}
	}
	return false
}

// matchRoute matches path segments against a pattern the way react-router
// does: a static segment case-insensitively, ":name" any one segment, a
// trailing "?" makes a segment optional, and a final "*" takes the rest
// (none included).
func matchRoute(pattern, segs []string) bool {
	if len(pattern) == 0 {
		return len(segs) == 0
	}
	pat, rest := pattern[0], pattern[1:]
	if pat == "*" {
		return true
	}
	if base, optional := strings.CutSuffix(pat, "?"); optional {
		if matchRoute(rest, segs) {
			return true
		}
		pat = base
	}
	if len(segs) == 0 {
		return false
	}
	if !strings.HasPrefix(pat, ":") && !strings.EqualFold(pat, segs[0]) {
		return false
	}
	return matchRoute(rest, segs[1:])
}

// spaHandler serves the built single-page app: real files as they are, and
// index.html for every other path so client-side routes survive a reload.
// A path no client route matches gets index.html too (the app renders its
// not-found page) but with status 404, so crawlers do not index it.
func (s *Server) spaHandler() http.Handler {
	hasIndex := false
	if s.web != nil {
		if st, err := fs.Stat(s.web, "index.html"); err == nil && !st.IsDir() {
			hasIndex = true
		}
	}
	if !hasIndex {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			if r.URL.Path != "/" {
				w.WriteHeader(http.StatusNotFound)
			}
			w.Write([]byte(placeholderPage))
		})
	}
	// Not in Go's built-in table, and the OS's may lack it.
	mime.AddExtensionType(".webmanifest", "application/manifest+json")
	files := http.FileServerFS(s.web)
	routes, haveRoutes := loadSPARoutes(s.web)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name != "" && name != "index.html" {
			// The route manifest is for the server, not a page asset.
			if st, err := fs.Stat(s.web, name); err == nil && !st.IsDir() && name != spaRoutesFile {
				// Vite emits content-hashed names under assets/: cache forever.
				if strings.HasPrefix(name, "assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				files.ServeHTTP(w, r)
				return
			}
			// A missing file with an extension is a real 404 (broken asset
			// link), not a client-side route.
			if path.Ext(name) != "" {
				http.NotFound(w, r)
				return
			}
		}
		index, err := fs.ReadFile(s.web, "index.html")
		if err != nil {
			http.Error(w, "web UI unavailable", http.StatusInternalServerError)
			return
		}
		body := bytes.Replace(pageHead(index, metaFor(r)), []byte(socialMarker), []byte(s.socialMeta(r)), 1)
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Cache-Control", "no-cache")
		h.Set("Vary", "Host")
		if haveRoutes && name != "index.html" && !routes.match(name) {
			w.WriteHeader(http.StatusNotFound)
		}
		if r.Method == http.MethodHead {
			return
		}
		w.Write(body)
	})
}

// socialMarker in index.html is replaced, per request, with the Open Graph
// and Twitter card tags of the route, for link previews in Discord, Slack,
// iMessage, X and WhatsApp (their crawlers do not run the app's JavaScript).
// The injected tags never contain an executable <script>, so the CSP
// hashes computed from the file as built stay valid (the guides' articles
// get a JSON-LD data block, which browsers never run: seo.go ldJSON).
const socialMarker = "<!--social-meta-->"

// publicHosts are the names the web UI is served under in production; a
// request for one of them gets preview URLs on that same host. The former
// web hosts (mail.uplance.cloud, mail.casacloner.com) only redirect page
// loads now, so they get the public URL like any other host.
var publicHosts = map[string]bool{"uplance.email": true}

type pageMeta struct {
	title, description, image, alt string
	// lang and alternates: only pages whose path names their language
	// (seo.go langPages): their <html lang>, title, description, canonical
	// URL and hreflang links ("de"/"en" -> path).
	lang       string
	alternates map[string]string
	// ld: the guides index and its articles: their structured data (seo.go ldJSON).
	ld *ldPage
}

var defaultMeta = pageMeta{
	title:       "Uplance Mail — Private email on your own domain",
	description: "Webmail, custom domains and an admin panel. No ads, no tracking.",
	image:       "/og.png?v=2", // ?v: link previews cache the image by URL; bump it with a new image
	alt:         "Uplance Mail: private email on your own domain. Webmail, custom domains, no ads, no tracking.",
}

// routeMeta overrides the preview of a few routes; every other path gets
// defaultMeta.
var routeMeta = map[string]pageMeta{
	"/signup": {
		title:       "Create your free mailbox — Uplance Mail",
		description: "Get your free @uplance.email address, with @uplance.cloud included, in a minute. Private webmail with no ads and no tracking.",
		image:       "/og-signup.png?v=2",
		alt:         "Uplance Mail: get your free @uplance.email address.",
	},
	"/login": {
		title:       "Sign in — Uplance Mail",
		description: defaultMeta.description,
		image:       defaultMeta.image,
		alt:         defaultMeta.alt,
	},
}

// publicOrigin is the absolute origin used in preview tags: the request's
// own host when it is one of ours, else the configured public URL.
func (s *Server) publicOrigin(r *http.Request) string {
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if publicHosts[host] {
		return "https://" + host
	}
	if s.cfg != nil && s.cfg.PublicURL != "" {
		return strings.TrimRight(s.cfg.PublicURL, "/")
	}
	return "https://uplance.email"
}

var previewBots = []string{"discordbot", "slackbot", "twitterbot", "facebookexternalhit", "whatsapp",
	"telegrambot", "linkedinbot", "applebot", "redditbot", "embedly", "skypeuripreview", "mastodon"}

// previewBot reports whether ua is a link-preview crawler.
func previewBot(ua string) bool {
	ua = strings.ToLower(ua)
	for _, b := range previewBots {
		if strings.Contains(ua, b) {
			return true
		}
	}
	return false
}

// metaFor is the meta of the request's route, else defaultMeta.
func metaFor(r *http.Request) pageMeta {
	if m, ok := routeMeta[path.Clean("/"+r.URL.Path)]; ok {
		return m
	}
	return defaultMeta
}

// socialMeta renders the preview tags for the request's route, and the
// canonical and hreflang links of a page that names its language.
func (s *Server) socialMeta(r *http.Request) string {
	p := path.Clean("/" + r.URL.Path)
	m := metaFor(r)
	origin := s.publicOrigin(r)
	var b strings.Builder
	langLinks(&b, origin, p, m)
	ldJSON(&b, origin, p, m)
	tag := func(attr, name, content string) {
		b.WriteString(`<meta ` + attr + `="` + name + `" content="` + html.EscapeString(content) + "\">\n")
	}
	// Link-preview crawlers use theme-color as the embed's accent bar;
	// browsers tint their toolbar with it, which must stay black.
	themeColor := "#000000"
	if previewBot(r.UserAgent()) {
		themeColor = "#ededed"
	}
	tag("name", "theme-color", themeColor)
	tag("property", "og:type", "website")
	tag("property", "og:site_name", "Uplance Mail")
	tag("property", "og:title", m.title)
	tag("property", "og:description", m.description)
	tag("property", "og:url", origin+p)
	tag("property", "og:image", origin+m.image)
	tag("property", "og:image:type", "image/png")
	tag("property", "og:image:width", "1200")
	tag("property", "og:image:height", "630")
	tag("property", "og:image:alt", m.alt)
	tag("name", "twitter:card", "summary_large_image")
	tag("name", "twitter:title", m.title)
	tag("name", "twitter:description", m.description)
	tag("name", "twitter:image", origin+m.image)
	tag("name", "twitter:image:alt", m.alt)
	return b.String()
}
