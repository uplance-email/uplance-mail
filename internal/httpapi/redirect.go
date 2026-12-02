package httpapi

import (
	"io/fs"
	"net/http"
	"path"
	"slices"
	"strings"
)

// webRedirect sends browser page loads on the former web hosts
// (config.WebRedirectFrom, e.g. mail.uplance.cloud and mail.casacloner.com
// after the move to uplance.email) permanently to the public URL, same path and query.
//
// Only what the single-page app would answer with index.html is moved: a
// GET or HEAD that no registered route claims (the mux falls through to
// "/") and that is not a real file of the build. Everything else keeps
// working on the old hosts as before: /api/ (the Stripe webhook, mail
// clients, an old tab still open), DAV, /.well-known/ (ACME, MTA-STS, WKD,
// autoconfig, the WebAuthn related origins, change-password, security.txt),
// /autodiscover, /mail/config-v1.1.xml, and the built assets (an open tab
// of the old origin still loads its chunks: a module script redirected to
// another origin would be refused).
func (s *Server) webRedirect(next http.Handler, from []string, target string) http.Handler {
	target = strings.TrimRight(target, "/")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !slices.Contains(from, hostOf(r)) || (r.Method != http.MethodGet && r.Method != http.MethodHead) || !s.isPage(r) {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		http.Redirect(w, r, target+r.URL.RequestURI(), http.StatusPermanentRedirect)
	})
}

// isPage reports whether r would be answered by the SPA's index.html.
func (s *Server) isPage(r *http.Request) bool {
	if r.URL.RawPath != "" || !strings.HasPrefix(r.URL.Path, "/") {
		return false // escaped paths: let the normal handlers decide
	}
	if strings.HasPrefix(r.URL.Path, "/.well-known/") {
		return false
	}
	// The way back for one sign-in, e.g. a passkey of the old host in a
	// browser without Related Origin Requests (internal/auth/passkey.go).
	if r.URL.Query().Get("legacy") == "1" {
		return false
	}
	if _, pattern := s.mux.Handler(r); pattern != "/" {
		return false
	}
	name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if name == "" || name == "index.html" {
		return true
	}
	if s.web != nil {
		if st, err := fs.Stat(s.web, name); err == nil && !st.IsDir() {
			return false // a file of the build (assets, icons, sw.js, manifest)
		}
	}
	// A missing file with an extension is a 404 either way; a client route
	// has none.
	return path.Ext(name) == ""
}
