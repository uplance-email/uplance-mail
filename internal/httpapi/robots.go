package httpapi

import (
	"html"
	"net/http"
	"strings"
)

// GET /robots.txt and GET /sitemap.xml for search engines. The sitemap lists
// the public pages; robots.txt allows them, keeps crawlers out of the app,
// the API, the administration, the sign-in pages and personal links
// (invites /r/, secure messages /s/, unsubscribe /u/, booking pages /book/)
// and names the sitemap.
// Absolute URLs use the configured public URL, never the request's Host
// header. Over Tor robots.txt disallows everything and there is no sitemap:
// the onion address is not meant to be indexed.

// sitemapPage is a public page of the sitemap. alternates ("de"/"en" ->
// path): the same pairs as the pages' own hreflang links (seo.go: the
// guides and the pricing page). Help and the legal pages show the visitor's
// language under either path and carry no such links, so they are listed
// without a pair.
type sitemapPage struct {
	path       string
	alternates map[string]string
}

// sitemapPages are the public pages in sitemap order.
var sitemapPages = func() []sitemapPage {
	ps := []sitemapPage{{path: "/"},
		{path: pricingAlternates["de"], alternates: pricingAlternates},
		{path: pricingAlternates["en"], alternates: pricingAlternates}}
	for _, p := range []string{
		"/hilfe", "/help",
		"/status",
		"/impressum", "/imprint",
		"/datenschutz", "/privacy",
		"/nutzungsbedingungen", "/terms",
		"/widerruf", "/withdrawal",
		"/transparenz", "/transparency",
		"/whitepaper",
	} {
		ps = append(ps, sitemapPage{path: p})
	}
	for _, p := range langPages {
		alt := map[string]string{"de": p.de, "en": p.en}
		ps = append(ps, sitemapPage{path: p.de, alternates: alt}, sitemapPage{path: p.en, alternates: alt})
	}
	return ps
}()

// robotsDisallow are the paths no crawler needs: the app, the API, the
// administration, sign-in and sign-up, and personal links.
var robotsDisallow = []string{
	"/api/", "/dav", "/admin", "/mail", "/settings", "/calendar", "/contacts", "/domains",
	"/notices", "/mitteilungen", "/help/requests/",
	"/login", "/signup", "/forgot", "/reset", "/setup", "/verify",
	"/r/", "/s/", "/u/", "/book/",
}

// siteOrigin is the canonical origin for robots.txt and the sitemap: the
// configured public URL.
func (s *Server) siteOrigin() string {
	if s.cfg != nil && s.cfg.PublicURL != "" {
		return strings.TrimRight(s.cfg.PublicURL, "/")
	}
	return "https://uplance.email"
}

func (s *Server) handleRobots(w http.ResponseWriter, r *http.Request) {
	var b strings.Builder
	b.WriteString("User-agent: *\n")
	if IsOnion(r) {
		b.WriteString("Disallow: /\n")
	} else {
		// Disallow first: crawlers that take the first matching rule
		// still keep out of /help/requests/ below the allowed /help.
		for _, p := range robotsDisallow {
			b.WriteString("Disallow: " + p + "\n")
		}
		for _, p := range sitemapPages {
			if p.path == "/" {
				b.WriteString("Allow: /$\n")
				continue
			}
			b.WriteString("Allow: " + p.path + "\n")
		}
		b.WriteString("\nSitemap: " + s.siteOrigin() + "/sitemap.xml\n")
	}
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "public, max-age=3600")
	h.Set("Vary", "Host")
	w.Write([]byte(b.String()))
}

func (s *Server) handleSitemap(w http.ResponseWriter, r *http.Request) {
	if IsOnion(r) {
		http.NotFound(w, r)
		return
	}
	origin := s.siteOrigin()
	loc := func(p string) string { return html.EscapeString(origin + p) }
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">` + "\n")
	for _, p := range sitemapPages {
		b.WriteString("<url><loc>" + loc(p.path) + "</loc>")
		if len(p.alternates) > 0 {
			// Same set as the pages' own <link rel="alternate"> (langLinks).
			for _, l := range []string{"de", "en"} {
				if href, ok := p.alternates[l]; ok {
					b.WriteString(`<xhtml:link rel="alternate" hreflang="` + l + `" href="` + loc(href) + `"/>`)
				}
			}
			if href, ok := p.alternates["de"]; ok {
				b.WriteString(`<xhtml:link rel="alternate" hreflang="x-default" href="` + loc(href) + `"/>`)
			}
		}
		b.WriteString("</url>\n")
	}
	b.WriteString("</urlset>\n")
	h := w.Header()
	h.Set("Content-Type", "application/xml; charset=utf-8")
	h.Set("Cache-Control", "public, max-age=3600")
	h.Set("Vary", "Host")
	w.Write([]byte(b.String()))
}
