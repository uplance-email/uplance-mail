package httpapi

import (
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"uplancemail/internal/config"
)

func robotsServer(t *testing.T) *Server {
	t.Helper()
	cfg := config.ForTest(t.TempDir(), nil)
	cfg.PublicURL = "https://uplance.email/"
	return New(Options{Config: cfg, WebFS: fstest.MapFS{"index.html": {Data: []byte("<head><!--social-meta--></head>")}}})
}

func TestRobotsTxt(t *testing.T) {
	s := robotsServer(t)
	// The sitemap URL comes from the public URL, never from the Host header.
	rec := do(s, "GET", "http://evil.example/robots.txt", "")
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("GET /robots.txt: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	for _, want := range []string{
		"User-agent: *\n",
		"Allow: /$\n", "Allow: /preise\n", "Allow: /pricing\n", "Allow: /vergleich/proton\n", "Allow: /compare/gmail\n",
		"Allow: /own-domain\n", "Allow: /ratgeber/quantensichere-mail\n", "Allow: /guides/leaving-gmail\n", "Allow: /hilfe\n", "Allow: /status\n", "Allow: /datenschutz\n", "Allow: /terms\n",
		"Disallow: /api/\n", "Disallow: /admin\n", "Disallow: /mail\n", "Disallow: /settings\n", "Disallow: /login\n",
		"Disallow: /signup\n", "Disallow: /r/\n", "Disallow: /s/\n", "Disallow: /help/requests/\n",
		"Sitemap: https://uplance.email/sitemap.xml\n",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("robots.txt lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "evil.example") || strings.Contains(body, "Disallow: /\n") {
		t.Errorf("robots.txt names the request's host or disallows everything:\n%s", body)
	}
	// Disallow before Allow, for crawlers that take the first matching rule.
	if strings.Index(body, "Disallow: /help/requests/") > strings.Index(body, "Allow: /help\n") {
		t.Errorf("Disallow after Allow:\n%s", body)
	}
}

func TestRobotsTxtOnion(t *testing.T) {
	s := robotsServer(t)
	for _, req := range []*http.Request{
		httptest.NewRequest("GET", "http://uplance.email/robots.txt", nil),
		httptest.NewRequest("GET", "http://abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefab.onion/robots.txt", nil),
	} {
		if !strings.HasSuffix(req.Host, ".onion") {
			req = req.WithContext(WithOnion(req.Context()))
		}
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if body := rec.Body.String(); rec.Code != http.StatusOK || body != "User-agent: *\nDisallow: /\n" {
			t.Errorf("onion robots.txt (%s): %d %q", req.Host, rec.Code, body)
		}
		smReq := httptest.NewRequest("GET", "http://"+req.Host+"/sitemap.xml", nil).WithContext(req.Context())
		rec = httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, smReq)
		if rec.Code != http.StatusNotFound {
			t.Errorf("onion sitemap.xml (%s): %d", req.Host, rec.Code)
		}
	}
}

func TestSitemap(t *testing.T) {
	s := robotsServer(t)
	rec := do(s, "GET", "http://evil.example/sitemap.xml", "")
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/xml") {
		t.Fatalf("GET /sitemap.xml: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	var doc struct {
		URLs []struct {
			Loc   string `xml:"loc"`
			Links []struct {
				Rel      string `xml:"rel,attr"`
				Hreflang string `xml:"hreflang,attr"`
				Href     string `xml:"href,attr"`
			} `xml:"http://www.w3.org/1999/xhtml link"`
		} `xml:"url"`
	}
	if err := xml.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("sitemap is not XML: %v\n%s", err, rec.Body.String())
	}
	got := map[string]map[string]string{}
	for _, u := range doc.URLs {
		if !strings.HasPrefix(u.Loc, "https://uplance.email/") {
			t.Errorf("loc %q not on the public URL", u.Loc)
		}
		if _, dup := got[u.Loc]; dup {
			t.Errorf("loc %q twice", u.Loc)
		}
		alt := map[string]string{}
		for _, l := range u.Links {
			if l.Rel != "alternate" {
				t.Errorf("%s: link rel %q", u.Loc, l.Rel)
			}
			alt[l.Hreflang] = l.Href
		}
		got[u.Loc] = alt
	}
	const o = "https://uplance.email"
	for _, p := range []string{"/", "/preise", "/pricing", "/hilfe", "/help", "/status", "/impressum", "/imprint",
		"/datenschutz", "/privacy", "/nutzungsbedingungen", "/terms", "/widerruf", "/withdrawal", "/transparenz",
		"/transparency", "/whitepaper", "/vergleich", "/compare", "/umzug", "/move", "/eigene-domain", "/own-domain",
		"/ratgeber", "/guides"} {
		if _, ok := got[o+p]; !ok {
			t.Errorf("sitemap lacks %s", p)
		}
	}
	for _, pair := range [][2]string{{"/preise", "/pricing"}, {"/vergleich/proton", "/compare/proton"},
		{"/vergleich/tuta", "/compare/tuta"}, {"/vergleich/posteo", "/compare/posteo"}, {"/vergleich/gmail", "/compare/gmail"},
		{"/ratgeber", "/guides"},
		{"/ratgeber/verschluesselte-mail-eigene-domain", "/guides/encrypted-email-own-domain"},
		{"/ratgeber/wechsel-von-gmail", "/guides/leaving-gmail"},
		{"/ratgeber/team-postfach-ohne-nutzergebuehr", "/guides/team-email-no-per-user-fees"},
		{"/ratgeber/quantensichere-mail", "/guides/quantum-safe-email"}} {
		de, en := o+pair[0], o+pair[1]
		want := map[string]string{"de": de, "en": en, "x-default": de}
		for _, loc := range []string{de, en} {
			alt, ok := got[loc]
			if !ok {
				t.Errorf("sitemap lacks %s", loc)
				continue
			}
			for k, v := range want {
				if alt[k] != v {
					t.Errorf("%s: hreflang %s = %q, want %q", loc, k, alt[k], v)
				}
			}
		}
	}
	// Pages without hreflang links of their own get no pair here either.
	if alt := got[o+"/privacy"]; len(alt) != 0 {
		t.Errorf("/privacy has hreflang links %v", alt)
	}
	for loc := range got {
		for _, bad := range []string{"/r/", "/admin", "/api/", "/settings", "/mail"} {
			if strings.HasPrefix(loc, o+bad) {
				t.Errorf("sitemap lists %s", loc)
			}
		}
	}
}
