package httpapi

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"testing/fstest"

	"uplancemail/internal/config"
)

func TestThemeColorForPreviewBots(t *testing.T) {
	cfg := config.ForTest(t.TempDir(), nil)
	s := New(Options{Config: cfg, WebFS: fstest.MapFS{"index.html": {Data: []byte("<head><!--social-meta--></head>")}}})
	for _, tc := range []struct{ ua, want string }{
		{"Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)", "#ededed"},
		{"Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)", "#ededed"},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile Safari", "#000000"},
		{"", "#000000"},
	} {
		body := do(s, "GET", "http://mail.uplance.cloud/", "", "User-Agent", tc.ua).Body.String()
		if want := `<meta name="theme-color" content="` + tc.want + `">`; !strings.Contains(body, want) {
			t.Errorf("UA %q: want %s in %s", tc.ua, want, body)
		}
	}
}

func TestSocialPreviewMeta(t *testing.T) {
	cfg := config.ForTest(t.TempDir(), nil)
	cfg.PublicURL = "https://uplance.email"
	index := "<!doctype html><head><!--social-meta--><script>" + themeScript + `</script></head><body><script type="module" src="/assets/app.js"></script>`
	s := New(Options{Config: cfg, WebFS: fstest.MapFS{"index.html": {Data: []byte(index)}}})

	for _, tc := range []struct{ host, path, origin, title, image string }{
		{"uplance.email", "/", "https://uplance.email", "Uplance Mail — Private email on your own domain", "/og.png?v=2"},
		{"UPLANCE.EMAIL:443", "/login", "https://uplance.email", "Sign in — Uplance Mail", "/og.png?v=2"},
		// The former web hosts only redirect page loads: previews name the public URL.
		{"mail.casacloner.com", "/signup", "https://uplance.email", "Create your free mailbox — Uplance Mail", "/og-signup.png?v=2"},
		{"mail.uplance.cloud", "/mail/inbox", "https://uplance.email", "Uplance Mail — Private email on your own domain", "/og.png?v=2"},
		{"evil.example", "/signup/", "https://uplance.email", "Create your free mailbox — Uplance Mail", "/og-signup.png?v=2"},
	} {
		rec := do(s, "GET", "http://"+tc.host+tc.path, "")
		body := rec.Body.String()
		for _, want := range []string{
			`<meta property="og:title" content="` + tc.title + `">`,
			`<meta name="twitter:title" content="` + tc.title + `">`,
			`<meta property="og:image" content="` + tc.origin + tc.image + `">`,
			`<meta name="twitter:image" content="` + tc.origin + tc.image + `">`,
			`<meta property="og:url" content="` + tc.origin + strings.TrimSuffix(tc.path, "/"),
			`<meta property="og:site_name" content="Uplance Mail">`,
			`<meta property="og:image:width" content="1200">`,
			`<meta name="twitter:card" content="summary_large_image">`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("GET %s%s: missing %s in\n%s", tc.host, tc.path, want, body)
			}
		}
		if strings.Contains(body, socialMarker) || rec.Header().Get("Content-Type") != "text/html; charset=utf-8" {
			t.Errorf("GET %s%s: marker left or wrong type %q", tc.host, tc.path, rec.Header().Get("Content-Type"))
		}

		// Every inline script of the served page is allowed by the CSP.
		csp := rec.Header().Get("Content-Security-Policy")
		for _, m := range inlineScriptRe.FindAllStringSubmatch(body, -1) {
			if m[1] == "" {
				continue
			}
			sum := sha256.Sum256([]byte(m[1]))
			if !strings.Contains(csp, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'") {
				t.Errorf("GET %s%s: inline script not in CSP: %s", tc.host, tc.path, csp)
			}
		}
	}

	if rec := do(s, "HEAD", "/signup", ""); rec.Code != 200 || rec.Body.Len() != 0 {
		t.Errorf("HEAD /signup: %d, %d bytes", rec.Code, rec.Body.Len())
	}
}

func TestMatchRoute(t *testing.T) {
	rs := spaRoutes{}
	for _, p := range []string{"/", "/login", "/admin/users/:id", "/mail/*", "/settings", "/settings/*", "/s/:id", "/docs/:lang?/intro"} {
		rs = append(rs, pathSegments(p))
	}
	for _, tc := range []struct {
		path string
		want bool
	}{
		{"/", true},
		{"", true},
		{"/login", true},
		{"/LOGIN", true},
		{"/login/", true},
		{"/login/x", false},
		{"/admin/users/42", true},
		{"/admin/users", false},
		{"/admin/users/42/x", false},
		{"/mail", true},
		{"/mail/inbox/abc", true},
		{"/mailbox", false},
		{"/settings/anything/deeper", true},
		{"/s", false},
		{"/s/abc", true},
		{"/docs/intro", true},
		{"/docs/de/intro", true},
		{"/docs/de/en/intro", false},
		{"/does-not-exist", false},
	} {
		if got := rs.match(tc.path); got != tc.want {
			t.Errorf("match(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestSPAUnknownPathIs404(t *testing.T) {
	cfg := config.ForTest(t.TempDir(), nil)
	index := "<!doctype html><head><!--social-meta--></head><body>app</body>"
	routes := `{"routes": ["/", "/login", "/mail/*", "/s/:id"]}`
	s := New(Options{Config: cfg, WebFS: fstest.MapFS{
		"index.html":    {Data: []byte(index)},
		spaRoutesFile:   {Data: []byte(routes)},
		"assets/app.js": {Data: []byte("x")},
	}})
	for _, tc := range []struct {
		path  string
		code  int
		shell bool
	}{
		{"/", 200, true},
		{"/index.html", 200, true},
		{"/login", 200, true},
		{"/mail/inbox/1", 200, true},
		{"/s/abc", 200, true},
		{"/does-not-exist", 404, true},
		{"/s", 404, true},
		{"/assets/app.js", 200, false},
		{"/assets/missing.js", 404, false},
		{"/" + spaRoutesFile, 404, false},
	} {
		rec := do(s, "GET", "http://uplance.email"+tc.path, "")
		if rec.Code != tc.code || strings.Contains(rec.Body.String(), "<body>app</body>") != tc.shell {
			t.Errorf("GET %s: %d %q, want %d shell=%v", tc.path, rec.Code, rec.Body.String(), tc.code, tc.shell)
		}
	}
	// Without a manifest (an older build) every path is a page.
	s = New(Options{Config: cfg, WebFS: fstest.MapFS{"index.html": {Data: []byte(index)}}})
	if rec := do(s, "GET", "http://uplance.email/does-not-exist", ""); rec.Code != 200 {
		t.Errorf("no manifest: GET /does-not-exist = %d, want 200", rec.Code)
	}
}

// The guides name their language in the path: the served page carries that
// language, its own title and description, the canonical URL and hreflang.
func TestLanguagePagesHead(t *testing.T) {
	cfg := config.ForTest(t.TempDir(), nil)
	cfg.PublicURL = "https://uplance.email"
	index := `<!doctype html><html lang="en" data-theme="dark"><head><meta name="description" content="Webmail."><title>Uplance Mail</title><!--social-meta--><script>` +
		themeScript + `</script></head><body></body></html>`
	s := New(Options{Config: cfg, WebFS: fstest.MapFS{"index.html": {Data: []byte(index)}}})

	rec := do(s, "GET", "http://uplance.email/vergleich/proton/", "")
	body := rec.Body.String()
	for _, want := range []string{
		`<html lang="de" data-theme="dark">`,
		`<title>Proton Mail Alternative mit kostenloser eigener Domain · Uplance Mail</title>`,
		`<meta name="description" content="Uplance Mail und Proton Mail im Vergleich:`,
		`<link rel="canonical" href="https://uplance.email/vergleich/proton">`,
		`<link rel="alternate" hreflang="de" href="https://uplance.email/vergleich/proton">`,
		`<link rel="alternate" hreflang="en" href="https://uplance.email/compare/proton">`,
		`<link rel="alternate" hreflang="x-default" href="https://uplance.email/vergleich/proton">`,
		`<meta property="og:locale" content="de_DE">`,
		`<meta property="og:title" content="Proton Mail Alternative`,
		`<meta property="og:url" content="https://uplance.email/vergleich/proton">`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s in\n%s", want, body)
		}
	}
	if strings.Count(body, "<title>") != 1 || strings.Count(body, `name="description"`) != 1 {
		t.Errorf("title or description duplicated:\n%s", body)
	}
	// The theme script is unchanged, so its CSP hash still matches.
	sum := sha256.Sum256([]byte(themeScript))
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), base64.StdEncoding.EncodeToString(sum[:])) || !strings.Contains(body, themeScript) {
		t.Error("inline script changed or not allowed")
	}

	body = do(s, "GET", "http://uplance.email/own-domain", "").Body.String()
	for _, want := range []string{
		`<html lang="en"`, `<title>Free email with your own domain · Uplance Mail</title>`,
		`<link rel="canonical" href="https://uplance.email/own-domain">`,
		`<link rel="alternate" hreflang="de" href="https://uplance.email/eigene-domain">`,
		`<meta property="og:locale" content="en_US">`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s in\n%s", want, body)
		}
	}

	// The preview image's description follows the page's language.
	if body := do(s, "GET", "http://uplance.email/umzug", "").Body.String(); !strings.Contains(body, `<meta property="og:image:alt" content="`+deImageAlt+`">`) {
		t.Errorf("/umzug: German og:image:alt missing in\n%s", body)
	}
	if !strings.Contains(body, `<meta property="og:image:alt" content="`+defaultMeta.alt+`">`) {
		t.Errorf("/own-domain: English og:image:alt missing in\n%s", body)
	}

	// An article carries Article and BreadcrumbList data as JSON-LD, the
	// guides index a BreadcrumbList; the other guides carry none.
	body = do(s, "GET", "http://uplance.email/guides/quantum-safe-email", "").Body.String()
	for _, want := range []string{
		`<script type="application/ld+json">{"@context":"https://schema.org","@graph":[{"@type":"BreadcrumbList"`,
		`{"@type":"ListItem","item":"https://uplance.email/guides","name":"Guides","position":2}`,
		`"@type":"Article"`, `"headline":"Is your email safe from quantum computers?"`, `"inLanguage":"en"`,
		`"datePublished":"2026-12-`, `"mainEntityOfPage":"https://uplance.email/guides/quantum-safe-email"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("article: missing %s in\n%s", want, body)
		}
	}
	if body := do(s, "GET", "http://uplance.email/ratgeber", "").Body.String(); !strings.Contains(body, `"name":"Ratgeber"`) || strings.Contains(body, `"Article"`) {
		t.Errorf("/ratgeber: want a German BreadcrumbList and no Article in\n%s", body)
	}
	if body := do(s, "GET", "http://uplance.email/umzug", "").Body.String(); strings.Contains(body, "ld+json") {
		t.Errorf("/umzug: unexpected JSON-LD in\n%s", body)
	}

	// The pricing page's words follow the visitor's language under both
	// paths: it keeps the app's head, but each path is canonical with the
	// other as its alternate.
	for _, p := range []string{"/preise", "/pricing"} {
		body = do(s, "GET", "http://evil.example"+p, "").Body.String()
		for _, want := range []string{
			"<title>Uplance Mail</title>", `<html lang="en"`,
			`<link rel="canonical" href="https://uplance.email` + p + `">`,
			`<link rel="alternate" hreflang="de" href="https://uplance.email/preise">`,
			`<link rel="alternate" hreflang="en" href="https://uplance.email/pricing">`,
			`<link rel="alternate" hreflang="x-default" href="https://uplance.email/preise">`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: missing %s in\n%s", p, want, body)
			}
		}
		if strings.Contains(body, "og:locale") {
			t.Errorf("%s: og:locale on a page without a language of its own", p)
		}
	}

	// Every other page keeps the app's head and gets no canonical link.
	body = do(s, "GET", "http://uplance.email/datenschutz", "").Body.String()
	if !strings.Contains(body, "<title>Uplance Mail</title>") || strings.Contains(body, `rel="canonical"`) || !strings.Contains(body, `<html lang="en"`) {
		t.Errorf("/datenschutz head changed:\n%s", body)
	}
}
