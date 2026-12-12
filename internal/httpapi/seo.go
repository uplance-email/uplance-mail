package httpapi

import (
	"encoding/json"
	"html"
	"regexp"
	"strings"
)

// The public guides (web/src/features/guides): pages whose path names their
// language, /vergleich in German and /compare in English. Unlike the rest of
// the app, whose words follow the visitor's language setting, these show the
// language of the URL, so each has a real title, description, canonical URL
// and hreflang alternates. spaHandler writes them into index.html for every
// request (search engines index the first HTML; link previews read it too).
//
// The titles and descriptions repeat the pages' meta.* words in
// web/src/features/guides/i18n.ts (the title the page sets itself once it
// runs); change both together.
type langPage struct {
	de, en          string // the paths (paths.ts GUIDE_PATHS)
	deTitle, deDesc string
	enTitle, enDesc string
	// article: a long-form article under the guides index (/ratgeber,
	// /guides), published on this date (YYYY-MM-DD). It gets Article and
	// BreadcrumbList structured data (ldJSON); the index gets a
	// BreadcrumbList.
	article string
	index   bool
}

var langPages = []langPage{
	{de: "/vergleich", en: "/compare",
		deTitle: "E-Mail-Anbieter im Vergleich: Uplance Mail, Proton, Tuta, Posteo, Gmail",
		deDesc:  "Preise, Speicher, eigene Domain, Verschlüsselung und Mail-Apps im fairen Vergleich, mit Quellen. Stand: Dezember 2026.",
		enTitle: "Email providers compared: Uplance Mail, Proton, Tuta, Posteo, Gmail",
		enDesc:  "Prices, storage, custom domains, encryption and mail apps in a fair comparison, with sources. As of December 2026."},
	{de: "/vergleich/proton", en: "/compare/proton",
		deTitle: "Proton Mail Alternative mit kostenloser eigener Domain · Uplance Mail",
		deDesc:  "Uplance Mail und Proton Mail im Vergleich: Preise, Speicher, eigene Domain, IMAP ohne Bridge und Verschlüsselung. Stand: Dezember 2026.",
		enTitle: "Proton Mail alternative with a free custom domain · Uplance Mail",
		enDesc:  "Uplance Mail and Proton Mail compared: prices, storage, custom domains, IMAP without Bridge and encryption. As of December 2026."},
	{de: "/vergleich/tuta", en: "/compare/tuta",
		deTitle: "Tuta Alternative mit IMAP und eigener Domain · Uplance Mail",
		deDesc:  "Uplance Mail und Tuta im Vergleich: Preise, Speicher, eigene Domain, Mail-Apps per IMAP und Verschlüsselung. Stand: Dezember 2026.",
		enTitle: "Tuta alternative with IMAP and a custom domain · Uplance Mail",
		enDesc:  "Uplance Mail and Tuta compared: prices, storage, custom domains, mail apps over IMAP and encryption. As of December 2026."},
	{de: "/vergleich/posteo", en: "/compare/posteo",
		deTitle: "Posteo Alternative mit eigener Domain · Uplance Mail",
		deDesc:  "Uplance Mail und Posteo im Vergleich: Preise, Speicher, eigene Domain, Verschlüsselung und Bezahlung. Stand: Dezember 2026.",
		enTitle: "Posteo alternative with a custom domain · Uplance Mail",
		enDesc:  "Uplance Mail and Posteo compared: prices, storage, custom domains, encryption and payment. As of December 2026."},
	{de: "/vergleich/gmail", en: "/compare/gmail",
		deTitle: "Gmail Alternative mit eigener Domain, kostenlos · Uplance Mail",
		deDesc:  "Uplance Mail und Gmail im Vergleich: eigene Domain ohne Workspace-Abo, Speicher, Werbung, Verschlüsselung und Serverstandort. Stand: Dezember 2026.",
		enTitle: "Gmail alternative with a free custom domain · Uplance Mail",
		enDesc:  "Uplance Mail and Gmail compared: a custom domain without a Workspace subscription, storage, ads, encryption and server location. As of December 2026."},
	{de: "/umzug", en: "/move",
		deTitle: "E-Mail-Umzug von Gmail, Outlook oder jedem IMAP-Anbieter · Uplance Mail",
		deDesc:  "Schritt für Schritt zu Uplance Mail: Mails per IMAP kopieren, Weiterleitung beim alten Anbieter einrichten und die eigene Domain umziehen.",
		enTitle: "Move your email from Gmail, Outlook or any IMAP provider · Uplance Mail",
		enDesc:  "Step by step to Uplance Mail: copy your mail over IMAP, set up forwarding at your old provider and move your own domain."},
	{de: "/eigene-domain", en: "/own-domain",
		deTitle: "Kostenlose E-Mail mit eigener Domain · Uplance Mail",
		deDesc:  "E-Mail-Adressen auf deiner eigenen Domain, kostenlos in jedem Plan: mit DKIM, SPF, DMARC, MTA-STS und DANE, verschlüsselt mit deinem eigenen Schlüssel.",
		enTitle: "Free email with your own domain · Uplance Mail",
		enDesc:  "Email addresses on your own domain, free on every plan: with DKIM, SPF, DMARC, MTA-STS and DANE, encrypted with your own key."},
	{de: "/ratgeber", en: "/guides", index: true,
		deTitle: "E-Mail-Ratgeber · Uplance Mail",
		deDesc:  "Ausführliche Ratgeber zu verschlüsselter Mail mit eigener Domain, dem Wechsel von Gmail, Team-Postfächern ohne Gebühr pro Nutzer und Quantencomputern.",
		enTitle: "Email guides · Uplance Mail",
		enDesc:  "In-depth guides on encrypted email with your own domain, leaving Gmail, team email without per-user fees and quantum computers."},
	{de: "/ratgeber/verschluesselte-mail-eigene-domain", en: "/guides/encrypted-email-own-domain", article: "2026-12-12",
		deTitle: "Verschlüsselte Mail mit eigener Domain: wie es funktioniert · Uplance Mail",
		deDesc:  "Was Verschlüsselung bei E-Mail wirklich schützt, welche DNS-Einträge deine Domain braucht (MX, SPF, DKIM, DMARC) und wie du sie Schritt für Schritt einrichtest.",
		enTitle: "Encrypted email with your own domain: how it works · Uplance Mail",
		enDesc:  "What encryption really protects in email, which DNS records your domain needs (MX, SPF, DKIM, DMARC) and how to set it up step by step."},
	{de: "/ratgeber/wechsel-von-gmail", en: "/guides/leaving-gmail", article: "2026-12-12",
		deTitle: "Weg von Gmail: Umzug Schritt für Schritt · Uplance Mail",
		deDesc:  "Gmail verlassen, ohne Mails zu verlieren: Daten sichern, Mails per IMAP kopieren, Weiterleitung einrichten, Kontakte und Kalender mitnehmen, Adresse umstellen.",
		enTitle: "Leaving Gmail: a step-by-step move · Uplance Mail",
		enDesc:  "Leave Gmail without losing mail: back up your data, copy mail over IMAP, set up forwarding, bring contacts and calendars, and switch your address."},
	{de: "/ratgeber/team-postfach-ohne-nutzergebuehr", en: "/guides/team-email-no-per-user-fees", article: "2026-12-12",
		deTitle: "E-Mail für kleine Teams ohne Gebühr pro Nutzer · Uplance Mail",
		deDesc:  "Wie sich Preise pro Nutzer bei Google Workspace, Microsoft 365, Proton und Tuta summieren, und wie Postfächer, Aliasse und gemeinsame Adressen ohne Nutzergebühr gehen. Stand: Dezember 2026.",
		enTitle: "Email for small teams without per-user fees · Uplance Mail",
		enDesc:  "How per-user pricing at Google Workspace, Microsoft 365, Proton and Tuta adds up, and how mailboxes, aliases and shared addresses work without per-user fees. As of December 2026."},
	{de: "/ratgeber/quantensichere-mail", en: "/guides/quantum-safe-email", article: "2026-12-12",
		deTitle: "Ist deine E-Mail sicher vor Quantencomputern? · Uplance Mail",
		deDesc:  "Harvest now, decrypt later: was Quantencomputer für E-Mail bedeuten, was bei Uplance Mail schon post-quanten-sicher ist, was noch nicht, und was du heute tun kannst.",
		enTitle: "Is your email safe from quantum computers? · Uplance Mail",
		enDesc:  "Harvest now, decrypt later: what quantum computers mean for email, what is already post-quantum at Uplance Mail, what is not yet, and what you can do today."},
}

// deImageAlt is the preview image's description on German pages.
const deImageAlt = "Uplance Mail: private E-Mail auf deiner eigenen Domain. Webmail, eigene Domains, keine Werbung, kein Tracking."

// pricingAlternates are /preise and /pricing: one page whose words follow
// the visitor's language under either path (no lang, so the head keeps the
// app's title), but each path is its own canonical URL with the other as
// its hreflang alternate.
var pricingAlternates = map[string]string{"de": "/preise", "en": "/pricing"}

func init() {
	for _, p := range pricingAlternates {
		routeMeta[p] = pageMeta{title: defaultMeta.title, description: defaultMeta.description, image: defaultMeta.image, alt: defaultMeta.alt, alternates: pricingAlternates}
	}
	for _, p := range langPages {
		alt := map[string]string{"de": p.de, "en": p.en}
		routeMeta[p.de] = pageMeta{title: p.deTitle, description: p.deDesc, image: defaultMeta.image, alt: deImageAlt, lang: "de", alternates: alt,
			ld: ldFor(p, "de")}
		routeMeta[p.en] = pageMeta{title: p.enTitle, description: p.enDesc, image: defaultMeta.image, alt: defaultMeta.alt, lang: "en", alternates: alt,
			ld: ldFor(p, "en")}
	}
}

// ldPage is what a page's structured data needs besides the origin, which
// is known only per request (publicOrigin).
type ldPage struct {
	published string      // an article's date; "" for the guides index
	headline  string      // the title without " · Uplance Mail"
	crumbs    [][2]string // name, path: Home, the guides index, the article
}

// ldFor is the structured data of the guides index and its articles, nil
// for the other guides.
func ldFor(p langPage, lang string) *ldPage {
	if p.article == "" && !p.index {
		return nil
	}
	title, path, home, guides, index := p.deTitle, p.de, "Startseite", "Ratgeber", "/ratgeber"
	if lang == "en" {
		title, path, home, guides, index = p.enTitle, p.en, "Home", "Guides", "/guides"
	}
	headline := strings.TrimSuffix(title, " · Uplance Mail")
	crumbs := [][2]string{{home, "/"}, {guides, index}}
	if p.article != "" {
		crumbs = append(crumbs, [2]string{headline, path})
	}
	return &ldPage{published: p.article, headline: headline, crumbs: crumbs}
}

// ldJSON writes the page's schema.org data (Article and BreadcrumbList) as
// a JSON-LD block. It is a data block, never run, so the CSP's script
// hashes do not apply to it; encoding/json escapes <, > and &, so its text
// cannot end the element.
func ldJSON(b *strings.Builder, origin, p string, m pageMeta) {
	if m.ld == nil {
		return
	}
	type thing = map[string]any
	items := make([]thing, len(m.ld.crumbs))
	for i, c := range m.ld.crumbs {
		items[i] = thing{"@type": "ListItem", "position": i + 1, "name": c[0], "item": origin + c[1]}
	}
	graph := []thing{{"@type": "BreadcrumbList", "itemListElement": items}}
	if m.ld.published != "" {
		org := thing{"@type": "Organization", "name": "Uplance Mail", "url": origin + "/"}
		graph = append(graph, thing{
			"@type": "Article", "headline": m.ld.headline, "description": m.description, "inLanguage": m.lang,
			"datePublished": m.ld.published, "dateModified": m.ld.published, "image": origin + m.image,
			"mainEntityOfPage": origin + p, "author": org, "publisher": org,
		})
	}
	data, err := json.Marshal(thing{"@context": "https://schema.org", "@graph": graph})
	if err != nil {
		return
	}
	b.WriteString(`<script type="application/ld+json">` + string(data) + "</script>\n")
}

var (
	titleRe       = regexp.MustCompile(`(?is)<title>.*?</title>`)
	descriptionRe = regexp.MustCompile(`(?i)<meta name="description" content="[^"]*">`)
	htmlLangRe    = regexp.MustCompile(`(?i)<html lang="[a-z-]*"`)
)

// pageHead gives index.html the page's own language, <title> and
// description (only routes whose meta names a language: the others keep the
// app's, and their words follow the visitor's setting). The inline scripts
// are untouched, so the CSP hashes stay valid.
func pageHead(index []byte, m pageMeta) []byte {
	if m.lang == "" {
		return index
	}
	once := func(b []byte, re *regexp.Regexp, repl string) []byte {
		done := false
		return re.ReplaceAllFunc(b, func(match []byte) []byte {
			if done {
				return match
			}
			done = true
			return []byte(repl)
		})
	}
	index = once(index, htmlLangRe, `<html lang="`+m.lang+`"`)
	index = once(index, titleRe, "<title>"+html.EscapeString(m.title)+"</title>")
	return once(index, descriptionRe, `<meta name="description" content="`+html.EscapeString(m.description)+`">`)
}

// langLinks are the canonical URL and the hreflang alternates of a page
// that has a German and an English path (x-default: German, the app's
// default language), and og:locale of one that names its language.
func langLinks(b *strings.Builder, origin, p string, m pageMeta) {
	if len(m.alternates) == 0 {
		return
	}
	link := func(attrs, href string) {
		b.WriteString(`<link ` + attrs + ` href="` + html.EscapeString(origin+href) + "\">\n")
	}
	link(`rel="canonical"`, p)
	for _, l := range []string{"de", "en"} {
		if href, ok := m.alternates[l]; ok {
			link(`rel="alternate" hreflang="`+l+`"`, href)
		}
	}
	if href, ok := m.alternates["de"]; ok {
		link(`rel="alternate" hreflang="x-default"`, href)
	}
	locale := map[string]string{"de": "de_DE", "en": "en_US"}[m.lang]
	if locale != "" {
		b.WriteString(`<meta property="og:locale" content="` + locale + "\">\n")
	}
}
