package httpapi

import (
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
		routeMeta[p.de] = pageMeta{title: p.deTitle, description: p.deDesc, image: defaultMeta.image, alt: deImageAlt, lang: "de", alternates: alt}
		routeMeta[p.en] = pageMeta{title: p.enTitle, description: p.enDesc, image: defaultMeta.image, alt: defaultMeta.alt, lang: "en", alternates: alt}
	}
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
