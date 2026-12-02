package homecontent

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// defaultsJSON is the built-in content. web/src/features/home/defaults.json
// is a copy the page falls back to; TestWebDefaultsMatch keeps them equal.
//
//go:embed defaults.json
var defaultsJSON []byte

// Content is everything the homepage lets an admin change: which sections
// show, and the words per language. All text is plain, one line, rendered
// as text (never as HTML).
type Content struct {
	Sections Sections `json:"sections"`
	DE       Lang     `json:"de"`
	EN       Lang     `json:"en"`
}

// Sections switches the optional parts of the page on and off.
type Sections struct {
	Steps     bool `json:"steps"`     // the four steps over the 3D scene
	Features  bool `json:"features"`  // the feature grid
	Status    bool `json:"status"`    // the live server card
	Community bool `json:"community"` // the community links
}

// Lang is the content of one language.
type Lang struct {
	Hero     Hero      `json:"hero"`
	Steps    []Step    `json:"steps"`    // exactly NumSteps (the scene has four stops)
	Features []Feature `json:"features"` // 0..MaxFeatures
	Links    []Link    `json:"links"`    // 0..MaxLinks
}

// Hero is the first screen: title, subtitle and the two button labels.
type Hero struct {
	Title     string `json:"title"`
	Text      string `json:"text"`
	Primary   string `json:"primary"`   // "Get your address" → /signup
	Secondary string `json:"secondary"` // "Sign in" → /login
}

// Step is one stop of the scroll story.
type Step struct {
	Title string `json:"title"`
	Text  string `json:"text"`
}

// Feature is one card of the feature grid.
type Feature struct {
	Icon  string `json:"icon"`
	Title string `json:"title"`
	Text  string `json:"text"`
}

// Link is one community link (https only).
type Link struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

// Limits.
const (
	NumSteps    = 4
	MaxFeatures = 12
	MaxLinks    = 6

	maxHeroTitle = 120
	maxHeroText  = 300
	maxButton    = 40
	maxStepTitle = 60
	maxStepText  = 220
	maxFeatTitle = 60
	maxFeatText  = 140
	maxLinkLabel = 40
	maxURL       = 300
)

// Icons is the allow-list for feature icons: names from the web icon sprite
// (web/src/components/ui/icon-sprite.ts) that make sense on a feature card.
var Icons = []string{
	"shield", "lock", "key", "eye-off", "eye", "user-check", "users", "mail", "inbox", "send",
	"mail-open", "at-sign", "paperclip", "message", "globe", "link", "monitor", "phone", "server",
	"memory", "cpu", "drive", "archive", "cloud", "filter", "search", "zap", "sparkles", "star",
	"clock", "check", "circle-check", "activity", "settings", "package", "network", "wifi", "house",
}

var iconSet = func() map[string]bool {
	m := make(map[string]bool, len(Icons))
	for _, n := range Icons {
		m[n] = true
	}
	return m
}()

// Defaults returns a fresh copy of the built-in content.
func Defaults() Content {
	var c Content
	if err := json.Unmarshal(defaultsJSON, &c); err != nil {
		panic("homecontent: bad defaults.json: " + err.Error())
	}
	return c
}

// Normalize trims every text and returns per-field errors keyed by JSON
// path ("de.hero.title", "en.features.2.icon", "de.links"); nil = valid.
func (c *Content) Normalize() map[string]string {
	errs := map[string]string{}
	c.DE.normalize("de", errs)
	c.EN.normalize("en", errs)
	if len(errs) == 0 {
		return nil
	}
	return errs
}

func (l *Lang) normalize(p string, errs map[string]string) {
	text(errs, p+".hero.title", &l.Hero.Title, maxHeroTitle, true)
	text(errs, p+".hero.text", &l.Hero.Text, maxHeroText, false)
	text(errs, p+".hero.primary", &l.Hero.Primary, maxButton, true)
	text(errs, p+".hero.secondary", &l.Hero.Secondary, maxButton, true)

	if len(l.Steps) != NumSteps {
		errs[p+".steps"] = fmt.Sprintf("Exactly %d steps", NumSteps)
	} else {
		for i := range l.Steps {
			k := p + ".steps." + strconv.Itoa(i)
			text(errs, k+".title", &l.Steps[i].Title, maxStepTitle, true)
			text(errs, k+".text", &l.Steps[i].Text, maxStepText, true)
		}
	}

	if len(l.Features) > MaxFeatures {
		errs[p+".features"] = fmt.Sprintf("At most %d features", MaxFeatures)
	} else {
		for i := range l.Features {
			k := p + ".features." + strconv.Itoa(i)
			f := &l.Features[i]
			f.Icon = strings.TrimSpace(f.Icon)
			if !iconSet[f.Icon] {
				errs[k+".icon"] = "Unknown icon"
			}
			text(errs, k+".title", &f.Title, maxFeatTitle, true)
			text(errs, k+".text", &f.Text, maxFeatText, false)
		}
	}

	if len(l.Links) > MaxLinks {
		errs[p+".links"] = fmt.Sprintf("At most %d links", MaxLinks)
	} else {
		for i := range l.Links {
			k := p + ".links." + strconv.Itoa(i)
			text(errs, k+".label", &l.Links[i].Label, maxLinkLabel, true)
			if msg := httpsURL(&l.Links[i].URL); msg != "" {
				errs[k+".url"] = msg
			}
		}
	}
	// Never null in JSON.
	if l.Features == nil {
		l.Features = []Feature{}
	}
	if l.Links == nil {
		l.Links = []Link{}
	}
}

// text trims *p and checks it is plain, single-line text of at most max runes.
func text(errs map[string]string, key string, p *string, max int, required bool) {
	*p = strings.TrimSpace(*p)
	switch {
	case !utf8.ValidString(*p):
		errs[key] = "Invalid characters"
	case required && *p == "":
		errs[key] = "Required"
	case utf8.RuneCountInString(*p) > max:
		errs[key] = fmt.Sprintf("At most %d characters", max)
	case strings.ContainsAny(*p, "<>"):
		errs[key] = "No HTML"
	case strings.ContainsFunc(*p, func(r rune) bool { return unicode.IsControl(r) || r == ' ' || r == ' ' }):
		errs[key] = "One line, no control characters"
	}
}

// httpsURL trims *p and checks it is an absolute https URL; "" = fine.
func httpsURL(p *string) string {
	*p = strings.TrimSpace(*p)
	s := *p
	if s == "" {
		return "Required"
	}
	if len(s) > maxURL {
		return fmt.Sprintf("At most %d characters", maxURL)
	}
	if strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) || strings.ContainsAny(s, `<>"'`) {
		return "Invalid URL"
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" {
		return "Only https:// links"
	}
	return ""
}
