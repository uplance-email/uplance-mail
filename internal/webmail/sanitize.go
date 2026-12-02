package webmail

import (
	"encoding/base64"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/microcosm-cc/bluemonday"
	"golang.org/x/net/html"
)

// Message HTML is attacker-controlled. It goes through two passes:
//
//  1. bluemonday (an allow-list): no scripts, forms, frames, event handlers,
//     <style> blocks or CSS outside a list of harmless properties whose values
//     are validated (no url(), no positioning); links get rel="nofollow
//     noreferrer noopener" and target="_blank".
//  2. rewriteImages: cid: references become data: URIs of the message's own
//     inline parts; tracking pixels (1x1, hidden, known tracker hosts) are
//     dropped; every other remote image loses its src and becomes a
//     placeholder <img data-remote="i"> for RemoteURLs[i]. The message frame
//     never gets a remote or proxy URL: when the reader allows images, the
//     app page has them signed, fetches them through the image proxy with
//     its own session and puts them in as data: URLs (docs/E2EE.md, stage
//     D). srcset never survives. Tracking parameters (utm_*, fbclid, ...)
//     are removed from links. CSS backgrounds stay blocked (no url()).
//
// The client still renders the result in a sandboxed iframe without scripts.

var (
	policyOnce sync.Once
	policy     *bluemonday.Policy
)

func htmlPolicy() *bluemonday.Policy {
	policyOnce.Do(func() {
		p := bluemonday.UGCPolicy()
		p.AllowElements("center", "font", "span", "div", "section", "header", "footer", "article", "main", "small", "big", "u", "s", "strike")
		p.AllowAttrs("color", "face", "size").OnElements("font")
		p.AllowAttrs("align", "valign", "width", "height", "bgcolor", "border", "cellpadding", "cellspacing", "colspan", "rowspan", "dir").
			OnElements("table", "thead", "tbody", "tfoot", "tr", "td", "th", "col", "colgroup", "img", "div", "p", "center", "h1", "h2", "h3", "h4", "h5", "h6")
		p.AllowAttrs("dir", "lang").Globally()
		p.AllowStyles(
			"color", "background-color", "font-family", "font-size", "font-style", "font-weight", "font-variant",
			"text-align", "text-decoration", "text-transform", "text-indent", "line-height", "letter-spacing", "word-spacing",
			"white-space", "vertical-align", "direction",
			"margin", "margin-top", "margin-right", "margin-bottom", "margin-left",
			"padding", "padding-top", "padding-right", "padding-bottom", "padding-left",
			"border", "border-top", "border-right", "border-bottom", "border-left", "border-color", "border-style", "border-width",
			"border-collapse", "border-spacing", "border-radius",
			"width", "height", "max-width", "min-width", "max-height", "min-height",
			"display", "list-style-type", "table-layout", "text-overflow", "overflow-wrap", "word-break",
		).Globally()
		p.AllowURLSchemes("http", "https", "mailto", "cid")
		p.RequireNoFollowOnLinks(true)
		p.RequireNoReferrerOnLinks(true)
		p.AddTargetBlankToFullyQualifiedLinks(true) // also adds rel="noopener"
		p.AllowRelativeURLs(false)
		policy = p
	})
	return policy
}

// maxRemoteURLs: at most this many distinct remote images get an index
// (web/src/crypto/sanitize.ts MAX_REMOTE_URLS); the rest stay placeholders
// that cannot load (data-remote="x"). URLs longer than the proxy signs are
// never indexed.
const (
	maxRemoteURLs   = 500
	maxRemoteURLLen = 2048
)

// inlineImage resolves a Content-ID to its decoded bytes and media type.
type inlineImage func(cid string) (data []byte, contentType string, ok bool)

// sanitizeResult is the cleaned HTML and what was held back.
type sanitizeResult struct {
	HTML          string
	BlockedImages int      // remote images held back as placeholders
	RemoteURLs    []string // their URLs, each once: data-remote="i" is RemoteURLs[i]
}

// sanitizeHTML cleans message HTML for display; cid resolves inline parts.
func sanitizeHTML(raw string, cid inlineImage) sanitizeResult {
	clean := htmlPolicy().Sanitize(raw)
	return rewriteImages(clean, cid)
}

// sanitizeOutgoing cleans HTML the user composed before it is sent: the same
// allow-list, images kept as written.
func sanitizeOutgoing(raw string) string {
	return htmlPolicy().Sanitize(raw)
}

func rewriteImages(s string, cid inlineImage) sanitizeResult {
	ls := strings.ToLower(s)
	if !strings.Contains(ls, "<img") && !strings.Contains(ls, "<a") {
		return sanitizeResult{HTML: s}
	}
	var b strings.Builder
	b.Grow(len(s))
	z := html.NewTokenizer(strings.NewReader(s))
	res := sanitizeResult{}
	index := map[string]int{}
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			if z.Err() == io.EOF {
				break
			}
			return sanitizeResult{} // the sanitizer's output always tokenizes; be safe anyway
		}
		tok := z.Token()
		start := tt == html.StartTagToken || tt == html.SelfClosingTagToken
		if start && tok.Data == "a" {
			for i, a := range tok.Attr {
				if strings.EqualFold(a.Key, "href") {
					tok.Attr[i].Val = stripTracking(a.Val)
				}
			}
		}
		if start && tok.Data == "img" {
			if isTrackingPixel(tok.Attr) {
				continue // dropped, also when remote images are allowed
			}
			attrs := tok.Attr[:0]
			for _, a := range tok.Attr {
				switch strings.ToLower(a.Key) {
				case "srcset":
					continue
				case "src":
					v := strings.TrimSpace(a.Val)
					lv := strings.ToLower(v)
					switch {
					case strings.HasPrefix(lv, "cid:"):
						data, ct, ok := cid(strings.Trim(v[4:], "<>"))
						if !ok {
							continue
						}
						a.Val = "data:" + ct + ";base64," + base64.StdEncoding.EncodeToString(data)
					case strings.HasPrefix(lv, "http://") || strings.HasPrefix(lv, "https://"):
						// Never a remote or proxy URL in the frame: a
						// placeholder naming the URL's index.
						res.BlockedImages++
						i, ok := index[v]
						if !ok && len(res.RemoteURLs) < maxRemoteURLs && len(v) <= maxRemoteURLLen {
							i, ok = len(res.RemoteURLs), true
							index[v] = i
							res.RemoteURLs = append(res.RemoteURLs, v)
						}
						a = html.Attribute{Key: "data-remote", Val: "x"}
						if ok {
							a.Val = strconv.Itoa(i)
						}
					default:
						continue
					}
				}
				attrs = append(attrs, a)
			}
			tok.Attr = attrs
		}
		b.WriteString(tok.String())
	}
	res.HTML = b.String()
	return res
}

// Hosts that only serve open-tracking pixels and beacons (subdomains match too).
var trackerHosts = []string{
	"google-analytics.com", "doubleclick.net", "googleadservices.com", "googletagmanager.com",
	"mailtrack.io", "getnotify.com", "bananatag.com", "yesware.com", "mixmax.com", "mailfoogae.appspot.com",
	"r.superhuman.com", "t.sidekickopen.com", "track.hubspot.com", "t.hubspotemail.net", "t.hubspotfree.net",
	"pixel.wp.com", "stats.wp.com", "open.convertkit-mail.com", "emltrk.com", "trk.klclick.com",
	"mailstat.us", "pixel.app.returnpath.net", "pixel.monitor1.returnpath.net", "links.iterable.com",
	"facebook.com/tr", "ct.sendgrid.net", "click.pstmrk.it",
}

// Paths of open trackers on hosts that also serve real images.
var trackerPath = regexp.MustCompile(`(?i)/(track|tracking)/open|/wf/open|/e/o/|/open\.(php|aspx|gif|png)|/o\.gif|/pixel(\.gif|\.png)?$|/beacon(\.gif)?$`)

// isTrackingPixel recognizes open trackers: 1x1 or hidden images and images
// from known tracker hosts or paths.
func isTrackingPixel(attrs []html.Attribute) bool {
	var src, w, h, style string
	for _, a := range attrs {
		switch strings.ToLower(a.Key) {
		case "src":
			src = strings.TrimSpace(a.Val)
		case "width":
			w = strings.TrimSpace(a.Val)
		case "height":
			h = strings.TrimSpace(a.Val)
		case "style":
			style = strings.ToLower(strings.ReplaceAll(a.Val, " ", ""))
		}
	}
	lsrc := strings.ToLower(src)
	if !strings.HasPrefix(lsrc, "http://") && !strings.HasPrefix(lsrc, "https://") {
		return false // inline parts are the message's own
	}
	tiny := func(v string) bool {
		v = strings.TrimSuffix(strings.TrimSpace(v), "px")
		return v == "0" || v == "1"
	}
	if tiny(w) || tiny(h) {
		return true
	}
	if strings.Contains(style, "display:none") || strings.Contains(style, "visibility:hidden") ||
		strings.Contains(style, "width:1px") || strings.Contains(style, "height:1px") ||
		strings.Contains(style, "width:0") || strings.Contains(style, "height:0") || strings.Contains(style, "opacity:0") {
		return true
	}
	return isTrackerURL(src)
}

func isTrackerURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	hostPath := host + strings.ToLower(u.EscapedPath())
	for _, t := range trackerHosts {
		if strings.Contains(t, "/") {
			if strings.HasPrefix(hostPath, t) || strings.Contains(hostPath, "."+t) {
				return true
			}
			continue
		}
		if host == t || strings.HasSuffix(host, "."+t) {
			return true
		}
	}
	return trackerPath.MatchString(u.EscapedPath())
}

// Query parameters that only identify the reader or the campaign.
var trackingParams = map[string]bool{
	"fbclid": true, "gclid": true, "dclid": true, "gbraid": true, "wbraid": true, "msclkid": true, "yclid": true,
	"igshid": true, "twclid": true, "ttclid": true, "li_fat_id": true, "mc_eid": true, "mc_cid": true,
	"_hsenc": true, "_hsmi": true, "__hssc": true, "__hstc": true, "__hsfp": true, "hsctatracking": true,
	"ref_src": true, "ref_url": true, "mkt_tok": true, "oly_anon_id": true, "oly_enc_id": true, "vero_id": true,
	"vero_conv": true, "rb_clickid": true, "s_cid": true, "_openstat": true, "wickedid": true, "epik": true,
	"ml_subscriber": true, "ml_subscriber_hash": true, "trk": true, "trkcampaign": true, "sc_cid": true,
}

// isTrackingParam: utm_* and the names in trackingParams.
func isTrackingParam(k string) bool {
	k = strings.ToLower(k)
	return strings.HasPrefix(k, "utm_") || trackingParams[k]
}

// stripTracking removes tracking parameters from an http(s) link and
// leaves everything else (mailto:, other parameters, the fragment) as is.
func stripTracking(raw string) string {
	l := strings.ToLower(strings.TrimSpace(raw))
	if !strings.HasPrefix(l, "http://") && !strings.HasPrefix(l, "https://") {
		return raw
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.RawQuery == "" {
		return raw
	}
	parts := strings.Split(u.RawQuery, "&")
	kept := parts[:0]
	for _, p := range parts {
		k, _, _ := strings.Cut(p, "=")
		if name, err := url.QueryUnescape(k); err == nil && isTrackingParam(name) {
			continue
		}
		kept = append(kept, p)
	}
	u.RawQuery = strings.Join(kept, "&")
	return u.String()
}
