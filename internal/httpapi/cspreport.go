package httpapi

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"
)

// POST /api/csp-report takes the browser's reports of what the app's CSP
// refused (report-uri in appCSP), above all Trusted Types: a sink that got a
// plain string throws in the browser, and without a report nobody would
// notice that a feature broke in some browser. Only the shape of the event
// is logged, as a warning: the directive, the kind of thing blocked, our own
// script file with line and column, and the page's first path segment. Never
// the sample (the first characters of the refused value: it can be mail
// content), never a query or another site's URL, and no address. Trusted
// Types reports have their own budget of cspReportsPerMinute lines a minute,
// everything else a smaller one; inline event handlers refused by
// script-src-attr are not logged at all: mail HTML carries them (onclick=…),
// the sanitizer drops them, and the browser refusing them while it parses is
// the policy working. The answer is always 204.

const (
	cspReportMax        = 16 << 10
	cspReportsPerMinute = 30
	cspOtherPerMinute   = 10
)

var (
	cspToken = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)
	cspFile  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,80}$`)
)

// cspLimiter counts log lines per minute: Trusted Types and the rest apart.
type cspLimiter struct {
	mu       sync.Mutex
	window   time.Time
	tt, rest int
}

func (l *cspLimiter) allow(now time.Time, trustedTypes bool) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.window) >= time.Minute {
		l.window, l.tt, l.rest = now, 0, 0
	}
	if trustedTypes {
		l.tt++
		return l.tt <= cspReportsPerMinute
	}
	l.rest++
	return l.rest <= cspOtherPerMinute
}

func (s *Server) handleCSPReport(w http.ResponseWriter, r *http.Request) {
	defer w.WriteHeader(http.StatusNoContent)
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, cspReportMax))
	if err != nil {
		return
	}
	var rep struct {
		R struct {
			Document  string `json:"document-uri"`
			Effective string `json:"effective-directive"`
			Violated  string `json:"violated-directive"`
			Blocked   string `json:"blocked-uri"`
			Source    string `json:"source-file"`
			Line      int    `json:"line-number"`
			Column    int    `json:"column-number"`
		} `json:"csp-report"`
	}
	if json.Unmarshal(body, &rep) != nil {
		return
	}
	v := rep.R
	directive := v.Effective
	if directive == "" {
		directive, _, _ = strings.Cut(v.Violated, " ")
	}
	blocked := cspBlocked(v.Blocked)
	if !cspToken.MatchString(directive) || (directive == "script-src-attr" && blocked == "inline") {
		return
	}
	if !s.cspReports.allow(time.Now(), strings.Contains(directive, "trusted-types")) {
		return
	}
	s.log.Warn("csp: refused by the browser", "directive", directive, "blocked", blocked,
		"source", cspSource(v.Source, r.Host), "line", max(v.Line, 0), "column", max(v.Column, 0), "page", cspPage(v.Document, r.Host))
}

// cspBlocked is the kind of thing refused: a keyword (trusted-types-sink,
// inline, eval, …) or just the scheme of a URL.
func cspBlocked(b string) string {
	if cspToken.MatchString(b) {
		return b
	}
	if scheme, _, ok := strings.Cut(b, ":"); ok && cspToken.MatchString(strings.ToLower(scheme)) {
		return strings.ToLower(scheme)
	}
	return "other"
}

// cspSource is the file name of one of our own scripts, "external" for
// another origin's, or "".
func cspSource(raw, host string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Host, host) {
		return "external"
	}
	if name := path.Base(u.Path); cspFile.MatchString(name) {
		return name
	}
	return "other"
}

// cspPage is the first path segment of our page ("mail", "settings", "" for /).
func cspPage(raw, host string) string {
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Host, host) {
		return "other"
	}
	first, _, _ := strings.Cut(strings.TrimPrefix(u.Path, "/"), "/")
	if first == "" || cspToken.MatchString(first) {
		return first
	}
	return "other"
}
