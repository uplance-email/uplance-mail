package news

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"

	"uplancemail/internal/logip"
)

// External uptime: what an outside monitor measures from the internet, the
// view the server cannot have of itself. UPLANCEMAIL_STATUS_UPTIME_URL names
// a public status summary in the format of uplance.cloud's
// GET /api/v1/status/{slug} (page, status.indicator, monitors with name,
// status UP|DOWN|PENDING, uptime90d, latencyMs). The server fetches it every
// minute; the browser never talks to the monitor, so visitors' addresses and
// the page's CSP stay as they are. /api/public/status carries the result as
// "uptime" (null when not configured or never fetched); a summary older than
// uptimeStale is marked stale and its monitors shown as unknown. Every field
// is checked and clipped here: names are plain text, numbers in range, and
// the link to the full page only kept on the API's own host over https.

const (
	EnvUptimeURL = "UPLANCEMAIL_STATUS_UPTIME_URL"

	uptimeEvery     = time.Minute
	uptimeStale     = 10 * time.Minute
	maxUptimeMons   = 20
	maxUptimeName   = 80
	maxUptimeLatent = 10 * 60 * 1000 // ms
)

// UptimeDTO is the external view on /status and the homepage.
type UptimeDTO struct {
	State     string          `json:"state"`  // ok | degraded | outage | maintenance | unknown (stale)
	Source    string          `json:"source"` // the monitor's host name, e.g. uplance.cloud
	PageURL   string          `json:"pageUrl,omitempty"`
	Monitors  []UptimeMonitor `json:"monitors"`
	CheckedAt time.Time       `json:"checkedAt"` // last successful fetch
	Stale     bool            `json:"stale"`
}

// UptimeMonitor is one public monitor of the external page.
type UptimeMonitor struct {
	Name      string   `json:"name"`
	State     string   `json:"state"` // up | down | pending | unknown (stale)
	Uptime90d *float64 `json:"uptime90d"`
	LatencyMs *int     `json:"latencyMs,omitempty"`
}

// uptimeAdmin is the fetch state on /admin/news/status.
type uptimeAdmin struct {
	Configured bool       `json:"configured"`
	Valid      bool       `json:"valid"`
	Env        string     `json:"env"`
	Source     string     `json:"source,omitempty"`
	OK         bool       `json:"ok"`
	Error      string     `json:"error,omitempty"`
	CheckedAt  *time.Time `json:"checkedAt,omitempty"`
}

type uptimeState struct {
	mu      sync.Mutex
	raw     string   // the env value ("" = off)
	target  *url.URL // nil = off or invalid
	last    *UptimeDTO
	lastErr string
	tried   bool
	stale   bool // the cached public answer was dropped because the last one went stale
}

// parseUptimeURL accepts https URLs without credentials or fragment.
func parseUptimeURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.Hostname() == "" || u.Opaque != "" {
		return nil, errors.New("not an https URL")
	}
	return u, nil
}

func (s *service) initUptime() {
	raw := strings.TrimSpace(s.a.Cfg.Getenv(EnvUptimeURL))
	s.up.raw = raw
	if raw == "" {
		return
	}
	u, err := parseUptimeURL(raw)
	if err != nil {
		s.log.Warn("news: "+EnvUptimeURL+" ignored", "reason", err.Error())
		return
	}
	s.up.target = u
}

func (s *service) runUptime(ctx context.Context) {
	s.fetchUptime(ctx)
	t := time.NewTicker(uptimeEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.fetchUptime(ctx)
		}
	}
}

// upstream is the part of the external summary we read.
type upstream struct {
	Page struct {
		URL string `json:"url"`
	} `json:"page"`
	Status struct {
		Indicator string `json:"indicator"`
	} `json:"status"`
	Monitors []struct {
		Name      string   `json:"name"`
		Status    string   `json:"status"`
		Uptime90d *float64 `json:"uptime90d"`
		LatencyMs *float64 `json:"latencyMs"`
	} `json:"monitors"`
	Maintenance []json.RawMessage `json:"maintenance"`
}

// fetchUptime asks the monitor once and keeps the last good answer.
func (s *service) fetchUptime(ctx context.Context) {
	target := s.up.target
	if target == nil {
		return
	}
	var in upstream
	err := s.tg.c.do(ctx, http.MethodGet, target.String(), nil, &in, func([]byte) (string, time.Duration) { return "", 0 }, false)
	now := s.now().UTC()
	var d UptimeDTO
	if err == nil {
		// A 200 with nothing usable (empty, null, {}) is no answer: the
		// last good one stays until it goes stale.
		if d = uptimeFrom(&in, target, now); len(d.Monitors) == 0 {
			err = errors.New("empty answer")
		}
	}
	s.up.mu.Lock()
	s.up.tried = true
	before := s.up.last
	wasStale := before != nil && now.Sub(before.CheckedAt) > uptimeStale
	drop := false
	if err != nil {
		_, reason := errCode(err)
		s.up.lastErr = logip.Scrub(s.cfg.redact(reason))
		// The cached /api/public/status was built while the answer was
		// fresh: drop it once so "no current measurement" shows promptly.
		if wasStale && !s.up.stale {
			s.up.stale, drop = true, true
		}
	} else {
		s.up.last, s.up.lastErr = &d, ""
		drop = wasStale || s.up.stale || !sameUptime(before, &d)
		s.up.stale = false
	}
	s.up.mu.Unlock()
	if drop {
		s.dropCached("status")
	}
}

// uptimeFrom checks and clips the external answer.
func uptimeFrom(in *upstream, target *url.URL, now time.Time) UptimeDTO {
	d := UptimeDTO{Source: strings.ToLower(target.Hostname()), Monitors: []UptimeMonitor{}, CheckedAt: now}
	if p, err := url.Parse(in.Page.URL); err == nil && p.Scheme == "https" && p.User == nil &&
		strings.EqualFold(p.Hostname(), target.Hostname()) && p.Port() == target.Port() {
		d.PageURL = clipRunes(p.String(), 300)
		if strings.HasSuffix(d.PageURL, "…") {
			d.PageURL = ""
		}
	}
	down, pending := 0, 0
	for _, m := range in.Monitors {
		if len(d.Monitors) == maxUptimeMons {
			break
		}
		name := plainText(m.Name, maxUptimeName)
		if name == "" {
			continue
		}
		um := UptimeMonitor{Name: name}
		switch strings.ToUpper(m.Status) {
		case "UP":
			um.State = "up"
		case "DOWN":
			um.State = "down"
			down++
		default:
			um.State = "pending"
			pending++
		}
		if v := m.Uptime90d; v != nil && !math.IsNaN(*v) && *v >= 0 && *v <= 100 {
			r := math.Floor(*v*100+1e-6) / 100 // never round up to 100 %; the epsilon keeps 70.1 at 70.1
			um.Uptime90d = &r
		}
		if v := m.LatencyMs; v != nil && *v >= 0 && *v <= maxUptimeLatent {
			n := int(*v)
			um.LatencyMs = &n
		}
		d.Monitors = append(d.Monitors, um)
	}
	ind := strings.ToLower(in.Status.Indicator)
	switch {
	case strings.Contains(ind, "maint"):
		d.State = "maintenance"
	case strings.Contains(ind, "major"), ind == "outage", strings.Contains(ind, "down"):
		d.State = "outage"
	case ind == "operational", ind == "ok", ind == "up", ind == "none":
		d.State = "ok"
	default:
		d.State = "degraded"
	}
	// The monitors win over a summary that says less.
	if total := len(d.Monitors); total > 0 && down == total {
		d.State = "outage"
	} else if down > 0 && d.State == "ok" {
		d.State = "degraded"
	}
	return d
}

// plainText keeps one line of printable text, clipped to max runes. At most
// two combining marks follow a character, so stacked marks cannot spill
// over the neighbouring rows.
func plainText(s string, max int) string {
	marks := 0
	s = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.M, r) {
			if marks++; marks > 2 {
				return -1
			}
		} else {
			marks = 0
		}
		switch {
		case r == '\t' || r == '\n' || r == '\r':
			return ' '
		case !unicode.IsPrint(r):
			return -1
		}
		return r
	}, s)
	return clipRunes(strings.Join(strings.Fields(s), " "), max)
}

func sameUptime(a, b *UptimeDTO) bool {
	if a == nil || b == nil {
		return a == b
	}
	x, y := *a, *b
	x.CheckedAt, y.CheckedAt = time.Time{}, time.Time{}
	ja, _ := json.Marshal(x)
	jb, _ := json.Marshal(y)
	return bytes.Equal(ja, jb)
}

// publicUptime is the summary for /api/public/status (nil = none).
func (s *service) publicUptime(now time.Time) *UptimeDTO {
	s.up.mu.Lock()
	defer s.up.mu.Unlock()
	if s.up.last == nil {
		return nil
	}
	d := *s.up.last
	d.Monitors = append([]UptimeMonitor(nil), d.Monitors...)
	if now.Sub(d.CheckedAt) > uptimeStale {
		d.Stale, d.State = true, "unknown"
		for i := range d.Monitors {
			d.Monitors[i].State, d.Monitors[i].LatencyMs = "unknown", nil
		}
	}
	return &d
}

func (s *service) uptimeAdmin() uptimeAdmin {
	s.up.mu.Lock()
	defer s.up.mu.Unlock()
	a := uptimeAdmin{Configured: s.up.raw != "", Valid: s.up.target != nil, Env: EnvUptimeURL, Error: s.up.lastErr}
	if s.up.target != nil {
		a.Source = strings.ToLower(s.up.target.Hostname())
	}
	if s.up.last != nil {
		t := s.up.last.CheckedAt
		a.CheckedAt = &t
		a.OK = s.up.lastErr == "" && s.now().Sub(t) <= uptimeStale
	}
	if !a.OK && a.Error == "" && s.up.tried && s.up.last != nil {
		a.Error = "no fresh answer"
	}
	return a
}
