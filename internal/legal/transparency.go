package legal

// Transparency page and security.txt.
//
// Routes:
//
//	GET /api/legal/transparency         public: {transparency, configured, stale, updatedAt, securityContact}
//	GET /api/admin/legal/transparency   the same for the admin form
//	PUT /api/admin/legal/transparency   {reviewedAt, canary, period, received, disclosed, note}
//	GET /.well-known/security.txt       RFC 9116, generated
//
// Settings: "legal.transparency" (Transparency JSON). The warrant canary is
// the admin's statement as of reviewedAt; the page treats it as lapsed
// ("stale") once it is older than CanaryMaxAge, so forgetting to renew it
// reads as a warning, which is the point of a canary.
//
// Environment:
//
//	UPLANCEMAIL_SECURITY_CONTACT   security.txt Contact (address or URL); default security@<primary platform domain>
//	UPLANCEMAIL_LEGAL_CANARY_DATE  YYYY-MM-DD; a canary as of this date while the admin has not stored one

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// SettingTransparency holds the Transparency JSON.
const SettingTransparency = "legal.transparency"

// Environment of the transparency page and security.txt.
const (
	EnvSecurityContact = "UPLANCEMAIL_SECURITY_CONTACT"
	EnvCanaryDate      = "UPLANCEMAIL_LEGAL_CANARY_DATE"
)

// CanaryMaxAge is how long a canary statement holds without renewal.
const CanaryMaxAge = 100 * 24 * time.Hour

// Transparency is the admin-maintained content of the transparency page.
type Transparency struct {
	ReviewedAt string `json:"reviewedAt"` // YYYY-MM-DD the canary was last confirmed; "" = never
	Canary     bool   `json:"canary"`     // no secret orders, gag orders or forced backdoors so far
	Period     string `json:"period"`     // reporting period of the numbers, e.g. "2026"
	Received   int    `json:"received"`   // requests for user data from authorities
	Disclosed  int    `json:"disclosed"`  // of those, how many led to data being handed over
	Note       string `json:"note"`       // optional single line
	// SecurityContact is the Contact of security.txt (an address, mailto:
	// or https:// URI); "" = UPLANCEMAIL_SECURITY_CONTACT, else
	// security@<primary platform domain>. The environment wins when set.
	SecurityContact string `json:"securityContact"`
}

// TransparencyDTO is the response of the GET routes.
type TransparencyDTO struct {
	Transparency    Transparency `json:"transparency"`
	Configured      bool         `json:"configured"`
	Stale           bool         `json:"stale"`
	UpdatedAt       *time.Time   `json:"updatedAt"`
	SecurityContact string       `json:"securityContact"`
}

type storedTransparency struct {
	Transparency
	UpdatedAt time.Time `json:"updatedAt"`
}

func (h *handlers) loadTransparency(ctx context.Context) (TransparencyDTO, error) {
	d := TransparencyDTO{}
	contact, err := h.securityContact(ctx)
	if err != nil {
		return d, err
	}
	d.SecurityContact = strings.TrimPrefix(contact, "mailto:")
	v, ok, err := h.st.GetSetting(ctx, SettingTransparency)
	if err != nil {
		return d, err
	}
	if ok {
		var s storedTransparency
		if err := json.Unmarshal([]byte(v), &s); err != nil {
			h.a.Log.Warn("legal: bad stored transparency data", "err", err)
		} else {
			d.Transparency = s.Transparency
			if !s.UpdatedAt.IsZero() {
				t := s.UpdatedAt.UTC()
				d.UpdatedAt = &t
			}
		}
	} else if day := strings.TrimSpace(h.a.Cfg.Getenv(EnvCanaryDate)); day != "" {
		if _, err := time.Parse(time.DateOnly, day); err == nil {
			d.Transparency = Transparency{ReviewedAt: day, Canary: true}
		}
	}
	if day, err := time.Parse(time.DateOnly, d.Transparency.ReviewedAt); err == nil {
		d.Configured = true
		d.Stale = time.Since(day) > CanaryMaxAge
	}
	return d, nil
}

func (h *handlers) getTransparency(w http.ResponseWriter, r *http.Request) error {
	d, err := h.loadTransparency(r.Context())
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-cache")
	httpapi.JSON(w, http.StatusOK, d)
	return nil
}

func (h *handlers) putTransparency(w http.ResponseWriter, r *http.Request) error {
	var in Transparency
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if fields := in.normalize(time.Now()); len(fields) > 0 {
		return httpapi.Invalid(fields)
	}
	ctx := r.Context()
	if in == (Transparency{}) {
		if err := h.st.DeleteSetting(ctx, SettingTransparency); err != nil {
			return err
		}
	} else {
		b, err := json.Marshal(storedTransparency{Transparency: in, UpdatedAt: time.Now().UTC().Truncate(time.Second)})
		if err != nil {
			return err
		}
		if err := h.st.SetSetting(ctx, SettingTransparency, string(b)); err != nil {
			return err
		}
	}
	e := store.AuditEntry{Actor: "web", Action: "legal.transparency", Target: SettingTransparency,
		Detail: map[string]any{"reviewedAt": in.ReviewedAt, "canary": in.Canary}}
	if u := httpapi.UserFrom(ctx); u != nil {
		e.UserID = u.ID
	}
	if err := h.st.Audit(ctx, e); err != nil {
		h.a.Log.Warn("legal: audit", "err", err)
	}
	return h.getTransparency(w, r)
}

// normalize trims and checks the fields; per-field errors by JSON name.
func (t *Transparency) normalize(now time.Time) map[string]string {
	errs := map[string]string{}
	line := func(name string, p *string, max int) {
		*p = strings.TrimSpace(*p)
		switch {
		case !utf8.ValidString(*p):
			errs[name] = "Invalid characters"
		case utf8.RuneCountInString(*p) > max:
			errs[name] = fmt.Sprintf("At most %d characters", max)
		case strings.ContainsAny(*p, "<>"):
			errs[name] = "Plain text only (no < or >)"
		case strings.ContainsFunc(*p, unicode.IsControl):
			errs[name] = "One line of plain text"
		}
	}
	line("reviewedAt", &t.ReviewedAt, 10)
	line("period", &t.Period, 40)
	line("note", &t.Note, 500)
	line("securityContact", &t.SecurityContact, 200)
	if c := t.SecurityContact; c != "" && errs["securityContact"] == "" && contactURI(c) == "" {
		errs["securityContact"] = "An email address or an https:// address"
	}
	if t.ReviewedAt != "" && errs["reviewedAt"] == "" {
		if d, err := time.Parse(time.DateOnly, t.ReviewedAt); err != nil {
			errs["reviewedAt"] = "Use the format YYYY-MM-DD"
		} else if d.After(now.Add(24 * time.Hour)) {
			errs["reviewedAt"] = "Must not be in the future"
		}
	}
	if t.Canary && t.ReviewedAt == "" && errs["reviewedAt"] == "" {
		errs["reviewedAt"] = "Required for the canary statement"
	}
	if t.Received < 0 || t.Received > 1_000_000 {
		errs["received"] = "Out of range"
	}
	if t.Disclosed < 0 || t.Disclosed > t.Received {
		errs["disclosed"] = "Between 0 and the number received"
	}
	return errs
}

// securityContact is the security.txt Contact URI: the environment's value,
// else the one stored with the transparency page (the admin form), else
// mailto:security@<primary platform domain>.
func (h *handlers) securityContact(ctx context.Context) (string, error) {
	if v := strings.TrimSpace(h.a.Cfg.Getenv(EnvSecurityContact)); v != "" {
		if strings.HasPrefix(v, "https://") || strings.HasPrefix(v, "mailto:") {
			return v, nil
		}
		return "mailto:" + v, nil
	}
	if v, ok, err := h.st.GetSetting(ctx, SettingTransparency); err == nil && ok {
		var s storedTransparency
		if json.Unmarshal([]byte(v), &s) == nil {
			if c := contactURI(s.SecurityContact); c != "" {
				return c, nil
			}
		}
	}
	dom, err := h.primaryDomain(ctx)
	if err != nil {
		return "", err
	}
	return "mailto:security@" + dom, nil
}

// primaryDomain is the oldest verified platform domain, else the parent of
// the hostname.
func (h *handlers) primaryDomain(ctx context.Context) (string, error) {
	list, err := h.st.ListDomains(ctx, 0)
	if err != nil {
		return "", err
	}
	var best *store.Domain
	for _, d := range list {
		if d.Kind == store.DomainPlatform && d.Verified() && (best == nil || d.ID < best.ID) {
			best = d
		}
	}
	if best != nil {
		return best.Name, nil
	}
	host := h.a.Cfg.Hostname
	if i := strings.IndexByte(host, '.'); i > 0 && strings.Contains(host[i+1:], ".") {
		return host[i+1:], nil
	}
	return host, nil
}

// baseURL is the public https origin of the web UI.
func (h *handlers) baseURL() string {
	if u, err := url.Parse(h.a.Cfg.PublicURL); err == nil && u.Scheme != "" && u.Host != "" {
		return u.Scheme + "://" + u.Host
	}
	return "https://" + h.a.Cfg.Hostname
}

// securityTxt serves RFC 9116. Expires is generated a year ahead, so the
// file never lapses while the server runs.
func (h *handlers) securityTxt(w http.ResponseWriter, r *http.Request) error {
	contact, err := h.securityContact(r.Context())
	if err != nil {
		return err
	}
	if a, ok := strings.CutPrefix(contact, "mailto:"); ok {
		if _, err := mail.ParseAddress(a); err != nil {
			h.a.Log.Warn("legal: bad security contact", "contact", contact)
		}
	}
	base := h.baseURL()
	expires := time.Now().UTC().Truncate(24*time.Hour).AddDate(1, 0, 0)
	var b strings.Builder
	fmt.Fprintf(&b, "Contact: %s\n", contact)
	fmt.Fprintf(&b, "Expires: %s\n", expires.Format(time.RFC3339))
	b.WriteString("Preferred-Languages: de, en\n")
	fmt.Fprintf(&b, "Canonical: %s/.well-known/security.txt\n", base)
	fmt.Fprintf(&b, "Policy: %s/transparency\n", base)
	hd := w.Header()
	hd.Set("Content-Type", "text/plain; charset=utf-8")
	hd.Set("Cache-Control", "public, max-age=86400")
	_, err = w.Write([]byte(b.String()))
	return err
}

// contactURI is a security contact as a security.txt URI: an address
// becomes mailto:, an https:// URL with a host stays; anything else is "".
func contactURI(v string) string {
	v = strings.TrimSpace(v)
	switch {
	case v == "":
		return ""
	case strings.HasPrefix(v, "https://"):
		if u, err := url.Parse(v); err == nil && u.Host != "" && !strings.ContainsAny(v, " \t\r\n") {
			return v
		}
		return ""
	}
	addr := strings.TrimPrefix(v, "mailto:")
	if a, err := mail.ParseAddress(addr); err == nil && a.Address == addr && a.Name == "" {
		return "mailto:" + addr
	}
	return ""
}
