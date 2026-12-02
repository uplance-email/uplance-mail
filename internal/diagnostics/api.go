package diagnostics

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/idna"

	"uplancemail/internal/app"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

func (s *service) routes(a *app.App) {
	s.api = a.API
	a.API.Admin("GET /api/admin/diagnostics/server", s.getServer)
	a.API.Admin("POST /api/admin/diagnostics/server/run", s.runServer)
	a.API.Admin("GET /api/admin/diagnostics/domains", s.listDomains)
	a.API.User("GET /api/diagnostics/domains/{name}", s.getDomain)
	a.API.User("POST /api/diagnostics/domains/{name}/run", s.runDomain)
	a.API.Admin("GET /api/admin/diagnostics/blocklists", s.getBlocklists)
	a.API.Admin("POST /api/admin/diagnostics/blocklists/run", s.runBlocklists)
	a.API.Admin("GET /api/admin/diagnostics/blocklists/history", s.getHistory)
	a.API.Admin("PUT /api/admin/diagnostics/blocklists/settings", s.putSettings)
}

// runContext detaches a run from the request so that a closed browser tab
// does not leave a half-written report, but keeps a deadline.
func runContext(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Minute)
}

func (s *service) getServer(w http.ResponseWriter, r *http.Request) error {
	rep, err := s.loadReport(r.Context(), kindServer, s.hostname)
	if err != nil {
		return err
	}
	running := !s.serverMu.TryLock()
	if !running {
		s.serverMu.Unlock()
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"report": rep, "running": running})
	return nil
}

func (s *service) runServer(w http.ResponseWriter, r *http.Request) error {
	if !s.serverMu.TryLock() {
		return httpapi.Conflict("running", "The server checks are already running.")
	}
	defer s.serverMu.Unlock()
	ctx, cancel := runContext(r)
	defer cancel()
	rep := s.CheckServer(ctx)
	if err := s.saveReport(ctx, kindServer, rep); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, rep)
	return nil
}

// domainDTO is one row of the admin domain list.
type domainDTO struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	Kind        string     `json:"kind"`
	Verified    bool       `json:"verified"`
	OwnerUserID int64      `json:"ownerUserId"`
	Status      string     `json:"status"` // "" = never checked
	CheckedAt   *time.Time `json:"checkedAt"`
}

func (s *service) listDomains(w http.ResponseWriter, r *http.Request) error {
	ds, err := s.st.ListDomains(r.Context(), 0)
	if err != nil {
		return err
	}
	sum, err := s.domainSummaries(r.Context())
	if err != nil {
		return err
	}
	out := []domainDTO{}
	for _, d := range ds {
		x := domainDTO{ID: d.ID, Name: d.Name, Kind: d.Kind, Verified: d.Verified(), OwnerUserID: d.OwnerUserID}
		if v, ok := sum[d.Name]; ok {
			at := v.CheckedAt
			x.Status, x.CheckedAt = v.Status, &at
		}
		out = append(out, x)
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

// normalizeDomain validates a domain name and returns it as lowercase ASCII.
func normalizeDomain(raw string) (string, error) {
	n := strings.TrimSuffix(strings.TrimSpace(raw), ".")
	ascii, err := idna.Lookup.ToASCII(n)
	if err != nil || len(ascii) > 253 || !strings.Contains(ascii, ".") {
		return "", httpapi.Invalid(map[string]string{"name": "Not a valid domain name."})
	}
	if _, err := netip.ParseAddr(ascii); err == nil {
		return "", httpapi.Invalid(map[string]string{"name": "Not a valid domain name."})
	}
	for _, l := range strings.Split(ascii, ".") {
		if l == "" || len(l) > 63 || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return "", httpapi.Invalid(map[string]string{"name": "Not a valid domain name."})
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", httpapi.Invalid(map[string]string{"name": "Not a valid domain name."})
			}
		}
	}
	return strings.ToLower(ascii), nil
}

// domainFor resolves {name} for the caller: owners see their own domains,
// admins any name (a domain not hosted here gives a nil row).
func (s *service) domainFor(r *http.Request) (string, *store.Domain, bool, error) {
	u := httpapi.UserFrom(r.Context())
	name, err := normalizeDomain(r.PathValue("name"))
	if err != nil {
		return "", nil, false, err
	}
	d, err := s.st.DomainByName(r.Context(), name)
	if errors.Is(err, store.ErrNotFound) {
		d, err = nil, nil
	}
	if err != nil {
		return "", nil, false, err
	}
	if u.IsAdmin {
		return name, d, true, nil
	}
	if d == nil || d.OwnerUserID != u.ID {
		return "", nil, false, httpapi.ErrNotFound
	}
	return name, d, false, nil
}

func (s *service) getDomain(w http.ResponseWriter, r *http.Request) error {
	name, _, _, err := s.domainFor(r)
	if err != nil {
		return err
	}
	rep, err := s.loadReport(r.Context(), kindDomain, name)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"report": rep})
	return nil
}

func (s *service) runDomain(w http.ResponseWriter, r *http.Request) error {
	name, d, admin, err := s.domainFor(r)
	if err != nil {
		return err
	}
	if !admin {
		now := time.Now()
		if v, ok := s.throttle.Load(name); ok && now.Sub(v.(time.Time)) < 15*time.Second {
			return &httpapi.Error{Status: http.StatusTooManyRequests, Code: "rate_limited",
				Message: "Please wait a few seconds before checking again.", RetryAfter: 15 * time.Second}
		}
		s.throttle.Store(name, now)
	}
	ctx, cancel := runContext(r)
	defer cancel()
	rep := s.CheckDomain(ctx, name, d)
	// Cache only domains hosted here; ad-hoc checks of foreign names are not kept.
	if d != nil {
		if err := s.saveReport(ctx, kindDomain, rep); err != nil {
			return err
		}
	}
	httpapi.JSON(w, http.StatusOK, rep)
	return nil
}

func (s *service) getBlocklists(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	run, err := s.latestRun(ctx)
	if err != nil {
		return err
	}
	ls, err := s.listings(ctx, 100)
	if err != nil {
		return err
	}
	running := !s.dnsblMu.TryLock()
	if !running {
		s.dnsblMu.Unlock()
	}
	interval := ""
	if s.interval > 0 {
		interval = s.interval.String()
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{
		"settings": s.blocklistSettings(ctx),
		"defaults": BlocklistSettings{IPLists: DefaultIPLists, DomainLists: DefaultDomainLists},
		"latest":   run, "listings": ls, "running": running, "interval": interval,
	})
	return nil
}

func (s *service) runBlocklists(w http.ResponseWriter, r *http.Request) error {
	ctx, cancel := runContext(r)
	defer cancel()
	run, err := s.RunBlocklists(ctx)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, run)
	return nil
}

func (s *service) getHistory(w http.ResponseWriter, r *http.Request) error {
	limit := 48
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return httpapi.BadRequest("bad_limit", "limit must be a positive number.")
		}
		limit = min(n, 2200)
	}
	h, err := s.runHistory(r.Context(), limit)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, h)
	return nil
}

func cleanZones(in []string, field string, fields map[string]string) []string {
	out := []string{}
	for _, z := range in {
		z = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(z), "."))
		if z == "" {
			continue
		}
		if n, err := normalizeDomain(z); err != nil || n != z {
			fields[field] = "\"" + z + "\" is not a valid list name."
			continue
		}
		if !slices.Contains(out, z) {
			out = append(out, z)
		}
	}
	if len(out) > 50 {
		fields[field] = "At most 50 lists."
	}
	return out
}

func (s *service) putSettings(w http.ResponseWriter, r *http.Request) error {
	var in BlocklistSettings
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	fields := map[string]string{}
	set := BlocklistSettings{IPLists: cleanZones(in.IPLists, "ipLists", fields), DomainLists: cleanZones(in.DomainLists, "domainLists", fields)}
	if len(fields) > 0 {
		return httpapi.Invalid(fields)
	}
	raw, _ := json.Marshal(set)
	if err := s.st.SetSetting(r.Context(), settingsKey, string(raw)); err != nil {
		return err
	}
	u := httpapi.UserFrom(r.Context())
	_ = s.st.Audit(r.Context(), store.AuditEntry{UserID: u.ID, Actor: "web", Action: "diagnostics.dnsbl_settings"})
	httpapi.JSON(w, http.StatusOK, set)
	return nil
}
