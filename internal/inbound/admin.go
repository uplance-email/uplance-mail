package inbound

import (
	"encoding/json"
	"net/http"
	"strconv"

	"uplancemail/internal/app"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// Admin API:
//
//	GET /api/admin/inbound/settings          -> settingsDTO
//	PUT /api/admin/inbound/settings          <- Settings (full replacement) -> settingsDTO
//	GET /api/admin/inbound/stats?days=14     -> {"items":[DayStats...]} newest first (1-90 days); moderators too

// settingsDTO is the settings plus read-only facts about the environment.
type settingsDTO struct {
	*Settings
	Resolver     string  `json:"resolver"` // "system", the UPLANCEMAIL_INBOUND_DNS_SERVER address, or "offline"
	DefaultDNSBL []DNSBL `json:"defaultDnsbl"`
}

func (s *service) dto() settingsDTO {
	res := "system"
	if v := s.getenv(envDNSServer); v != "" {
		res = v
	}
	if s.dns == nil {
		res = "offline"
	}
	return settingsDTO{Settings: s.settings(), Resolver: res, DefaultDNSBL: DefaultDNSBL}
}

func (s *service) routes(a *app.App) {
	a.API.Admin("GET /api/admin/inbound/settings", func(w http.ResponseWriter, r *http.Request) error {
		httpapi.JSON(w, http.StatusOK, s.dto())
		return nil
	})
	a.API.Admin("PUT /api/admin/inbound/settings", func(w http.ResponseWriter, r *http.Request) error {
		in := defaultSettings(s.getenv)
		if err := httpapi.Decode(w, r, in); err != nil {
			return err
		}
		if errs := in.normalize(); errs != nil {
			return httpapi.Invalid(errs)
		}
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		if err := s.st.SetSetting(r.Context(), settingsKey, string(raw)); err != nil {
			return err
		}
		s.setSettings(in)
		u := httpapi.UserFrom(r.Context())
		_ = s.st.Audit(r.Context(), store.AuditEntry{UserID: u.ID, Actor: "web", Action: "inbound.settings"})
		httpapi.JSON(w, http.StatusOK, s.dto())
		return nil
	})
	// Inbound numbers help moderators judge abuse (store/staff.go).
	a.API.Staff(store.PermModerate, "GET /api/admin/inbound/stats", func(w http.ResponseWriter, r *http.Request) error {
		days := 14
		if v := r.URL.Query().Get("days"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 90 {
				return httpapi.Invalid(map[string]string{"days": "must be 1-90"})
			}
			days = n
		}
		items, err := s.stats.days(r.Context(), days)
		if err != nil {
			return err
		}
		httpapi.JSON(w, http.StatusOK, map[string]any{"items": items})
		return nil
	})
}
