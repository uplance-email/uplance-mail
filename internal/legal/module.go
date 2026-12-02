// Package legal serves the operator data behind the legal pages (Impressum,
// Datenschutzerklärung, Nutzungsbedingungen): who runs the service, where,
// and how to reach them. The texts themselves live in the web app
// (web/src/features/legal); this package only stores the facts an admin
// types in, so nothing is ever invented. Owner: the legal feature, together
// with web/src/features/legal and web/src/features/admin/legal.
//
// Routes:
//
//	GET /api/legal          public, no session: {operator, configured, updatedAt, hostRamOnly, davSealed, onionHost,
//	                        onion, clearnetUrl}
//	GET /api/admin/legal    the same for the admin form
//	PUT /api/admin/legal    {name, representative, street, postalCode, city, country, email, phone,
//	                         vatId, register, contentResponsible, privacyEmail,
//	                         supervisoryAuthority, supervisoryAuthorityUrl}
//
// The transparency page (warrant canary, authority requests) and
// /.well-known/security.txt are in transparency.go.
//
//	GET /api/legal/licenses public: the Go modules we ship with their licence
//	                        texts (licenses.go, the /licenses page).
//
// Settings: "legal.operator" (Operator JSON). Every field is a single line
// of plain text; markup characters are refused rather than escaped, so the
// pages can print them verbatim. "configured" is true once name, address and
// email are filled in; until then the pages show "Angaben werden ergänzt".
//
// Environment: UPLANCEMAIL_HOST_RAM_ONLY=1 says the host runs the mail
// server from memory with the data on an encrypted volume ("hostRamOnly").
// Only then do the pages say so; without it they describe an ordinary
// server. Set it only when the host really is set up that way.
//
// "davSealed" is the instance setting "dav.seal" (internal/dav): contacts
// and calendars are sealed (docs/E2EE.md, stage D phase 3). The privacy
// policy and the whitepaper describe them as sealed only while it is on.
//
// Over the onion service (httpapi.IsOnion) the operator's identity is never
// served: "operator" is empty and "configured" false, "onion" is true, and
// the web app links the legal pages to "clearnetUrl" (the public URL)
// instead. Saving the operator data over Tor is refused, so an admin form
// shown empty there cannot wipe it.
package legal

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"uplancemail/internal/app"
	"uplancemail/internal/dav"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// SettingOperator holds the Operator JSON.
const SettingOperator = "legal.operator"

// EnvHostRAMOnly switches the RAM-only / encrypted-volume statements on.
const EnvHostRAMOnly = "UPLANCEMAIL_HOST_RAM_ONLY"

func init() {
	app.Register(app.Module{
		Name: "legal",
		Init: func(a *app.App) error {
			h := &handlers{a: a, st: a.Store}
			a.API.Public("GET /api/legal", h.get)
			a.API.Admin("GET /api/admin/legal", h.get)
			a.API.Admin("PUT /api/admin/legal", h.put)
			// transparency.go
			a.API.Public("GET /api/legal/transparency", h.getTransparency)
			a.API.Admin("GET /api/admin/legal/transparency", h.getTransparency)
			a.API.Admin("PUT /api/admin/legal/transparency", h.putTransparency)
			a.API.Public("GET /.well-known/security.txt", h.securityTxt)
			// licenses.go
			a.API.Public("GET /api/legal/licenses", h.getLicenses)
			return nil
		},
	})
}

// Operator is who runs the service (Diensteanbieter / Verantwortlicher).
type Operator struct {
	Name                    string `json:"name"`                    // person or company incl. legal form
	Representative          string `json:"representative"`          // vertreten durch (companies)
	Street                  string `json:"street"`                  // street and number
	PostalCode              string `json:"postalCode"`              //
	City                    string `json:"city"`                    //
	Country                 string `json:"country"`                 // default "Deutschland" in the pages
	Email                   string `json:"email"`                   // contact address
	Phone                   string `json:"phone"`                   // optional
	VATID                   string `json:"vatId"`                   // USt-IdNr. per § 27a UStG, optional
	Register                string `json:"register"`                // Registergericht and number, optional
	ContentResponsible      string `json:"contentResponsible"`      // § 18 Abs. 2 MStV, name and address; default: Name
	PrivacyEmail            string `json:"privacyEmail"`            // data protection contact; default: Email
	SupervisoryAuthority    string `json:"supervisoryAuthority"`    // competent data protection authority
	SupervisoryAuthorityURL string `json:"supervisoryAuthorityUrl"` // https link to it
}

// DTO is the response of both GET routes.
type DTO struct {
	Operator   Operator   `json:"operator"`
	Configured bool       `json:"configured"`
	UpdatedAt  *time.Time `json:"updatedAt"`
	// HostRAMOnly: the mail server runs from memory only and the data sits
	// on an encrypted volume (EnvHostRAMOnly). False = an ordinary server.
	HostRAMOnly bool `json:"hostRamOnly"`
	// DavSealed: contacts and calendars of accounts with a key are sealed
	// (the setting dav.SettingSeal is "1").
	DavSealed bool `json:"davSealed"`
	// OnionHost: the .onion name of the onion service when this instance
	// runs one (UPLANCEMAIL_ONION_ADDR and UPLANCEMAIL_ONION_HOST set,
	// internal/app/onion.go); "" otherwise. Public anyway (Onion-Location).
	OnionHost string `json:"onionHost"`
	// Onion: this request came through the onion service; Operator is
	// empty then (never served over Tor).
	Onion bool `json:"onion"`
	// ClearnetURL is the public origin (UPLANCEMAIL_PUBLIC_URL, else https://
	// the hostname; no trailing slash) the onion pages
	// link the legal pages to.
	ClearnetURL string `json:"clearnetUrl"`
}

// errOnion refuses saving the operator data over Tor.
var errOnion = httpapi.Forbidden("onion_not_supported", "The legal data cannot be edited over the Tor network – please use the clearnet site.")

// forRequest strips the operator's identity from an onion request's answer.
func (h *handlers) forRequest(r *http.Request, d DTO) DTO {
	d.ClearnetURL = h.baseURL()
	if httpapi.IsOnion(r) {
		d.Onion = true
		d.Operator = Operator{}
		d.Configured = false
		d.UpdatedAt = nil
	}
	return d
}

type stored struct {
	Operator
	UpdatedAt time.Time `json:"updatedAt"`
}

type handlers struct {
	a  *app.App
	st *store.Store
}

func (h *handlers) hostRAMOnly() bool {
	return strings.TrimSpace(h.a.Cfg.Getenv(EnvHostRAMOnly)) == "1"
}

func (h *handlers) davSealed(ctx context.Context) (bool, error) {
	v, _, err := h.st.GetSetting(ctx, dav.SettingSeal)
	return strings.TrimSpace(v) == "1", err
}

// onionHost is the instance's .onion name while the onion listener is
// configured, else "".
func (h *handlers) onionHost() string {
	addr := strings.TrimSpace(h.a.Cfg.Getenv("UPLANCEMAIL_ONION_ADDR"))
	name := strings.ToLower(strings.TrimSpace(h.a.Cfg.Getenv("UPLANCEMAIL_ONION_HOST")))
	if addr == "" || addr == "off" || !strings.HasSuffix(name, ".onion") || strings.ContainsAny(name, "/:@ ") {
		return ""
	}
	return name
}

func (h *handlers) load(ctx context.Context) (DTO, error) {
	host := DTO{HostRAMOnly: h.hostRAMOnly(), OnionHost: h.onionHost()}
	var err error
	if host.DavSealed, err = h.davSealed(ctx); err != nil {
		return host, err
	}
	v, ok, err := h.st.GetSetting(ctx, SettingOperator)
	if err != nil || !ok {
		return host, err
	}
	var s stored
	if err := json.Unmarshal([]byte(v), &s); err != nil {
		h.a.Log.Warn("legal: bad stored operator data", "err", err)
		return host, nil
	}
	d := DTO{Operator: s.Operator, Configured: s.Operator.configured(), HostRAMOnly: host.HostRAMOnly, DavSealed: host.DavSealed, OnionHost: host.OnionHost}
	if !s.UpdatedAt.IsZero() {
		t := s.UpdatedAt.UTC()
		d.UpdatedAt = &t
	}
	return d, nil
}

func (h *handlers) get(w http.ResponseWriter, r *http.Request) error {
	d, err := h.load(r.Context())
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-cache")
	// The same URL answers differently on the onion host: no shared caching
	// across the two.
	w.Header().Add("Vary", "Host")
	httpapi.JSON(w, http.StatusOK, h.forRequest(r, d))
	return nil
}

func (h *handlers) put(w http.ResponseWriter, r *http.Request) error {
	if httpapi.IsOnion(r) {
		return errOnion
	}
	var in Operator
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if fields := in.normalize(); len(fields) > 0 {
		return httpapi.Invalid(fields)
	}
	ctx := r.Context()
	if in == (Operator{}) {
		if err := h.st.DeleteSetting(ctx, SettingOperator); err != nil {
			return err
		}
	} else {
		b, err := json.Marshal(stored{Operator: in, UpdatedAt: time.Now().UTC().Truncate(time.Second)})
		if err != nil {
			return err
		}
		if err := h.st.SetSetting(ctx, SettingOperator, string(b)); err != nil {
			return err
		}
	}
	e := store.AuditEntry{Actor: "web", Action: "legal.update", Target: SettingOperator,
		Detail: map[string]any{"configured": in.configured()}}
	if u := httpapi.UserFrom(ctx); u != nil {
		e.UserID = u.ID
	}
	if err := h.st.Audit(ctx, e); err != nil {
		h.a.Log.Warn("legal: audit", "err", err)
	}
	d, err := h.load(ctx)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, h.forRequest(r, d))
	return nil
}

func (o Operator) configured() bool {
	return o.Name != "" && o.Street != "" && o.PostalCode != "" && o.City != "" && o.Email != ""
}

var (
	vatRE   = regexp.MustCompile(`^[A-Z]{2}[0-9A-Z+*]{2,12}$`)
	phoneRE = regexp.MustCompile(`^\+?[0-9 ()/.-]{4,30}$`)
)

// normalize trims every field and returns per-field errors (JSON names).
func (o *Operator) normalize() map[string]string {
	errs := map[string]string{}
	text := func(name string, p *string, max int) {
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
	text("name", &o.Name, 200)
	text("representative", &o.Representative, 200)
	text("street", &o.Street, 200)
	text("postalCode", &o.PostalCode, 20)
	text("city", &o.City, 100)
	text("country", &o.Country, 100)
	text("email", &o.Email, 254)
	text("phone", &o.Phone, 40)
	text("vatId", &o.VATID, 20)
	text("register", &o.Register, 200)
	text("contentResponsible", &o.ContentResponsible, 300)
	text("privacyEmail", &o.PrivacyEmail, 254)
	text("supervisoryAuthority", &o.SupervisoryAuthority, 300)
	text("supervisoryAuthorityUrl", &o.SupervisoryAuthorityURL, 500)

	email := func(name, v string) {
		if v == "" || errs[name] != "" {
			return
		}
		if a, err := mail.ParseAddress(v); err != nil || a.Address != v || a.Name != "" {
			errs[name] = "Enter a plain email address"
		}
	}
	email("email", o.Email)
	email("privacyEmail", o.PrivacyEmail)
	if o.Phone != "" && errs["phone"] == "" && !phoneRE.MatchString(o.Phone) {
		errs["phone"] = "Digits, spaces and + ( ) / - only"
	}
	if o.VATID != "" && errs["vatId"] == "" {
		o.VATID = strings.ToUpper(strings.ReplaceAll(o.VATID, " ", ""))
		if !vatRE.MatchString(o.VATID) {
			errs["vatId"] = "Use the format DE123456789"
		}
	}
	if v := o.SupervisoryAuthorityURL; v != "" && errs["supervisoryAuthorityUrl"] == "" {
		if u, err := url.Parse(v); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			errs["supervisoryAuthorityUrl"] = "Enter an https:// link"
		}
	}
	// A partly filled imprint is fine while editing, but the address has to
	// be complete once any part of it is given.
	if o.Street != "" || o.PostalCode != "" || o.City != "" {
		for name, v := range map[string]string{"street": o.Street, "postalCode": o.PostalCode, "city": o.City} {
			if v == "" && errs[name] == "" {
				errs[name] = "Required for a complete address"
			}
		}
	}
	return errs
}
