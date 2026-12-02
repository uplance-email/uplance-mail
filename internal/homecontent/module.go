// Package homecontent stores the editable words of the public homepage
// (web/src/features/home) and serves them. Owner: the home feature, together
// with web/src/features/home and web/src/features/admin/home.
//
// Routes:
//
//	GET /api/public/home   public, no session: Content (sections, de, en), the
//	                       saved content or the built-in defaults
//	GET /api/admin/home    admin: {content, defaults, icons, customized, updatedAt}
//	PUT /api/admin/home    admin: Content → the same as GET /api/admin/home; audited
//
// Settings: "home.content" ({...Content, updatedAt}). No setting = the
// defaults (defaults.json). Text is plain and one line: no "<" or ">", no
// control characters; links are https only; feature icons come from Icons.
//
// The public answer is computed once and served from memory until the next
// save (or CacheTTL); browsers revalidate it with an ETag. Each client (IPv4
// address or IPv6 /64, in memory only) may ask 60 times a minute.
package homecontent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/auth"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// Setting holds the saved content.
const Setting = "home.content"

// CacheTTL is how long the public answer is served from memory at most.
const CacheTTL = 5 * time.Minute

var limit = auth.Limit{Max: 60, Window: time.Minute}

// AdminDTO is the answer of both admin routes.
type AdminDTO struct {
	Content    Content    `json:"content"`
	Defaults   Content    `json:"defaults"`
	Icons      []string   `json:"icons"`
	Customized bool       `json:"customized"`
	UpdatedAt  *time.Time `json:"updatedAt"`
}

type stored struct {
	Content
	UpdatedAt time.Time `json:"updatedAt"`
}

func init() {
	app.Register(app.Module{
		Name: "homecontent",
		Init: func(a *app.App) error {
			s := &service{a: a, now: time.Now}
			a.API.Public("GET /api/public/home", s.getPublic)
			a.API.Admin("GET /api/admin/home", s.getAdmin)
			a.API.Admin("PUT /api/admin/home", s.put)
			return nil
		},
	})
}

type service struct {
	a   *app.App
	now func() time.Time

	mu      sync.Mutex
	body    []byte // the public JSON
	etag    string
	expires time.Time
}

// load returns the effective content: the saved one, or the defaults when
// nothing (or nothing valid) is saved.
func (s *service) load(ctx context.Context) (c Content, saved *time.Time, err error) {
	v, ok, err := s.a.Store.GetSetting(ctx, Setting)
	if err != nil || !ok {
		return Defaults(), nil, err
	}
	var st stored
	if err := json.Unmarshal([]byte(v), &st); err != nil {
		s.a.Log.Warn("homecontent: bad stored content", "err", err)
		return Defaults(), nil, nil
	}
	if fields := st.Content.Normalize(); fields != nil {
		s.a.Log.Warn("homecontent: stored content no longer valid, using defaults", "fields", len(fields))
		return Defaults(), nil, nil
	}
	t := st.UpdatedAt.UTC()
	return st.Content, &t, nil
}

func (s *service) getPublic(w http.ResponseWriter, r *http.Request) error {
	if _, ok := s.a.Auth.Take("publichome:"+auth.ClientKey(s.a.API.ClientIP(r)), limit); !ok {
		return &auth.RateLimitedError{RetryAfter: limit.Window}
	}
	body, etag, err := s.public(r.Context())
	if err != nil {
		return err
	}
	h := w.Header()
	h.Set("Cache-Control", "no-cache")
	h.Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return nil
	}
	h.Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
	return nil
}

// public returns the cached public JSON, recomputing it when stale.
func (s *service) public(ctx context.Context) ([]byte, string, error) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.body != nil && now.Before(s.expires) {
		return s.body, s.etag, nil
	}
	c, _, err := s.load(ctx)
	if err != nil {
		return nil, "", err
	}
	b, err := json.Marshal(c)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(b)
	s.body, s.etag, s.expires = b, `"`+hex.EncodeToString(sum[:12])+`"`, now.Add(CacheTTL)
	return s.body, s.etag, nil
}

func (s *service) invalidate() {
	s.mu.Lock()
	s.body, s.etag = nil, ""
	s.mu.Unlock()
}

func (s *service) adminDTO(ctx context.Context) (AdminDTO, error) {
	c, at, err := s.load(ctx)
	if err != nil {
		return AdminDTO{}, err
	}
	return AdminDTO{Content: c, Defaults: Defaults(), Icons: Icons, Customized: at != nil, UpdatedAt: at}, nil
}

func (s *service) getAdmin(w http.ResponseWriter, r *http.Request) error {
	d, err := s.adminDTO(r.Context())
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.JSON(w, http.StatusOK, d)
	return nil
}

func (s *service) put(w http.ResponseWriter, r *http.Request) error {
	var in Content
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if fields := in.Normalize(); fields != nil {
		return httpapi.Invalid(fields)
	}
	ctx := r.Context()
	b, err := json.Marshal(stored{Content: in, UpdatedAt: s.now().UTC().Truncate(time.Second)})
	if err != nil {
		return err
	}
	if err := s.a.Store.SetSetting(ctx, Setting, string(b)); err != nil {
		return err
	}
	s.invalidate()
	e := store.AuditEntry{Actor: "web", Action: "home.update", Target: Setting, Detail: map[string]any{
		"sections": in.Sections,
		"features": map[string]int{"de": len(in.DE.Features), "en": len(in.EN.Features)},
		"links":    map[string]int{"de": len(in.DE.Links), "en": len(in.EN.Links)},
	}}
	if u := httpapi.UserFrom(ctx); u != nil {
		e.UserID = u.ID
	}
	if err := s.a.Store.Audit(ctx, e); err != nil {
		s.a.Log.Warn("homecontent: audit", "err", err)
	}
	d, err := s.adminDTO(ctx)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, d)
	return nil
}
