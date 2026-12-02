package homecontent_test

import (
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/homecontent"
)

const pw = "correct horse battery staple"

type fixture struct {
	env   *apptest.Env
	anon  *apptest.Client
	user  *apptest.Client
	admin *apptest.Client
}

func setup(t *testing.T) *fixture {
	t.Helper()
	env := apptest.Start(t)
	env.Domain("uplance.test")
	env.Admin("admin@uplance.test", pw)
	env.User("user@uplance.test", pw)
	return &fixture{env: env, anon: env.Client(), user: env.Login("user@uplance.test", pw), admin: env.Login("admin@uplance.test", pw)}
}

// The public answer has exactly the documented shape, defaults when unsaved.
func TestPublicShape(t *testing.T) {
	f := setup(t)
	var raw map[string]json.RawMessage
	if st := f.anon.Get("/api/public/home", &raw); st != http.StatusOK {
		t.Fatalf("GET: %d", st)
	}
	if len(raw) != 3 || raw["sections"] == nil || raw["de"] == nil || raw["en"] == nil {
		t.Fatalf("fields: %v", keys(raw))
	}
	for _, lang := range []string{"de", "en"} {
		var l map[string]json.RawMessage
		if err := json.Unmarshal(raw[lang], &l); err != nil {
			t.Fatal(err)
		}
		if got := keys(l); !reflect.DeepEqual(got, []string{"features", "hero", "links", "steps"}) {
			t.Errorf("%s fields: %v", lang, got)
		}
	}
	var c homecontent.Content
	f.anon.Get("/api/public/home", &c)
	if !reflect.DeepEqual(c, homecontent.Defaults()) {
		t.Fatal("unsaved content should be the defaults")
	}
	if len(c.DE.Steps) != homecontent.NumSteps || len(c.EN.Steps) != homecontent.NumSteps {
		t.Fatal("defaults need four steps per language")
	}
	if fields := c.Normalize(); fields != nil {
		t.Fatalf("defaults do not validate: %v", fields)
	}
}

func TestAdminOnly(t *testing.T) {
	f := setup(t)
	c := homecontent.Defaults()
	for name, cl := range map[string]*apptest.Client{"anon": f.anon, "user": f.user} {
		if st := cl.Get("/api/admin/home", nil); st != http.StatusUnauthorized && st != http.StatusForbidden {
			t.Errorf("%s GET: %d", name, st)
		}
		if st := cl.Put("/api/admin/home", c, nil); st != http.StatusUnauthorized && st != http.StatusForbidden {
			t.Errorf("%s PUT: %d", name, st)
		}
	}
	if st := f.user.Put("/api/public/home", c, nil); st != http.StatusMethodNotAllowed && st != http.StatusNotFound {
		t.Errorf("PUT on the public route: %d", st)
	}
}

func TestSaveAndServe(t *testing.T) {
	f := setup(t)
	var d homecontent.AdminDTO
	if st := f.admin.Get("/api/admin/home", &d); st != http.StatusOK || d.Customized || len(d.Icons) == 0 {
		t.Fatalf("GET: %d %+v", st, d.Customized)
	}
	c := d.Content
	c.EN.Hero.Title = "  Mail, privately.  "
	c.Sections.Status = false
	c.DE.Features = c.DE.Features[:2]
	c.EN.Links = append(c.EN.Links, homecontent.Link{Label: "Blog", URL: "https://blog.uplance.test/"})
	if st := f.admin.Put("/api/admin/home", c, &d); st != http.StatusOK {
		t.Fatalf("PUT: %d", st)
	}
	if !d.Customized || d.UpdatedAt == nil || d.Content.EN.Hero.Title != "Mail, privately." {
		t.Fatalf("after PUT: %+v", d)
	}
	var pub homecontent.Content
	f.anon.Get("/api/public/home", &pub)
	if pub.EN.Hero.Title != "Mail, privately." || pub.Sections.Status || len(pub.DE.Features) != 2 || len(pub.EN.Links) != 3 {
		t.Fatalf("public after save: %+v", pub)
	}
	if !reflect.DeepEqual(d.Defaults, homecontent.Defaults()) {
		t.Fatal("defaults changed by a save")
	}
}

func TestETag(t *testing.T) {
	f := setup(t)
	req, _ := http.NewRequest(http.MethodGet, f.env.URL+"/api/public/home", nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	etag := res.Header.Get("ETag")
	if etag == "" {
		t.Fatal("no ETag")
	}
	req.Header.Set("If-None-Match", etag)
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNotModified {
		t.Fatalf("revalidation: %d", res.StatusCode)
	}
}

func TestValidation(t *testing.T) {
	f := setup(t)
	long := strings.Repeat("x", 301)
	cases := []struct {
		field string
		edit  func(c *homecontent.Content)
	}{
		{"de.hero.title", func(c *homecontent.Content) { c.DE.Hero.Title = "" }},
		{"en.hero.title", func(c *homecontent.Content) { c.EN.Hero.Title = "<script>alert(1)</script>" }},
		{"en.hero.text", func(c *homecontent.Content) { c.EN.Hero.Text = long }},
		{"de.hero.primary", func(c *homecontent.Content) { c.DE.Hero.Primary = "Line\nbreak" }},
		{"de.steps", func(c *homecontent.Content) { c.DE.Steps = c.DE.Steps[:3] }},
		{"en.steps.2.text", func(c *homecontent.Content) { c.EN.Steps[2].Text = "" }},
		{"de.features.0.icon", func(c *homecontent.Content) { c.DE.Features[0].Icon = "logo" }},
		{"en.features.1.icon", func(c *homecontent.Content) { c.EN.Features[1].Icon = "../x" }},
		{"en.features.1.title", func(c *homecontent.Content) { c.EN.Features[1].Title = strings.Repeat("y", 61) }},
		{"en.features", func(c *homecontent.Content) {
			for len(c.EN.Features) <= homecontent.MaxFeatures {
				c.EN.Features = append(c.EN.Features, c.EN.Features[0])
			}
		}},
		{"de.links.0.url", func(c *homecontent.Content) { c.DE.Links[0].URL = "http://discord.gg/x" }},
		{"de.links.0.url", func(c *homecontent.Content) { c.DE.Links[0].URL = "javascript:alert(1)" }},
		{"de.links.0.url", func(c *homecontent.Content) { c.DE.Links[0].URL = "https:evil" }},
		{"de.links.0.url", func(c *homecontent.Content) { c.DE.Links[0].URL = "https://user:pw@example.com/" }},
		{"en.links.1.label", func(c *homecontent.Content) { c.EN.Links[1].Label = " " }},
		{"en.links", func(c *homecontent.Content) {
			for len(c.EN.Links) <= homecontent.MaxLinks {
				c.EN.Links = append(c.EN.Links, c.EN.Links[0])
			}
		}},
	}
	for _, tc := range cases {
		c := homecontent.Defaults()
		tc.edit(&c)
		var e apptest.APIError
		st := f.admin.Do(http.MethodPut, "/api/admin/home", c, nil, &e)
		if st != http.StatusUnprocessableEntity || e.Error.Fields[tc.field] == "" {
			t.Errorf("%s: want 422 on it, got %d %+v", tc.field, st, e.Error)
		}
	}
	var d homecontent.AdminDTO
	f.admin.Get("/api/admin/home", &d)
	if d.Customized {
		t.Fatal("invalid writes must not be stored")
	}
}

func TestRateLimited(t *testing.T) {
	f := setup(t)
	for range 80 {
		if f.anon.Get("/api/public/home", nil) == http.StatusTooManyRequests {
			return
		}
	}
	t.Fatal("80 requests in a row were never rate limited")
}

// The web page's fallback copy must equal the server's defaults.
func TestWebDefaultsMatch(t *testing.T) {
	web, err := os.ReadFile(filepath.Join("..", "..", "web", "src", "features", "home", "defaults.json"))
	if err != nil {
		t.Skip("web sources not present:", err)
	}
	var w homecontent.Content
	if err := json.Unmarshal(web, &w); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(w, homecontent.Defaults()) {
		t.Fatal("web/src/features/home/defaults.json differs from internal/homecontent/defaults.json")
	}
}

func keys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }
