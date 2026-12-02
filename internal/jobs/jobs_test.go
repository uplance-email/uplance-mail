package jobs_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/jobs"
	_ "uplancemail/internal/notify" // the alert for a new application
	"uplancemail/internal/store"
)

const pw = "correct horse battery staple"

type fixture struct {
	env               *apptest.Env
	anon, user, admin *apptest.Client
}

func setup(t *testing.T) *fixture {
	t.Helper()
	env := apptest.Start(t)
	env.Domain("uplance.test")
	env.Admin("admin@uplance.test", pw)
	env.User("user@uplance.test", pw)
	return &fixture{env: env, anon: env.Client(), user: env.Login("user@uplance.test", pw), admin: env.Login("admin@uplance.test", pw)}
}

type adminPosting struct {
	ID             int64  `json:"id"`
	Slug           string `json:"slug"`
	Title          string `json:"title"`
	Body           string `json:"body"`
	Status         string `json:"status"`
	EmploymentType string `json:"employmentType"`
	Workplace      string `json:"workplace"`
	PublishedAt    *int64 `json:"publishedAt"`
	CreatedAt      int64  `json:"createdAt"`
	UpdatedAt      int64  `json:"updatedAt"`
	Applications   struct {
		Total int64 `json:"total"`
		New   int64 `json:"new"`
	} `json:"applications"`
}

type publicItem struct {
	Slug        string `json:"slug"`
	Title       string `json:"title"`
	Summary     string `json:"summary"`
	Body        string `json:"body"`
	PublishedAt int64  `json:"publishedAt"`
}

type application struct {
	ID        int64    `json:"id"`
	PostingID int64    `json:"postingId"`
	Name      string   `json:"name"`
	Email     string   `json:"email"`
	Links     []string `json:"links"`
	Message   string   `json:"message"`
	Status    string   `json:"status"`
	Note      string   `json:"note"`
	CreatedAt int64    `json:"createdAt"`
	UpdatedAt int64    `json:"updatedAt"`
}

func posting(title, status string) map[string]any {
	return map[string]any{"title": title, "team": "Engineering", "location": "Berlin", "employmentType": "full_time",
		"workplace": "remote", "summary": "Short summary", "body": "What you do.\n\n- Go\n- SQLite", "status": status}
}

func (f *fixture) create(t *testing.T, in map[string]any) adminPosting {
	t.Helper()
	var p adminPosting
	var e apptest.APIError
	if st := f.admin.Do(http.MethodPost, "/api/admin/jobs", in, &p, &e); st != http.StatusCreated {
		t.Fatalf("create: %d %+v", st, e)
	}
	return p
}

func applyBody(email string) map[string]any {
	return map[string]any{"name": "Ada Lovelace", "email": email, "links": []string{"https://example.com/cv.pdf", ""},
		"message": "I would love to join.", "consent": true, "website": ""}
}

func (f *fixture) apply(c *apptest.Client, slug string, body map[string]any) (int, apptest.APIError) {
	var e apptest.APIError
	st := c.Do(http.MethodPost, "/api/public/jobs/"+slug+"/apply", body, nil, &e)
	return st, e
}

// forwardedFor sends every request as if from ip (loopback is a trusted
// proxy in tests, so the server believes X-Forwarded-For).
type forwardedFor struct {
	ip   string
	next http.RoundTripper
}

func (t forwardedFor) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Forwarded-For", t.ip)
	return t.next.RoundTrip(r)
}

// from is an anonymous client at ip, with its own per-client limit.
func (f *fixture) from(ip string) *apptest.Client {
	c := f.env.Client()
	c.HTTP.Transport = forwardedFor{ip: ip, next: http.DefaultTransport}
	return c
}

type alert struct {
	Kind, Title, Body, Link string
	Count                   int
}

// alerts waits until the admin has at least n alerts of kind and returns them.
func (f *fixture) alerts(t *testing.T, kind string, n int) []alert {
	t.Helper()
	var out []alert
	deadline := time.Now().Add(5 * time.Second)
	for {
		var page struct{ Items []alert }
		f.admin.Get("/api/admin/notifications", &page)
		out = out[:0]
		for _, a := range page.Items {
			if a.Kind == kind {
				out = append(out, a)
			}
		}
		if len(out) >= n || time.Now().After(deadline) {
			return out
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (f *fixture) applications(t *testing.T, id int64) []application {
	t.Helper()
	var out struct{ Applications []application }
	if st := f.admin.Get(fmt.Sprintf("/api/admin/jobs/%d/applications", id), &out); st != http.StatusOK {
		t.Fatalf("applications: %d", st)
	}
	return out.Applications
}

// Admins create postings in every status; the public sees open ones only.
func TestCreateListVisibility(t *testing.T) {
	f := setup(t)
	open := f.create(t, posting("Senior Go Engineer (m/w/d)", "open"))
	if open.Slug != "senior-go-engineer-m-w-d" || open.PublishedAt == nil || open.Status != "open" || open.Body == "" {
		t.Fatalf("open posting %+v", open)
	}
	again := f.create(t, posting("Senior Go Engineer (m/w/d)", "open"))
	if again.Slug != "senior-go-engineer-m-w-d-2" {
		t.Fatalf("second slug %q", again.Slug)
	}
	draft := f.create(t, posting("Draft role", "draft"))
	if draft.PublishedAt != nil {
		t.Fatalf("draft has publishedAt %v", *draft.PublishedAt)
	}
	closed := f.create(t, posting("Closed role", "closed"))

	// An explicit slug that is taken.
	var e apptest.APIError
	in := posting("Other", "draft")
	in["slug"] = open.Slug
	if st := f.admin.Do(http.MethodPost, "/api/admin/jobs", in, nil, &e); st != http.StatusConflict || e.Error.Code != "slug_taken" {
		t.Fatalf("taken slug: %d %+v", st, e)
	}

	var all struct{ Jobs []adminPosting }
	if st := f.admin.Get("/api/admin/jobs", &all); st != http.StatusOK || len(all.Jobs) != 4 {
		t.Fatalf("admin list: %d %+v", st, all)
	}

	var pub struct{ Jobs []publicItem }
	if st := f.anon.Get("/api/public/jobs", &pub); st != http.StatusOK || len(pub.Jobs) != 2 {
		t.Fatalf("public list: %d %+v", st, pub)
	}
	for _, j := range pub.Jobs {
		if j.Body != "" || j.PublishedAt == 0 || j.Summary != "Short summary" {
			t.Fatalf("public item %+v", j)
		}
	}
	var one publicItem
	if st := f.anon.Get("/api/public/jobs/"+open.Slug, &one); st != http.StatusOK || one.Body != open.Body {
		t.Fatalf("public get: %d %+v", st, one)
	}
	for _, slug := range []string{draft.Slug, closed.Slug, "nope"} {
		if st := f.anon.Do(http.MethodGet, "/api/public/jobs/"+slug, nil, nil, &e); st != http.StatusNotFound || e.Error.Code != "not_found" {
			t.Fatalf("hidden %s: %d %+v", slug, st, e)
		}
	}

	// Closing an open posting hides it; publishedAt stays the first opening.
	upd := posting("Senior Go Engineer", "closed")
	var p adminPosting
	if st := f.admin.Put(fmt.Sprintf("/api/admin/jobs/%d", open.ID), upd, &p); st != http.StatusOK {
		t.Fatalf("update: %d", st)
	}
	if p.Slug != open.Slug || p.Title != "Senior Go Engineer" || p.Status != "closed" || p.PublishedAt == nil || *p.PublishedAt != *open.PublishedAt {
		t.Fatalf("updated %+v", p)
	}
	if st := f.anon.Get("/api/public/jobs/"+open.Slug, nil); st != http.StatusNotFound {
		t.Fatalf("closed still public: %d", st)
	}
	// Opening a draft sets publishedAt; a new explicit slug is taken over.
	upd = posting("Draft role", "open")
	upd["slug"] = "draft-role-now-open"
	if st := f.admin.Put(fmt.Sprintf("/api/admin/jobs/%d", draft.ID), upd, &p); st != http.StatusOK || p.PublishedAt == nil || p.Slug != "draft-role-now-open" {
		t.Fatalf("open draft: %d %+v", st, p)
	}
	upd["slug"] = again.Slug
	if st := f.admin.Do(http.MethodPut, fmt.Sprintf("/api/admin/jobs/%d", draft.ID), upd, nil, &e); st != http.StatusConflict || e.Error.Code != "slug_taken" {
		t.Fatalf("update to taken slug: %d %+v", st, e)
	}
	if st := f.admin.Get(fmt.Sprintf("/api/admin/jobs/%d", draft.ID), &p); st != http.StatusOK || p.Slug != "draft-role-now-open" {
		t.Fatalf("get: %d %+v", st, p)
	}
	if st := f.admin.Get("/api/admin/jobs/9999", nil); st != http.StatusNotFound {
		t.Fatalf("missing posting: %d", st)
	}
}

func TestPostingValidation(t *testing.T) {
	f := setup(t)
	var e apptest.APIError
	in := map[string]any{"title": "", "slug": "Bad Slug", "employmentType": "freelance", "workplace": "moon", "status": "open",
		"summary": strings.Repeat("x", jobs.MaxSummary+1), "body": ""}
	if st := f.admin.Do(http.MethodPost, "/api/admin/jobs", in, nil, &e); st != http.StatusBadRequest || e.Error.Code != "invalid" {
		t.Fatalf("invalid posting: %d %+v", st, e)
	}
	want := map[string]string{"title": "required", "slug": "invalid", "employmentType": "invalid", "workplace": "invalid",
		"summary": "too_long", "body": "required"}
	for k, v := range want {
		if e.Error.Fields[k] != v {
			t.Errorf("field %s = %q, want %q (%v)", k, e.Error.Fields[k], v, e.Error.Fields)
		}
	}
	if got := jobs.Slugify("  Größe & Übermut!! "); got != "groesse-uebermut" {
		t.Errorf("slugify: %q", got)
	}
	if got := jobs.Slugify("!!!"); got != "job" {
		t.Errorf("slugify empty: %q", got)
	}
}

// Happy path, honeypot, consent, duplicate, validation, closed posting, and
// the admin alert that names only the posting. Every attempt counts against
// the per-client limit, so each comes from its own address.
func TestApply(t *testing.T) {
	f := setup(t)
	p := f.create(t, posting("Support Engineer", "open"))
	n := 0
	next := func() *apptest.Client { n++; return f.from(fmt.Sprintf("203.0.113.%d", n)) }

	if st, e := f.apply(next(), p.Slug, applyBody("Ada@Example.com")); st != http.StatusCreated {
		t.Fatalf("apply: %d %+v", st, e)
	}
	apps := f.applications(t, p.ID)
	if len(apps) != 1 {
		t.Fatalf("applications %+v", apps)
	}
	a := apps[0]
	if a.Email != "Ada@Example.com" || a.Name != "Ada Lovelace" || len(a.Links) != 1 || a.Links[0] != "https://example.com/cv.pdf" ||
		a.Status != "new" || a.PostingID != p.ID || a.Message != "I would love to join." || a.CreatedAt == 0 {
		t.Fatalf("stored %+v", a)
	}

	// Honeypot: 201, nothing stored.
	b := applyBody("bot@example.com")
	b["website"] = "http://spam.example"
	if st, _ := f.apply(next(), p.Slug, b); st != http.StatusCreated {
		t.Fatalf("honeypot: %d", st)
	}
	// No consent.
	b = applyBody("noconsent@example.com")
	b["consent"] = false
	if st, e := f.apply(next(), p.Slug, b); st != http.StatusBadRequest || e.Error.Code != "consent_required" {
		t.Fatalf("consent: %d %+v", st, e)
	}
	// Validation: fields named.
	b = map[string]any{"name": "", "email": "not-an-address", "links": []string{"http://insecure.example", "https://a.example",
		"https://b.example", "https://c.example", "https://d.example", "https://e.example"},
		"message": strings.Repeat("m", jobs.MaxMessage+1), "consent": true}
	st, e := f.apply(next(), p.Slug, b)
	if st != http.StatusBadRequest || e.Error.Code != "invalid" || e.Error.Fields["name"] != "required" ||
		e.Error.Fields["email"] != "invalid" || e.Error.Fields["links"] != "too_many" || e.Error.Fields["message"] != "too_long" {
		t.Fatalf("validation: %d %+v", st, e)
	}
	// The message is required, as in the form.
	b = applyBody("nomessage@example.com")
	b["message"] = "  \r\n "
	if st, e := f.apply(next(), p.Slug, b); st != http.StatusBadRequest || e.Error.Fields["message"] != "required" {
		t.Fatalf("empty message: %d %+v", st, e)
	}
	// Addresses that are not plain, or would change a mailto: link.
	for _, addr := range []string{"a b@example.com", "a\tb@example.com", "a\x00b@example.com", "a\u00a0b@example.com", "a\u2028b@example.com",
		"a?cc=x@example.com", "a&b@example.com", "a%40b@example.com", "a/b@example.com", "a@b@example.com", "a@localhost"} {
		b = applyBody(addr)
		if st, e := f.apply(next(), p.Slug, b); st != http.StatusBadRequest || e.Error.Fields["email"] != "invalid" {
			t.Fatalf("address %q: %d %+v", addr, st, e)
		}
	}
	b = applyBody("links@example.com")
	b["links"] = []string{"javascript:alert(1)"}
	if st, e := f.apply(next(), p.Slug, b); st != http.StatusBadRequest || e.Error.Fields["links"] != "invalid" {
		t.Fatalf("bad link: %d %+v", st, e)
	}
	b["links"] = []string{"https://user:secret@example.com/"}
	if st, e := f.apply(next(), p.Slug, b); st != http.StatusBadRequest || e.Error.Fields["links"] != "invalid" {
		t.Fatalf("link with credentials: %d %+v", st, e)
	}
	// Draft and unknown postings take no applications.
	d := f.create(t, posting("Hidden", "draft"))
	for _, slug := range []string{d.Slug, "unknown"} {
		if st, e := f.apply(next(), slug, applyBody("x@example.com")); st != http.StatusNotFound || e.Error.Code != "not_found" {
			t.Fatalf("apply to %s: %d %+v", slug, st, e)
		}
	}
	if n := len(f.applications(t, p.ID)); n != 1 {
		t.Fatalf("%d applications stored, want 1", n)
	}
	var got adminPosting
	if f.admin.Get(fmt.Sprintf("/api/admin/jobs/%d", p.ID), &got); got.Applications.Total != 1 || got.Applications.New != 1 {
		t.Fatalf("counts %+v", got.Applications)
	}

	// The admin alert names the posting, never the applicant.
	items := f.alerts(t, "jobs.application", 1)
	if len(items) != 1 || items[0].Title != "New job application: Support Engineer" || items[0].Link != fmt.Sprintf("/admin/jobs/%d#applications", p.ID) {
		t.Fatalf("alerts %+v", items)
	}
	for _, s := range []string{"Ada", "ada@example.com", "Ada@Example.com", "love to join", "cv.pdf"} {
		if strings.Contains(items[0].Title+items[0].Body, s) {
			t.Fatalf("alert leaks %q: %+v", s, items[0])
		}
	}
	// Nor does the audit log hold what the applicant wrote (checked in TestAdminApplications).
}

// A second application from the same address for the same posting looks
// exactly like a first one (the form must not tell who applied), but
// nothing is stored and no alert is raised.
func TestApplyDuplicate(t *testing.T) {
	f := setup(t)
	p := f.create(t, posting("Duplicate", "open"))
	other := f.create(t, posting("Other role", "open"))
	send := func(c *apptest.Client, slug string, body map[string]any) (int, string) {
		var out map[string]any
		st := c.Do(http.MethodPost, "/api/public/jobs/"+slug+"/apply", body, &out, nil)
		return st, fmt.Sprint(out)
	}
	firstSt, first := send(f.from("198.51.100.1"), p.Slug, applyBody("ada@example.com"))
	if firstSt != http.StatusCreated {
		t.Fatalf("first: %d %s", firstSt, first)
	}
	// Someone else (another client) probes with the same address, in another case.
	b := applyBody("ADA@Example.COM")
	b["name"] = "Prober"
	b["message"] = "Did she apply?"
	if st, out := send(f.from("198.51.100.2"), p.Slug, b); st != firstSt || out != first {
		t.Fatalf("repeat: %d %s, want %d %s", st, out, firstSt, first)
	}
	apps := f.applications(t, p.ID)
	if len(apps) != 1 || apps[0].Name != "Ada Lovelace" || apps[0].Message != "I would love to join." {
		t.Fatalf("stored %+v", apps)
	}
	// The same address may apply for another posting.
	if st, out := send(f.from("198.51.100.3"), other.Slug, applyBody("ada@example.com")); st != http.StatusCreated {
		t.Fatalf("other posting: %d %s", st, out)
	}
	if n := len(f.applications(t, other.ID)); n != 1 {
		t.Fatalf("%d applications for the other posting, want 1", n)
	}
	// One alert per stored application; the repeat raised none.
	items := f.alerts(t, "jobs.application", 2)
	if len(items) != 2 {
		t.Fatalf("alerts %+v", items)
	}
	time.Sleep(200 * time.Millisecond) // give a stray third alert the time to arrive
	for _, a := range f.alerts(t, "jobs.application", 2) {
		if a.Count != 1 {
			t.Fatalf("alert raised again for the repeat: %+v", a)
		}
	}
	// The repeat counts against the client's limit like a real application.
	c := f.from("198.51.100.4")
	for i := range 5 {
		if st, _ := send(c, p.Slug, applyBody("ada@example.com")); st != http.StatusCreated {
			t.Fatalf("repeat %d: %d", i, st)
		}
	}
	if st, _ := f.apply(c, p.Slug, applyBody("new@example.com")); st != http.StatusTooManyRequests {
		t.Fatalf("after five repeats: %d", st)
	}
}

// 5 applications per client and hour; the sixth is refused.
func TestApplyRateLimit(t *testing.T) {
	f := setup(t)
	p := f.create(t, posting("Rate limited", "open"))
	for i := range 5 {
		if st, e := f.apply(f.anon, p.Slug, applyBody(fmt.Sprintf("p%d@example.com", i))); st != http.StatusCreated {
			t.Fatalf("apply %d: %d %+v", i, st, e)
		}
	}
	if st, e := f.apply(f.anon, p.Slug, applyBody("p5@example.com")); st != http.StatusTooManyRequests || e.Error.Code != "rate_limited" {
		t.Fatalf("sixth: %d %+v", st, e)
	}
	if n := len(f.applications(t, p.ID)); n != 5 {
		t.Fatalf("%d stored, want 5", n)
	}
	// Another client is not affected.
	if st, e := f.apply(f.from("192.0.2.7"), p.Slug, applyBody("p6@example.com")); st != http.StatusCreated {
		t.Fatalf("other client: %d %+v", st, e)
	}

	// Refused and malformed attempts count too, before anything is checked:
	// the sixth is refused even though it is valid.
	c := f.from("192.0.2.8")
	bad := applyBody("x@example.com")
	bad["consent"] = false
	for i, body := range []map[string]any{bad, {"name": ""}, bad, bad, {"email": 1}} {
		if st, _ := f.apply(c, p.Slug, body); st != http.StatusBadRequest {
			t.Fatalf("bad attempt %d: %d", i, st)
		}
	}
	if st, e := f.apply(c, p.Slug, applyBody("late@example.com")); st != http.StatusTooManyRequests || e.Error.Code != "rate_limited" {
		t.Fatalf("after five bad attempts: %d %+v", st, e)
	}
	// So do attempts for postings that do not exist.
	c = f.from("192.0.2.9")
	for range 5 {
		if st, _ := f.apply(c, "unknown", applyBody("x@example.com")); st != http.StatusNotFound {
			t.Fatalf("unknown posting: %d", st)
		}
	}
	if st, _ := f.apply(c, p.Slug, applyBody("late2@example.com")); st != http.StatusTooManyRequests {
		t.Fatalf("after five unknown postings: %d", st)
	}
}

// The total limit (setting jobs.apply.per_hour) refuses applications from
// any client once reached, and tells the admins once, not per refusal.
func TestApplyGlobalLimit(t *testing.T) {
	f := setup(t)
	if err := f.env.App.Store.SetSetting(context.Background(), jobs.SettingApplyPerHour, "3"); err != nil {
		t.Fatal(err)
	}
	p := f.create(t, posting("Popular", "open"))
	for i := range 3 {
		if st, e := f.apply(f.from(fmt.Sprintf("2001:db8:%x::1", i+1)), p.Slug, applyBody(fmt.Sprintf("g%d@example.com", i))); st != http.StatusCreated {
			t.Fatalf("apply %d: %d %+v", i, st, e)
		}
	}
	for i := range 3 {
		if st, e := f.apply(f.from(fmt.Sprintf("2001:db8:%x::1", i+10)), p.Slug, applyBody(fmt.Sprintf("late%d@example.com", i))); st != http.StatusTooManyRequests ||
			e.Error.Code != "rate_limited" {
			t.Fatalf("over the total %d: %d %+v", i, st, e)
		}
	}
	// Invalid attempts do not use up the total (nor raise the alert).
	b := applyBody("x@example.com")
	b["consent"] = false
	if st, _ := f.apply(f.from("2001:db8:99::1"), p.Slug, b); st != http.StatusBadRequest {
		t.Fatalf("invalid while limited: %d", st)
	}
	if n := len(f.applications(t, p.ID)); n != 3 {
		t.Fatalf("%d stored, want 3", n)
	}

	items := f.alerts(t, "jobs.apply_limit", 1)
	if len(items) != 1 || items[0].Link != "/admin/jobs" || !strings.Contains(items[0].Body, "3 applications") {
		t.Fatalf("limit alerts %+v", items)
	}
	time.Sleep(200 * time.Millisecond) // give a stray second alert the time to arrive
	if items = f.alerts(t, "jobs.apply_limit", 1); len(items) != 1 || items[0].Count != 1 {
		t.Fatalf("limit alert raised more than once: %+v", items)
	}

	// A higher setting lets applications through again.
	if err := f.env.App.Store.SetSetting(context.Background(), jobs.SettingApplyPerHour, "10"); err != nil {
		t.Fatal(err)
	}
	if st, e := f.apply(f.from("2001:db8:aa::1"), p.Slug, applyBody("again@example.com")); st != http.StatusCreated {
		t.Fatalf("after raising the limit: %d %+v", st, e)
	}
}

func TestAdminApplications(t *testing.T) {
	f := setup(t)
	p := f.create(t, posting("Designer", "open"))
	for _, m := range []string{"a@example.com", "b@example.com"} {
		if st, e := f.apply(f.anon, p.Slug, applyBody(m)); st != http.StatusCreated {
			t.Fatalf("apply: %d %+v", st, e)
		}
	}
	apps := f.applications(t, p.ID)
	if len(apps) != 2 || apps[0].Email != "b@example.com" {
		t.Fatalf("newest first: %+v", apps)
	}
	var a application
	if st := f.admin.Patch(fmt.Sprintf("/api/admin/jobs/applications/%d", apps[0].ID), map[string]any{"status": "reviewing"}, &a); st != http.StatusOK ||
		a.Status != "reviewing" || a.Note != "" {
		t.Fatalf("patch status: %d %+v", st, a)
	}
	if st := f.admin.Patch(fmt.Sprintf("/api/admin/jobs/applications/%d", apps[0].ID), map[string]any{"note": "Secret note text"}, &a); st != http.StatusOK ||
		a.Status != "reviewing" || a.Note != "Secret note text" {
		t.Fatalf("patch note: %d %+v", st, a)
	}
	var e apptest.APIError
	if st := f.admin.Do(http.MethodPatch, fmt.Sprintf("/api/admin/jobs/applications/%d", apps[0].ID), map[string]any{"status": "maybe"}, nil, &e); st != http.StatusBadRequest ||
		e.Error.Code != "invalid" || e.Error.Fields["status"] != "invalid" {
		t.Fatalf("bad status: %d %+v", st, e)
	}
	if st := f.admin.Patch("/api/admin/jobs/applications/9999", map[string]any{"status": "hired"}, nil); st != http.StatusNotFound {
		t.Fatalf("missing application: %d", st)
	}
	var got adminPosting
	if f.admin.Get(fmt.Sprintf("/api/admin/jobs/%d", p.ID), &got); got.Applications.Total != 2 || got.Applications.New != 1 {
		t.Fatalf("counts %+v", got.Applications)
	}
	if st := f.admin.Delete(fmt.Sprintf("/api/admin/jobs/applications/%d", apps[1].ID)); st != http.StatusNoContent {
		t.Fatalf("delete application: %d", st)
	}
	if n := len(f.applications(t, p.ID)); n != 1 {
		t.Fatalf("%d left, want 1", n)
	}

	// Deleting the posting deletes its applications.
	if st := f.admin.Delete(fmt.Sprintf("/api/admin/jobs/%d", p.ID)); st != http.StatusNoContent {
		t.Fatalf("delete posting: %d", st)
	}
	if st := f.admin.Get(fmt.Sprintf("/api/admin/jobs/%d", p.ID), nil); st != http.StatusNotFound {
		t.Fatalf("deleted posting: %d", st)
	}
	st := f.env.App.Store
	var left int
	if err := st.Reader().QueryRow(`SELECT COUNT(*) FROM job_applications`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("applications left: %d %v", left, err)
	}

	// Every write is audited, without what applicants or the team wrote.
	rows, err := st.Reader().Query(`SELECT action, target, detail FROM audit_log WHERE action LIKE 'jobs.%' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var actions []string
	for rows.Next() {
		var action, target string
		var detail *string
		if err := rows.Scan(&action, &target, &detail); err != nil {
			t.Fatal(err)
		}
		actions = append(actions, action)
		if detail != nil {
			for _, s := range []string{"Secret note", "love to join", "example.com", "Ada"} {
				if strings.Contains(*detail, s) {
					t.Fatalf("audit %s leaks %q: %s", action, s, *detail)
				}
			}
		}
	}
	want := "jobs.create jobs.application.update jobs.application.update jobs.application.delete jobs.delete"
	if strings.Join(actions, " ") != want {
		t.Fatalf("audit %v, want %s", actions, want)
	}
}

func TestAccess(t *testing.T) {
	f := setup(t)
	p := f.create(t, posting("Access", "open"))
	ctx := context.Background()
	staff := map[string]*apptest.Client{"user": f.user}
	for _, role := range []string{store.RoleModerator, store.RoleSupport} {
		email := role + "@uplance.test"
		u := f.env.User(email, pw)
		if _, err := f.env.App.Store.SetStaffRole(ctx, u.ID, role); err != nil {
			t.Fatal(err)
		}
		staff[role] = f.env.Login(email, pw)
	}
	routes := []struct{ method, path string }{
		{http.MethodGet, "/api/admin/jobs"},
		{http.MethodPost, "/api/admin/jobs"},
		{http.MethodGet, fmt.Sprintf("/api/admin/jobs/%d", p.ID)},
		{http.MethodPut, fmt.Sprintf("/api/admin/jobs/%d", p.ID)},
		{http.MethodDelete, fmt.Sprintf("/api/admin/jobs/%d", p.ID)},
		{http.MethodGet, fmt.Sprintf("/api/admin/jobs/%d/applications", p.ID)},
		{http.MethodPatch, "/api/admin/jobs/applications/1"},
		{http.MethodDelete, "/api/admin/jobs/applications/1"},
	}
	for _, r := range routes {
		var body any
		if r.method != http.MethodGet && r.method != http.MethodDelete {
			body = posting("x", "draft")
		}
		for who, c := range staff {
			if st := c.Do(r.method, r.path, body, nil, nil); st != http.StatusForbidden {
				t.Errorf("%s %s %s: %d", who, r.method, r.path, st)
			}
		}
		if st := f.anon.Do(r.method, r.path, body, nil, nil); st != http.StatusUnauthorized && st != http.StatusForbidden {
			t.Errorf("anonymous %s %s: %d", r.method, r.path, st)
		}
	}
	if st := f.anon.Get("/api/admin/jobs", nil); st != http.StatusUnauthorized {
		t.Errorf("anonymous list: %d", st)
	}
	// The refused PUT and DELETE changed nothing.
	var got adminPosting
	if st := f.admin.Get(fmt.Sprintf("/api/admin/jobs/%d", p.ID), &got); st != http.StatusOK {
		t.Fatalf("posting deleted by someone without the right: %d", st)
	}
	if got.Title != p.Title || got.Slug != p.Slug || got.Status != p.Status || got.Body != p.Body || got.UpdatedAt != p.UpdatedAt {
		t.Errorf("posting changed by someone without the right: %+v, was %+v", got, p)
	}
}

func TestRetention(t *testing.T) {
	f := setup(t)
	p := f.create(t, posting("Retention", "closed"))
	st, ctx := f.env.App.Store, context.Background()
	now := time.Now()
	day := 24 * time.Hour
	add := func(email, status string, age time.Duration) {
		t.Helper()
		at := now.Add(-age).UnixMilli()
		err := st.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO job_applications (posting_id, name, email, status, created_at, updated_at)
				VALUES (?, 'n', ?, ?, ?, ?)`, p.ID, email, status, at, at)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	add("rejected-old", "rejected", 184*day)
	add("rejected-new", "rejected", 170*day)
	add("hired-old", "hired", 366*day)
	add("reviewing-new", "reviewing", 300*day)
	add("new-old", "new", 400*day)
	n, err := jobs.Purge(now)
	if err != nil || n != 3 {
		t.Fatalf("purge: %d, %v; want 3", n, err)
	}
	var left []string
	rows, err := st.Reader().QueryContext(ctx, `SELECT email FROM job_applications ORDER BY email`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		left = append(left, s)
	}
	if strings.Join(left, ",") != "rejected-new,reviewing-new" {
		t.Fatalf("left %v", left)
	}
	var postings int
	_ = st.Reader().QueryRow(`SELECT COUNT(*) FROM job_postings`).Scan(&postings)
	if postings != 1 {
		t.Fatalf("posting deleted by retention")
	}
}
