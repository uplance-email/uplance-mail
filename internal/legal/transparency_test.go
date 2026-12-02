package legal_test

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/legal"
)

func TestTransparency(t *testing.T) {
	f := setup(t)
	var d legal.TransparencyDTO
	if st := f.anon.Get("/api/legal/transparency", &d); st != http.StatusOK {
		t.Fatalf("anonymous GET: %d", st)
	}
	if d.Configured || d.Stale || d.UpdatedAt != nil || !strings.HasPrefix(d.SecurityContact, "security@") {
		t.Fatalf("empty: %+v", d)
	}
	today := time.Now().UTC().Format(time.DateOnly)
	in := legal.Transparency{ReviewedAt: today, Canary: true, Period: " 2026 ", Received: 3, Disclosed: 1}
	if st := f.user.Put("/api/admin/legal/transparency", in, nil); st != http.StatusForbidden && st != http.StatusUnauthorized {
		t.Fatalf("user PUT: %d", st)
	}
	if st := f.admin.Put("/api/admin/legal/transparency", in, &d); st != http.StatusOK {
		t.Fatalf("admin PUT: %d", st)
	}
	if !d.Configured || d.Stale || d.Transparency.Period != "2026" || d.UpdatedAt == nil {
		t.Fatalf("stored: %+v", d)
	}
	old := in
	old.ReviewedAt = time.Now().AddDate(0, -6, 0).Format(time.DateOnly)
	if st := f.admin.Put("/api/admin/legal/transparency", old, &d); st != http.StatusOK || !d.Stale {
		t.Fatalf("old canary must be stale: %d %+v", st, d)
	}
	for _, bad := range []legal.Transparency{
		{ReviewedAt: "26.11.2026"},
		{Canary: true},
		{ReviewedAt: time.Now().AddDate(0, 1, 0).Format(time.DateOnly)},
		{Received: 1, Disclosed: 2},
		{Note: "<b>x</b>"},
	} {
		var e apptest.APIError
		if st := f.admin.Do(http.MethodPut, "/api/admin/legal/transparency", bad, nil, &e); st != http.StatusBadRequest && st != http.StatusUnprocessableEntity {
			t.Errorf("%+v accepted: %d", bad, st)
		}
	}
}

func TestCanaryFromEnv(t *testing.T) {
	env := apptest.Start(t, apptest.WithEnv(legal.EnvCanaryDate, time.Now().Format(time.DateOnly)),
		apptest.WithEnv(legal.EnvSecurityContact, "sec@example.org"))
	var d legal.TransparencyDTO
	if st := env.Client().Get("/api/legal/transparency", &d); st != http.StatusOK || !d.Configured || !d.Transparency.Canary || d.SecurityContact != "sec@example.org" {
		t.Fatalf("%d %+v", st, d)
	}
}

func TestSecurityTxt(t *testing.T) {
	f := setup(t)
	resp, err := f.anon.HTTP.Get(f.env.URL + "/.well-known/security.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	body := string(b)
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("%d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	for _, want := range []string{"Contact: mailto:security@", "Preferred-Languages: de, en\n", "Canonical: ", "/.well-known/security.txt\n", "Policy: ", "/transparency\n"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in\n%s", want, body)
		}
	}
	var exp time.Time
	for _, l := range strings.Split(body, "\n") {
		if v, ok := strings.CutPrefix(l, "Expires: "); ok {
			exp, err = time.Parse(time.RFC3339, v)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if d := time.Until(exp); d < 360*24*time.Hour || d > 366*24*time.Hour {
		t.Errorf("Expires %s", exp)
	}
}

// The security contact set on the transparency form is security.txt's
// Contact (the environment still wins); a bad one is refused.
func TestSecurityContactFromSettings(t *testing.T) {
	f := setup(t)
	in := legal.Transparency{SecurityContact: "psirt@example.org"}
	var d legal.TransparencyDTO
	if st := f.admin.Put("/api/admin/legal/transparency", in, &d); st != http.StatusOK || d.SecurityContact != "psirt@example.org" {
		t.Fatalf("PUT: %d %+v", st, d)
	}
	resp, err := f.anon.HTTP.Get(f.env.URL + "/.well-known/security.txt")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), "Contact: mailto:psirt@example.org\n") {
		t.Errorf("security.txt:\n%s", b)
	}
	in.SecurityContact = "https://example.org/security"
	if st := f.admin.Put("/api/admin/legal/transparency", in, &d); st != http.StatusOK || d.SecurityContact != "https://example.org/security" {
		t.Errorf("https contact: %d %+v", st, d)
	}
	for _, bad := range []string{"not an address", "http://example.org/", "a@b.c, d@e.f"} {
		var e apptest.APIError
		if st := f.admin.Do(http.MethodPut, "/api/admin/legal/transparency", legal.Transparency{SecurityContact: bad}, nil, &e); st != http.StatusUnprocessableEntity {
			t.Errorf("%q accepted: %d", bad, st)
		}
	}
}
