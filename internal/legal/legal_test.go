package legal_test

import (
	"context"
	"net/http"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/legal"
)

const pw = "correct horse battery staple"

type fixture struct {
	env   *apptest.Env
	anon  *apptest.Client
	user  *apptest.Client
	admin *apptest.Client
}

func setup(t *testing.T, opts ...apptest.Option) *fixture {
	t.Helper()
	env := apptest.Start(t, opts...)
	env.Domain("uplance.test")
	env.Admin("admin@uplance.test", pw)
	env.User("user@uplance.test", pw)
	return &fixture{env: env, anon: env.Client(), user: env.Login("user@uplance.test", pw), admin: env.Login("admin@uplance.test", pw)}
}

func full() legal.Operator {
	return legal.Operator{
		Name: "  Beispiel Mail GmbH ", Representative: "Erika Muster", Street: "Musterstraße 1", PostalCode: "12345",
		City: "Musterstadt", Country: "Deutschland", Email: "kontakt@uplance.test", Phone: "+49 30 123456",
		VATID: "de 123456789", Register: "Amtsgericht Musterstadt, HRB 12345", PrivacyEmail: "datenschutz@uplance.test",
		SupervisoryAuthority: "Landesbeauftragte für Datenschutz", SupervisoryAuthorityURL: "https://datenschutz.example",
	}
}

func TestPublicReadEmpty(t *testing.T) {
	f := setup(t)
	var d legal.DTO
	if st := f.anon.Get("/api/legal", &d); st != http.StatusOK {
		t.Fatalf("anonymous GET: %d", st)
	}
	if d.Configured || d.Operator != (legal.Operator{}) || d.UpdatedAt != nil || d.HostRAMOnly {
		t.Fatalf("empty instance should report nothing: %+v", d)
	}
}

// The RAM-only / encrypted-volume statements appear only when the host is
// declared to be set up that way.
func TestHostRAMOnlyFlag(t *testing.T) {
	for _, c := range []struct {
		env  string
		want bool
	}{{"", false}, {"0", false}, {"yes", false}, {"1", true}} {
		var opts []apptest.Option
		if c.env != "" {
			opts = append(opts, apptest.WithEnv(legal.EnvHostRAMOnly, c.env))
		}
		env := apptest.Start(t, opts...)
		var d legal.DTO
		if st := env.Client().Get("/api/legal", &d); st != http.StatusOK || d.HostRAMOnly != c.want {
			t.Errorf("%s=%q: status %d, hostRamOnly %v, want %v", legal.EnvHostRAMOnly, c.env, st, d.HostRAMOnly, c.want)
		}
		var raw map[string]any
		env.Client().Get("/api/legal", &raw)
		if _, ok := raw["hostRamOnly"]; !ok {
			t.Errorf("hostRamOnly missing from the JSON: %v", raw)
		}
	}
}

// The privacy texts call contacts and calendars sealed only while
// "dav.seal" is on.
func TestDavSealedFlag(t *testing.T) {
	f := setup(t)
	for _, c := range []struct {
		value string
		want  bool
	}{{"", false}, {"0", false}, {"1", true}, {" 1 ", true}, {"0", false}} {
		if c.value != "" {
			if err := f.env.App.Store.SetSetting(context.Background(), "dav.seal", c.value); err != nil {
				t.Fatal(err)
			}
		}
		var raw map[string]any
		if st := f.anon.Get("/api/legal", &raw); st != http.StatusOK || raw["davSealed"] != c.want {
			t.Errorf("dav.seal=%q: status %d, davSealed %v, want %v", c.value, st, raw["davSealed"], c.want)
		}
	}
}

func TestAdminWriteAndPublicRead(t *testing.T) {
	f := setup(t)
	var got legal.DTO
	if st := f.admin.Put("/api/admin/legal", full(), &got); st != http.StatusOK {
		t.Fatalf("admin PUT: %d", st)
	}
	if !got.Configured || got.UpdatedAt == nil {
		t.Fatalf("expected configured with timestamp: %+v", got)
	}
	if got.Operator.Name != "Beispiel Mail GmbH" || got.Operator.VATID != "DE123456789" {
		t.Fatalf("not normalized: %+v", got.Operator)
	}
	var pub legal.DTO
	if st := f.anon.Get("/api/legal", &pub); st != http.StatusOK || pub.Operator != got.Operator || !pub.Configured {
		t.Fatalf("public read %d: %+v", st, pub)
	}
	var adm legal.DTO
	if st := f.admin.Get("/api/admin/legal", &adm); st != http.StatusOK || adm.Operator != got.Operator {
		t.Fatalf("admin read %d: %+v", st, adm)
	}

	// Partial data is stored but not "configured".
	if st := f.admin.Put("/api/admin/legal", legal.Operator{Name: "Erika Muster"}, &got); st != http.StatusOK || got.Configured {
		t.Fatalf("partial PUT %d: %+v", st, got)
	}
	// Everything empty removes the setting.
	if st := f.admin.Put("/api/admin/legal", legal.Operator{}, &got); st != http.StatusOK || got.Configured || got.UpdatedAt != nil {
		t.Fatalf("clearing PUT %d: %+v", st, got)
	}
	if _, ok, _ := f.env.App.Store.GetSetting(context.Background(), legal.SettingOperator); ok {
		t.Fatal("setting should be deleted")
	}
}

func TestWriteIsAdminOnly(t *testing.T) {
	f := setup(t)
	if st := f.anon.Put("/api/admin/legal", full(), nil); st != http.StatusUnauthorized && st != http.StatusForbidden {
		t.Fatalf("anonymous PUT: %d", st)
	}
	if st := f.user.Put("/api/admin/legal", full(), nil); st != http.StatusForbidden {
		t.Fatalf("user PUT: %d", st)
	}
	if st := f.user.Get("/api/admin/legal", nil); st != http.StatusForbidden {
		t.Fatalf("user GET admin: %d", st)
	}
	// The public route is read-only.
	if st := f.user.Put("/api/legal", full(), nil); st != http.StatusMethodNotAllowed && st != http.StatusNotFound {
		t.Fatalf("PUT /api/legal: %d", st)
	}
	var d legal.DTO
	f.anon.Get("/api/legal", &d)
	if d.Configured {
		t.Fatal("refused writes must not change anything")
	}
}

func TestValidation(t *testing.T) {
	f := setup(t)
	cases := []struct {
		field string
		edit  func(o *legal.Operator)
	}{
		{"name", func(o *legal.Operator) { o.Name = `<script>alert(1)</script>` }},
		{"street", func(o *legal.Operator) { o.Street = "Musterstraße 1\nEvil: header" }},
		{"city", func(o *legal.Operator) { o.City = "" }},
		{"email", func(o *legal.Operator) { o.Email = "Erika <kontakt@uplance.test>" }},
		{"email", func(o *legal.Operator) { o.Email = "not an email" }},
		{"privacyEmail", func(o *legal.Operator) { o.PrivacyEmail = "x@" }},
		{"phone", func(o *legal.Operator) { o.Phone = "call me maybe" }},
		{"vatId", func(o *legal.Operator) { o.VATID = "123" }},
		{"supervisoryAuthorityUrl", func(o *legal.Operator) { o.SupervisoryAuthorityURL = "javascript:alert(1)" }},
		{"supervisoryAuthorityUrl", func(o *legal.Operator) { o.SupervisoryAuthorityURL = "http://datenschutz.example" }},
		{"register", func(o *legal.Operator) { o.Register = string(make([]byte, 201)) }},
	}
	for _, c := range cases {
		o := full()
		c.edit(&o)
		var e apptest.APIError
		st := f.admin.Do(http.MethodPut, "/api/admin/legal", o, nil, &e)
		if st != http.StatusUnprocessableEntity || e.Error.Fields[c.field] == "" {
			t.Errorf("%s: want 422 on %s, got %d %+v", c.field, c.field, st, e.Error)
		}
	}
	var d legal.DTO
	f.anon.Get("/api/legal", &d)
	if d.Configured {
		t.Fatal("invalid writes must not be stored")
	}
}

// The onion name reaches the public answer with and without stored operator
// data (v1.7.0 dropped it once operator data existed).
func TestOnionHostFlag(t *testing.T) {
	const onion = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefab.onion"
	f := setup(t, apptest.WithEnv("UPLANCEMAIL_ONION_ADDR", "127.0.0.1:0"), apptest.WithEnv("UPLANCEMAIL_ONION_HOST", onion))
	var pub legal.DTO
	if st := f.anon.Get("/api/legal", &pub); st != http.StatusOK || pub.OnionHost != onion {
		t.Fatalf("without operator data: %d %q", st, pub.OnionHost)
	}
	var got legal.DTO
	if st := f.admin.Put("/api/admin/legal", full(), &got); st != http.StatusOK {
		t.Fatalf("admin PUT: %d", st)
	}
	if st := f.anon.Get("/api/legal", &pub); st != http.StatusOK || pub.OnionHost != onion || !pub.Configured {
		t.Fatalf("with operator data: %d %q", st, pub.OnionHost)
	}
	plain := setup(t)
	if st := plain.anon.Get("/api/legal", &pub); st != http.StatusOK || pub.OnionHost != "" {
		t.Fatalf("no onion service: %d %q", st, pub.OnionHost)
	}
}
