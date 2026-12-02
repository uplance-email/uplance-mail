package admin_test

import (
	"context"
	"net/http"
	"slices"
	"testing"

	"uplancemail/internal/store"
)

// The admin settings API reads and writes delivery.role_addresses: the
// default reads as "admins", a list is validated and normalised, and the
// stored value is what delivery (store.RoleTargets) reads.
func TestRoleAddressesSetting(t *testing.T) {
	env, root, ann := start(t)
	ctx := context.Background()
	type ra struct {
		Mode      string   `json:"mode"`
		Addresses []string `json:"addresses"`
	}
	var s struct{ RoleAddresses ra }
	if code := root.Get("/api/admin/settings", &s); code != http.StatusOK || s.RoleAddresses.Mode != "admins" {
		t.Fatalf("default: HTTP %d %+v", code, s.RoleAddresses)
	}

	for _, bad := range []ra{{Mode: "everyone"}, {Mode: "list"}, {Mode: "list", Addresses: []string{"no-at-sign"}},
		{Mode: "list", Addresses: []string{"a@b.test, c@d.test"}}} {
		if code := root.Put("/api/admin/settings", map[string]any{"roleAddresses": bad}, nil); code != http.StatusUnprocessableEntity && code != http.StatusBadRequest {
			t.Errorf("%+v: HTTP %d, want refused", bad, code)
		}
	}
	if code := ann.Put("/api/admin/settings", map[string]any{"roleAddresses": ra{Mode: "off"}}, nil); code != http.StatusForbidden {
		t.Errorf("user PUT: HTTP %d", code)
	}

	in := ra{Mode: "list", Addresses: []string{" Abuse-Desk@Example.org ", "abuse-desk@example.org", "ops@uplance.test"}}
	if code := root.Put("/api/admin/settings", map[string]any{"roleAddresses": in}, &s); code != http.StatusOK {
		t.Fatalf("put list: HTTP %d", code)
	}
	want := []string{"abuse-desk@example.org", "ops@uplance.test"}
	if s.RoleAddresses.Mode != "list" || !slices.Equal(s.RoleAddresses.Addresses, want) {
		t.Fatalf("after put: %+v", s.RoleAddresses)
	}
	if _, fwd, err := env.App.Store.RoleTargets(ctx, "uplance.test"); err != nil || !slices.Equal(fwd, want) {
		t.Fatalf("RoleTargets: %v %v", fwd, err)
	}

	root.Put("/api/admin/settings", map[string]any{"roleAddresses": ra{Mode: "off"}}, &s)
	if v, _, _ := env.App.Store.GetSetting(ctx, store.SettingRoleAddresses); v != "off" || s.RoleAddresses.Mode != "off" {
		t.Fatalf("off: stored %q, read %+v", v, s.RoleAddresses)
	}
	root.Put("/api/admin/settings", map[string]any{"roleAddresses": ra{Mode: "admins"}}, &s)
	if users, _, err := env.App.Store.RoleTargets(ctx, "uplance.test"); err != nil || len(users) != 1 || s.RoleAddresses.Mode != "admins" {
		t.Fatalf("admins: %v %v %+v", users, err, s.RoleAddresses)
	}
}
