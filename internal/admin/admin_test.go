package admin_test

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"

	_ "uplancemail/internal/accounts" // setup links (accounts_tokens)
	_ "uplancemail/internal/admin"
	"uplancemail/internal/apptest"
)

const pw = "correct horse battery"

func start(t *testing.T) (*apptest.Env, *apptest.Client, *apptest.Client) {
	t.Helper()
	env := apptest.Start(t)
	env.Domain("uplance.test")
	env.Admin("root@uplance.test", pw)
	env.User("ann@uplance.test", pw)
	return env, env.Login("root@uplance.test", pw), env.Login("ann@uplance.test", pw)
}

func TestAdminOnly(t *testing.T) {
	env, _, ann := start(t)
	anon := env.Client()
	for _, p := range []string{"/api/admin/stats", "/api/admin/users", "/api/admin/domains", "/api/admin/tiers",
		"/api/admin/reserved-names", "/api/admin/settings", "/api/admin/audit"} {
		if code := ann.Get(p, nil); code != http.StatusForbidden {
			t.Errorf("user GET %s: HTTP %d", p, code)
		}
		if code := anon.Get(p, nil); code != http.StatusUnauthorized {
			t.Errorf("anonymous GET %s: HTTP %d", p, code)
		}
	}
	if code := ann.Put("/api/admin/settings", map[string]bool{"signupEnabled": false}, nil); code != http.StatusForbidden {
		t.Errorf("user PUT settings: HTTP %d", code)
	}
}

type user struct {
	ID       int64  `json:"id"`
	Email    string `json:"email"`
	Status   string `json:"status"`
	IsAdmin  bool   `json:"isAdmin"`
	TierID   int64  `json:"tierId"`
	TierName string `json:"tierName"`
	Quota    int64  `json:"quotaBytes"`
}

func TestUsers(t *testing.T) {
	env, root, _ := start(t)
	var stats struct {
		Users, Admins, SignupsToday, PlatformDomains int64
		SignupEnabled                                bool
	}
	root.Get("/api/admin/stats", &stats)
	if stats.Users != 2 || stats.Admins != 1 || stats.SignupsToday != 2 || stats.PlatformDomains != 1 || !stats.SignupEnabled {
		t.Fatalf("stats = %+v", stats)
	}

	var page struct {
		Items      []user  `json:"items"`
		NextCursor *string `json:"nextCursor"`
	}
	root.Get("/api/admin/users?q=ANN", &page)
	if len(page.Items) != 1 || page.Items[0].Email != "ann@uplance.test" || page.Items[0].TierName != "free" {
		t.Fatalf("search = %+v", page)
	}
	ann := page.Items[0]
	root.Get("/api/admin/users?limit=1", &page)
	if len(page.Items) != 1 || page.NextCursor == nil {
		t.Fatalf("page 1 = %+v", page)
	}
	root.Get("/api/admin/users?limit=1&cursor="+*page.NextCursor, &page)
	if len(page.Items) != 1 || page.NextCursor != nil {
		t.Fatalf("page 2 = %+v", page)
	}

	// Suspend: sessions end and login is refused.
	var u user
	// Not without its reason (DSA Art. 17), blank counts as none.
	for _, reason := range []string{"", "  "} {
		if code := root.Patch("/api/admin/users/"+strconv.FormatInt(ann.ID, 10), map[string]any{"status": "suspended", "statusReason": reason}, nil); code != http.StatusUnprocessableEntity {
			t.Fatalf("suspend without a reason %q: HTTP %d", reason, code)
		}
	}
	if code := root.Patch("/api/admin/users/"+strconv.FormatInt(ann.ID, 10), map[string]any{"status": "suspended", "statusReason": "Spam."}, &u); code != http.StatusOK || u.Status != "suspended" {
		t.Fatalf("suspend: HTTP %d %+v", code, u)
	}
	if code := env.Client().Post("/api/auth/login", map[string]string{"email": "ann@uplance.test", "password": pw}, nil); code == http.StatusOK {
		t.Fatal("suspended user could sign in")
	}
	root.Patch("/api/admin/users/"+strconv.FormatInt(ann.ID, 10), map[string]any{"status": "active", "quotaBytes": 1 << 30,
		"sendLimits": map[string]any{"perHour": 5, "perDay": nil}}, &u)
	if u.Status != "active" || u.Quota != 1<<30 {
		t.Fatalf("unsuspend = %+v", u)
	}
	lim, _ := env.App.Store.UserLimits(context.Background(), ann.ID)
	if lim.SendPerHour != 5 {
		t.Fatalf("send limit = %+v", lim)
	}

	// Password reset.
	if code := root.Post("/api/admin/users/"+strconv.FormatInt(ann.ID, 10)+"/password", map[string]string{"password": "brand new secret"}, nil); code != http.StatusNoContent {
		t.Fatalf("password: HTTP %d", code)
	}
	loginV2(t, env, "ann@uplance.test", "brand new secret") // the account is on sign-in v2 now

	// Not against yourself.
	var me user
	root.Get("/api/admin/users?q=root", &page)
	me = page.Items[0]
	var e apptest.APIError
	if code := root.Do(http.MethodPatch, "/api/admin/users/"+strconv.FormatInt(me.ID, 10), map[string]any{"isAdmin": false}, nil, &e); code != http.StatusBadRequest {
		t.Fatalf("self-demote: HTTP %d", code)
	}
	if code := root.Delete("/api/admin/users/" + strconv.FormatInt(me.ID, 10)); code != http.StatusBadRequest {
		t.Fatalf("self-delete: HTTP %d", code)
	}

	// "+" is subaddressing: "root+x" would catch mail meant for root's tagged address.
	if code := root.Do(http.MethodPost, "/api/admin/users", map[string]any{"email": "root+x@uplance.test", "password": pw}, nil, &e); code != http.StatusUnprocessableEntity ||
		!strings.Contains(e.Error.Fields["email"], "+") {
		t.Fatalf("create with plus: HTTP %d %+v", code, e)
	}

	// Create and delete.
	if code := root.Post("/api/admin/users", map[string]any{"email": "new@uplance.test", "password": pw, "displayName": "New"}, &u); code != http.StatusCreated {
		t.Fatalf("create: HTTP %d", code)
	}
	var detail struct {
		User      user
		Addresses []struct{ Email string }
		Audit     []struct{ Action string }
	}
	root.Get("/api/admin/users/"+strconv.FormatInt(u.ID, 10), &detail)
	if detail.User.Email != "new@uplance.test" || len(detail.Addresses) != 1 || len(detail.Audit) == 0 {
		t.Fatalf("detail = %+v", detail)
	}
	if code := root.Delete("/api/admin/users/" + strconv.FormatInt(u.ID, 10)); code != http.StatusNoContent {
		t.Fatalf("delete: HTTP %d", code)
	}

	// The audit log saw it all, filterable.
	var audit struct {
		Items []struct {
			Action, Target, UserEmail string
		}
	}
	root.Get("/api/admin/audit?action=admin.user", &audit)
	seen := map[string]bool{}
	for _, a := range audit.Items {
		seen[a.Action] = true
		if a.UserEmail != "root@uplance.test" {
			t.Errorf("audit actor = %+v", a)
		}
	}
	for _, a := range []string{"admin.user.suspend", "admin.user.unsuspend", "admin.user.password", "admin.user.create", "admin.user.delete"} {
		if !seen[a] {
			t.Errorf("audit misses %s: %+v", a, audit.Items)
		}
	}
}

func TestDomainsTiersSettings(t *testing.T) {
	env, root, _ := start(t)
	ctx := context.Background()

	var d struct {
		ID         int64
		Name       string
		Kind       string
		SignupOpen bool
		Verified   bool
		DKIM       bool
	}
	if code := root.Post("/api/admin/domains", map[string]any{"name": "Neu.Example", "signupOpen": false}, &d); code != http.StatusCreated {
		t.Fatalf("create domain: HTTP %d", code)
	}
	if d.Name != "neu.example" || d.Kind != "platform" || !d.Verified || !d.DKIM || d.SignupOpen {
		t.Fatalf("domain = %+v", d)
	}
	root.Patch("/api/admin/domains/"+strconv.FormatInt(d.ID, 10), map[string]any{"signupOpen": true}, &d)
	if !d.SignupOpen {
		t.Fatal("signup not opened")
	}
	var list struct{ Items []struct{ Name string } }
	root.Get("/api/admin/domains?kind=platform&q=neu", &list)
	if len(list.Items) != 1 {
		t.Fatalf("domain list = %+v", list)
	}

	var tier struct {
		ID           int64
		Name         string
		MaxMailboxes int64
		SendPerHour  int64
		// Booking pages (internal/booking): a tier without its own limit
		// has the default (1).
		MaxBookingPages int64
	}
	in := map[string]any{"name": "Plus", "quotaBytes": 10 << 30, "sendPerHour": 1000, "sendPerDay": 5000, "maxRcpts": 100,
		"maxDomains": 10, "maxAliases": -1, "maxMailboxes": 50}
	if code := root.Post("/api/admin/tiers", in, &tier); code != http.StatusCreated || tier.Name != "plus" || tier.MaxMailboxes != 50 ||
		tier.MaxBookingPages != 1 {
		t.Fatalf("create tier: HTTP %d %+v", code, tier)
	}
	in["maxMailboxes"] = -1
	in["sendPerHour"] = 2000
	in["maxBookingPages"] = 5
	root.Put("/api/admin/tiers/"+strconv.FormatInt(tier.ID, 10), in, &tier)
	if tier.MaxMailboxes != -1 || tier.SendPerHour != 2000 || tier.MaxBookingPages != 5 {
		t.Fatalf("update tier = %+v", tier)
	}
	in["maxDomains"] = -5
	var e apptest.APIError
	if code := root.Do(http.MethodPost, "/api/admin/tiers", in, nil, &e); code != http.StatusUnprocessableEntity || e.Error.Fields["maxDomains"] == "" {
		t.Fatalf("invalid tier: HTTP %d %+v", code, e)
	}
	if code := root.Delete("/api/admin/tiers/" + strconv.FormatInt(tier.ID, 10)); code != http.StatusNoContent {
		t.Fatalf("delete tier: HTTP %d", code)
	}
	if code := root.Do(http.MethodDelete, "/api/admin/tiers/1", nil, nil, &e); code != http.StatusConflict {
		t.Fatalf("delete default tier: HTTP %d", code)
	}

	if code := root.Post("/api/admin/reserved-names", map[string]string{"name": "Postmaster", "reason": "RFC 2142"}, nil); code != http.StatusCreated {
		t.Fatalf("reserve: HTTP %d", code)
	}
	if ok, _ := env.App.Store.IsReservedName(ctx, "postmaster"); !ok {
		t.Fatal("not reserved")
	}
	if code := root.Delete("/api/admin/reserved-names/postmaster"); code != http.StatusNoContent {
		t.Fatalf("unreserve: HTTP %d", code)
	}

	var s struct{ SignupEnabled bool }
	root.Put("/api/admin/settings", map[string]bool{"signupEnabled": false}, &s)
	if on, _ := env.App.Store.SignupEnabled(ctx); on || s.SignupEnabled {
		t.Fatal("signup still enabled")
	}
}
