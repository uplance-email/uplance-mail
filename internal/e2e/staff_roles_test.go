package e2e_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/auth"
	"uplancemail/internal/store"
)

// staffRoutePerms is what the smaller team roles reach (store/staff.go);
// every other route under /api/admin/ is the administrators'.
var staffRoutePerms = map[string]string{
	// Looking accounts up: every staff role.
	"GET /api/admin/users":                                 "users",
	"GET /api/admin/users/{id}":                            "users",
	"GET /api/admin/users/{id}/2fa":                        "users",
	"GET /api/admin/users/{id}/billing":                    "users",
	"GET /api/admin/users/{id}/referral":                   "users",
	"GET /api/admin/logs/users/{id}/activity":              "users",
	"GET /api/admin/logs/users/{id}/stats":                 "users",
	"POST /api/admin/users/{id}/password":                  "support",
	"POST /api/admin/users/{id}/2fa/reset":                 "support",
	"GET /api/admin/support/tickets":                       "support",
	"GET /api/admin/support/tickets/{id}":                  "support",
	"PATCH /api/admin/support/tickets/{id}":                "support",
	"POST /api/admin/support/tickets/{id}/reply":           "support",
	"POST /api/admin/support/tickets/{id}/notes":           "support",
	"POST /api/admin/support/tickets/{id}/decision":        "support",
	"GET /api/admin/support/attachments/{id}":              "support",
	"GET /api/admin/support/team":                          "support",
	"GET /api/admin/support/snippets":                      "support",
	"POST /api/admin/support/snippets":                     "support",
	"PUT /api/admin/support/snippets/{id}":                 "support",
	"DELETE /api/admin/support/snippets/{id}":              "support",
	"GET /api/admin/support/faq":                           "support",
	"POST /api/admin/support/faq":                          "support",
	"PUT /api/admin/support/faq/{id}":                      "support",
	"DELETE /api/admin/support/faq/{id}":                   "support",
	"PATCH /api/admin/users/{id}":                          "moderate",
	"GET /api/admin/forward-reviews":                       "moderate",
	"POST /api/admin/forward-reviews/approve":              "moderate",
	"POST /api/admin/forward-reviews/remove":               "moderate",
	"GET /api/admin/outbound/queue":                        "moderate",
	"GET /api/admin/outbound/queue/{id}":                   "moderate",
	"POST /api/admin/outbound/queue/{id}/retry":            "moderate",
	"DELETE /api/admin/outbound/queue/{id}":                "moderate",
	"GET /api/admin/outbound/flags":                        "moderate",
	"GET /api/admin/outbound/stats":                        "moderate",
	"GET /api/admin/outbound/tls":                          "moderate",
	"DELETE /api/admin/outbound/flags/{userId}":            "moderate",
	"GET /api/admin/outbound/spam/held":                    "moderate",
	"GET /api/admin/outbound/spam/held/{id}":               "moderate",
	"GET /api/admin/outbound/spam/held/{id}/content":       "moderate",
	"POST /api/admin/outbound/spam/held/{id}/approve":      "moderate",
	"POST /api/admin/outbound/spam/held/{id}/reject":       "moderate",
	"GET /api/admin/outbound/spam/log":                     "moderate",
	"GET /api/admin/outbound/spam/suspensions":             "moderate",
	"DELETE /api/admin/outbound/spam/suspensions/{userId}": "moderate",
	"GET /api/admin/logs/delivery":                         "moderate",
	"GET /api/admin/logs/delivery/{id}":                    "moderate",
	"GET /api/admin/inbound/stats":                         "moderate",
	"POST /api/admin/notices/takedown":                     "moderate",
	// The bookkeeping of the whole Stripe account: the owner's alone (internal/books).
	"GET /api/admin/books":             "owner",
	"GET /api/admin/books/report":      "owner",
	"GET /api/admin/books/journal.csv": "owner",
	"GET /api/admin/books/summary.csv": "owner",
	// The one-time backfill of paired address domains (internal/paired).
	"POST /api/admin/domains/paired/backfill": "owner",
	// Documents the team signs, and their signatures (internal/accounts/esign.go).
	"GET /api/admin/documents":                    "owner",
	"GET /api/admin/documents/{id}":               "owner",
	"POST /api/admin/documents":                   "owner",
	"POST /api/admin/documents/{slug}/versions":   "owner",
	"GET /api/admin/signatures":                   "owner",
	"POST /api/admin/signatures":                  "owner",
	"GET /api/admin/signatures/{id}":              "owner",
	"POST /api/admin/signatures/{id}/withdraw":    "owner",
	"POST /api/admin/signatures/{id}/countersign": "owner",
}

// The route table says who reaches what: the routes above with their
// permission, everything else under /api/admin/ (and every other Staff
// route) for administrators only, and no /api/admin/ route outside Staff.
func TestStaffRoutePerms(t *testing.T) {
	env := apptest.Start(t)
	seen := map[string]bool{}
	for _, r := range env.App.API.Routes() {
		want, listed := staffRoutePerms[r.Pattern]
		seen[r.Pattern] = true
		switch {
		case listed:
			if r.Level != "staff" || r.Perm != want {
				t.Errorf("%s: %s/%s, want staff/%s", r.Pattern, r.Level, r.Perm, want)
			}
		case strings.Contains(r.Pattern, " /api/admin/"):
			if r.Level != "staff" || r.Perm != "admin" {
				t.Errorf("%s: %s/%s, want staff/admin", r.Pattern, r.Level, r.Perm)
			}
		case r.Level == "staff" && r.Perm != "admin":
			t.Errorf("%s outside /api/admin/: %s/%s", r.Pattern, r.Level, r.Perm)
		}
	}
	for p := range staffRoutePerms {
		if !seen[p] {
			t.Errorf("%s is not registered", p)
		}
	}
	for _, p := range []string{"POST /api/admin/support/staff", "DELETE /api/admin/support/staff/{userId}"} {
		if seen[p] {
			t.Errorf("%s still registered: roles replace the desk's list", p)
		}
	}
}

type staffTeam struct {
	env                                  *apptest.Env
	owner, admin, admin2, mod, sup, sup2 *store.User
	cust                                 *store.User
}

func newStaffTeam(t *testing.T) *staffTeam {
	t.Helper()
	env := apptest.Start(t)
	env.Domain("uplance.test")
	tm := &staffTeam{env: env,
		owner: env.Admin("owner@uplance.test", password), admin: env.Admin("admin@uplance.test", password),
		admin2: env.Admin("admin2@uplance.test", password), mod: env.User("mod@uplance.test", password),
		sup: env.User("sup@uplance.test", password), sup2: env.User("sup2@uplance.test", password),
		cust: env.User("cust@uplance.test", password)}
	for u, role := range map[*store.User]string{tm.owner: store.RoleOwner, tm.mod: store.RoleModerator, tm.sup: store.RoleSupport, tm.sup2: store.RoleSupport} {
		if _, err := env.App.Store.SetStaffRole(context.Background(), u.ID, role); err != nil {
			t.Fatal(err)
		}
	}
	return tm
}

func userPath(u *store.User, rest string) string { return "/api/admin/users/" + itoa(u.ID) + rest }

func wantStatus(t *testing.T, what string, c *apptest.Client, method, path string, body any, status int, code string) {
	t.Helper()
	var e apptest.APIError
	got := c.Do(method, path, body, nil, &e)
	if got != status || (code != "" && e.Error.Code != code) {
		t.Errorf("%s: %s %s = %d %q, want %d %q", what, method, path, got, e.Error.Code, status, code)
	}
}

// A moderator handles abuse: held mail, the queue, suspending a customer;
// never the account of a colleague, an administrator or the owner, and no
// settings.
func TestModeratorPowers(t *testing.T) {
	tm := newStaffTeam(t)
	mod := tm.env.Login("mod@uplance.test", password)

	var list struct {
		Items []struct {
			Email     string `json:"email"`
			StaffRole string `json:"staffRole"`
		} `json:"items"`
	}
	if code := mod.Get("/api/admin/users?role=staff", &list); code != http.StatusOK || len(list.Items) != 6 {
		t.Fatalf("team list: %d %+v", code, list)
	}
	for _, p := range []string{"/api/admin/outbound/spam/held", "/api/admin/outbound/queue", "/api/admin/outbound/flags",
		"/api/admin/outbound/spam/suspensions", "/api/admin/outbound/spam/log", "/api/admin/forward-reviews", "/api/admin/logs/delivery",
		"/api/admin/inbound/stats", userPath(tm.cust, ""), userPath(tm.cust, "/2fa"), "/api/admin/logs/users/" + itoa(tm.cust.ID) + "/activity"} {
		if code := mod.Get(p, nil); code != http.StatusOK {
			t.Errorf("moderator GET %s: %d", p, code)
		}
	}
	for _, p := range []string{"/api/admin/outbound/spam/settings", "/api/admin/inbound/settings", "/api/admin/stats", "/api/admin/team",
		"/api/admin/support/tickets", "/api/admin/support/settings", "/api/admin/notifications"} {
		if code := mod.Get(p, nil); code != http.StatusForbidden {
			t.Errorf("moderator GET %s: %d, want 403", p, code)
		}
	}
	wantStatus(t, "spam settings", mod, http.MethodPut, "/api/admin/outbound/spam/settings", map[string]any{"enabled": false}, http.StatusForbidden, "")

	// Suspend and unsuspend a customer.
	suspend := map[string]string{"status": store.UserSuspended, "statusReason": "Test."}
	wantStatus(t, "suspend a customer", mod, http.MethodPatch, userPath(tm.cust, ""), suspend, http.StatusOK, "")
	if u, _ := tm.env.App.Store.UserByID(context.Background(), tm.cust.ID); u.Status != store.UserSuspended {
		t.Fatalf("customer not suspended: %s", u.Status)
	}
	wantStatus(t, "unsuspend", mod, http.MethodPatch, userPath(tm.cust, ""), map[string]string{"status": store.UserActive}, http.StatusOK, "")
	// Nothing else of the account, and no roles through the old switch.
	wantStatus(t, "quota", mod, http.MethodPatch, userPath(tm.cust, ""), map[string]any{"quotaBytes": 1 << 20}, http.StatusForbidden, "forbidden")
	wantStatus(t, "isAdmin", mod, http.MethodPatch, userPath(tm.cust, ""), map[string]any{"isAdmin": true}, http.StatusBadRequest, "use_role")
	// Not a peer, not above, not themselves.
	for _, u := range []*store.User{tm.sup, tm.admin, tm.owner} {
		wantStatus(t, "suspend "+u.Email, mod, http.MethodPatch, userPath(u, ""), suspend, http.StatusForbidden, "rank")
	}
	wantStatus(t, "suspend self", mod, http.MethodPatch, userPath(tm.mod, ""), suspend, http.StatusBadRequest, "self")
	wantStatus(t, "unflag support", mod, http.MethodDelete, "/api/admin/outbound/flags/"+itoa(tm.sup.ID), nil, http.StatusForbidden, "rank")
	wantStatus(t, "unsuspend own sending", mod, http.MethodDelete, "/api/admin/outbound/spam/suspensions/"+itoa(tm.mod.ID), nil, http.StatusForbidden, "rank")
	wantStatus(t, "unsuspend a customer's sending", mod, http.MethodDelete, "/api/admin/outbound/spam/suspensions/"+itoa(tm.cust.ID), nil, http.StatusNotFound, "")
	// Support work and the administrators' user actions stay closed.
	wantStatus(t, "password", mod, http.MethodPost, userPath(tm.cust, "/password"), map[string]string{"password": "a new password 1"}, http.StatusForbidden, "")
	wantStatus(t, "2fa reset", mod, http.MethodPost, userPath(tm.cust, "/2fa/reset"), map[string]any{}, http.StatusForbidden, "")
	wantStatus(t, "delete", mod, http.MethodDelete, userPath(tm.cust, ""), nil, http.StatusForbidden, "")
	wantStatus(t, "create", mod, http.MethodPost, "/api/admin/users", map[string]string{"email": "x@uplance.test", "password": password}, http.StatusForbidden, "")
	if u, _ := tm.env.App.Store.UserByID(context.Background(), tm.sup.ID); u.Status != store.UserActive {
		t.Fatal("the support member was suspended")
	}
}

// Support helps a locked-out customer (password, two-factor), looks
// accounts up, and reaches nothing of moderation or administration.
func TestSupportPowers(t *testing.T) {
	tm := newStaffTeam(t)
	sup := tm.env.Login("sup@uplance.test", password)

	var detail struct {
		User struct {
			StaffRole string `json:"staffRole"`
		} `json:"user"`
	}
	if code := sup.Get(userPath(tm.mod, ""), &detail); code != http.StatusOK || detail.User.StaffRole != store.RoleModerator {
		t.Fatalf("detail of the moderator: %d %+v", code, detail)
	}
	for _, p := range []string{"/api/admin/users", userPath(tm.cust, "/2fa"), "/api/admin/logs/users/" + itoa(tm.cust.ID) + "/stats",
		"/api/admin/support/tickets", "/api/admin/support/faq"} {
		if code := sup.Get(p, nil); code != http.StatusOK {
			t.Errorf("support GET %s: %d", p, code)
		}
	}
	for _, p := range []string{"/api/admin/outbound/spam/held", "/api/admin/outbound/queue", "/api/admin/logs/delivery",
		"/api/admin/forward-reviews", "/api/admin/support/settings", "/api/admin/stats"} {
		if code := sup.Get(p, nil); code != http.StatusForbidden {
			t.Errorf("support GET %s: %d, want 403", p, code)
		}
	}
	wantStatus(t, "suspend", sup, http.MethodPatch, userPath(tm.cust, ""), map[string]string{"status": store.UserSuspended, "statusReason": "Test."}, http.StatusForbidden, "")

	// A customer: password and two-factor reset.
	newPW := map[string]string{"password": "a fresh password 1"}
	wantStatus(t, "customer password", sup, http.MethodPost, userPath(tm.cust, "/password"), newPW, http.StatusNoContent, "")
	if u, _ := tm.env.App.Store.UserByID(context.Background(), tm.cust.ID); !u.PasswordChangeRequired() {
		t.Error("the reset did not ask the customer for their own password")
	}
	// Not also the 2FA of the same account: that needs an administrator now
	// (domains.GuardResetPair); the 2FA reset alone is support's.
	wantStatus(t, "customer 2fa after the password", sup, http.MethodPost, userPath(tm.cust, "/2fa/reset"), map[string]any{}, http.StatusForbidden, "reset_needs_admin")
	if err := tm.env.App.Store.Write(context.Background(), func(tx *store.Tx) error {
		_, err := tx.ExecContext(context.Background(), `DELETE FROM audit_log WHERE action = 'admin.user.password'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, "customer 2fa", sup, http.MethodPost, userPath(tm.cust, "/2fa/reset"), map[string]any{}, http.StatusOK, "")
	// Not a moderator, a colleague, an administrator, the owner.
	for _, u := range []*store.User{tm.mod, tm.sup2, tm.admin, tm.owner} {
		wantStatus(t, "password of "+u.Email, sup, http.MethodPost, userPath(u, "/password"), newPW, http.StatusForbidden, "rank")
		wantStatus(t, "2fa of "+u.Email, sup, http.MethodPost, userPath(u, "/2fa/reset"), map[string]any{}, http.StatusForbidden, "rank")
	}
	wantStatus(t, "own 2fa", sup, http.MethodPost, userPath(tm.sup, "/2fa/reset"), map[string]any{}, http.StatusBadRequest, "self")
	wantStatus(t, "own password", sup, http.MethodPost, userPath(tm.sup, "/password"), newPW, http.StatusBadRequest, "self")
	if u, _ := tm.env.App.Store.UserByID(context.Background(), tm.mod.ID); u.PasswordChangeRequired() {
		t.Fatal("the moderator's password was reset")
	}

	// While two-factor sign-in is required for staff, support without it
	// is kept out of the staff routes like an administrator.
	if err := tm.env.App.Store.SetSetting(context.Background(), auth.SettingRequireAdminMFA, "1"); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, "without 2FA", sup, http.MethodGet, "/api/admin/support/tickets", nil, http.StatusForbidden, "admin_2fa_required")
	wantStatus(t, "without 2FA", sup, http.MethodGet, "/api/admin/users", nil, http.StatusForbidden, "admin_2fa_required")
	// ... and told so on their own two-factor page; customers are not.
	var st struct {
		RequiredForAdmins bool `json:"requiredForAdmins"`
	}
	if code := sup.Get("/api/account/2fa", &st); code != http.StatusOK || !st.RequiredForAdmins {
		t.Errorf("support's own 2FA status: %d %+v", code, st)
	}
	tm.env.User("cust2@uplance.test", password)
	if code := tm.env.Login("cust2@uplance.test", password).Get("/api/account/2fa", &st); code != http.StatusOK || st.RequiredForAdmins {
		t.Errorf("customer's own 2FA status: %d %+v", code, st)
	}
}

// Administrators manage the smaller roles' accounts but not each other's
// or the owner's; only the owner creates administrators. The domains API
// (which administrators reach for every domain) follows the same ranks.
func TestAdminRanks(t *testing.T) {
	tm := newStaffTeam(t)
	ctx := context.Background()
	admin := tm.env.Login("admin@uplance.test", password)
	owner := tm.env.Login("owner@uplance.test", password)
	suspend := map[string]string{"status": store.UserSuspended, "statusReason": "Test."}

	for _, u := range []*store.User{tm.admin2, tm.owner} {
		wantStatus(t, "suspend "+u.Email, admin, http.MethodPatch, userPath(u, ""), suspend, http.StatusForbidden, "rank")
		wantStatus(t, "password of "+u.Email, admin, http.MethodPost, userPath(u, "/password"), map[string]string{"password": "taken over 12345"}, http.StatusForbidden, "rank")
		wantStatus(t, "delete "+u.Email, admin, http.MethodDelete, userPath(u, ""), nil, http.StatusForbidden, "rank")
	}
	// Their own name, storage and plan administrators still set (not their status).
	wantStatus(t, "own quota", admin, http.MethodPatch, userPath(tm.admin, ""), map[string]any{"quotaBytes": 1 << 30}, http.StatusOK, "")
	wantStatus(t, "moderator quota", admin, http.MethodPatch, userPath(tm.mod, ""), map[string]any{"quotaBytes": 1 << 30}, http.StatusOK, "")
	wantStatus(t, "create admin", admin, http.MethodPost, "/api/admin/users",
		map[string]any{"email": "new1@uplance.test", "password": password, "isAdmin": true}, http.StatusForbidden, "owner_only")

	var created struct {
		StaffRole string `json:"staffRole"`
		IsAdmin   bool   `json:"isAdmin"`
	}
	if code := owner.Post("/api/admin/users", map[string]any{"email": "new2@uplance.test", "password": password, "isAdmin": true}, &created); code != http.StatusCreated ||
		created.StaffRole != store.RoleAdmin || !created.IsAdmin {
		t.Fatalf("owner creates an admin: %d %+v", code, created)
	}
	wantStatus(t, "owner suspends an admin", owner, http.MethodPatch, userPath(tm.admin2, ""), suspend, http.StatusOK, "")

	// The domains API: an administrator manages every domain, but the
	// owner's mailbox stays out of reach, as in the admin panel.
	d, err := tm.env.App.Store.DomainByName(ctx, "uplance.test")
	if err != nil {
		t.Fatal(err)
	}
	mb := func(u *store.User) string { return fmt.Sprintf("/api/domains/%d/mailboxes/%d/password", d.ID, u.ID) }
	wantStatus(t, "owner's mailbox password", admin, http.MethodPost, mb(tm.owner), map[string]string{"password": "taken over 12345"}, http.StatusForbidden, "")
	wantStatus(t, "moderator's mailbox password", admin, http.MethodPost, mb(tm.mod), map[string]string{"password": "reset by admin 12"}, http.StatusNoContent, "")
	if u, _ := tm.env.App.Store.UserByID(ctx, tm.owner.ID); u.PasswordChangeRequired() {
		t.Fatal("the owner's password was reset")
	}
}
