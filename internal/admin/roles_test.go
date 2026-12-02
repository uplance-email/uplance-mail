package admin_test

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/auth"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// twoFactorOn marks the user's authenticator app as confirmed (what
// auth.MFAEnabled reads), without going through enrollment.
func twoFactorOn(t *testing.T, env *apptest.Env, u *store.User) {
	t.Helper()
	err := env.App.Store.Write(context.Background(), func(tx *store.Tx) error {
		_, err := tx.ExecContext(context.Background(), `INSERT INTO auth_totp (user_id, secret, confirmed_at, created_at) VALUES (?, 'JBSWY3DPEHPK3PXP', 1, 1)`, u.ID)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func setRole(t *testing.T, env *apptest.Env, u *store.User, role string) {
	t.Helper()
	if _, err := env.App.Store.SetStaffRole(context.Background(), u.ID, role); err != nil {
		t.Fatal(err)
	}
}

func roleOf(t *testing.T, env *apptest.Env, id int64) string {
	t.Helper()
	u, err := env.App.Store.UserByID(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if u.IsAdmin != (u.StaffRole == store.RoleAdmin || u.StaffRole == store.RoleOwner) {
		t.Fatalf("is_admin %v out of step with role %q", u.IsAdmin, u.StaffRole)
	}
	return u.StaffRole
}

func TestRoles(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("uplance.test")
	owner := env.Admin("owner@uplance.test", pw)
	admin := env.Admin("admin@uplance.test", pw)
	ann := env.User("ann@uplance.test", pw)
	bob := env.User("bob@uplance.test", pw)
	setRole(t, env, owner, store.RoleOwner)
	asOwner, asAdmin := env.Login("owner@uplance.test", pw), env.Login("admin@uplance.test", pw)
	put := func(c *apptest.Client, u *store.User, role string) (int, string) {
		var e apptest.APIError
		code := c.Do(http.MethodPut, "/api/admin/users/"+strconv.FormatInt(u.ID, 10)+"/role", map[string]string{"role": role}, nil, &e)
		return code, e.Error.Code
	}

	// An admin gives and takes support and moderator.
	if code, _ := put(asAdmin, ann, "support"); code != http.StatusOK || roleOf(t, env, ann.ID) != "support" {
		t.Fatalf("admin → support: %d", code)
	}
	if code, _ := put(asAdmin, ann, "moderator"); code != http.StatusOK || roleOf(t, env, ann.ID) != "moderator" {
		t.Fatalf("admin → moderator: %d", code)
	}
	// But not admin, and not on another admin, and not their own.
	if code, ecode := put(asAdmin, bob, "admin"); code != http.StatusForbidden || ecode != "owner_only" {
		t.Errorf("admin grants admin: %d %s", code, ecode)
	}
	if code, _ := put(asOwner, admin, "admin"); code != http.StatusOK {
		t.Fatalf("no-op: %d", code)
	}
	other := env.Admin("other@uplance.test", pw)
	if code, ecode := put(asAdmin, other, "none"); code != http.StatusForbidden || ecode != "owner_only" || roleOf(t, env, other.ID) != "admin" {
		t.Errorf("admin demotes admin: %d %s", code, ecode)
	}
	if code, ecode := put(asAdmin, admin, "support"); code != http.StatusBadRequest || ecode != "self" {
		t.Errorf("own role: %d %s", code, ecode)
	}
	if code, _ := put(asAdmin, owner, "none"); code != http.StatusForbidden || roleOf(t, env, owner.ID) != "owner" {
		t.Errorf("admin demotes owner: %d", code)
	}
	if code, ecode := put(asAdmin, bob, "owner"); code != http.StatusForbidden || ecode != "owner_only" {
		t.Errorf("admin makes an owner: %d %s", code, ecode)
	}
	// Bad input.
	if code, _ := put(asAdmin, bob, "god"); code != http.StatusUnprocessableEntity {
		t.Errorf("unknown role: %d", code)
	}

	// Support and moderators reach no role management.
	asAnn := env.Login("ann@uplance.test", pw)
	if code, _ := put(asAnn, bob, "support"); code != http.StatusForbidden {
		t.Errorf("moderator sets a role: %d", code)
	}
	if code := asAnn.Get("/api/admin/team", nil); code != http.StatusForbidden {
		t.Errorf("moderator reads the team: %d", code)
	}

	// The owner gives and takes admin.
	if code, _ := put(asOwner, bob, "admin"); code != http.StatusOK || roleOf(t, env, bob.ID) != "admin" {
		t.Fatalf("owner → admin: %d", code)
	}
	if code, _ := put(asOwner, bob, "none"); code != http.StatusOK || roleOf(t, env, bob.ID) != "" {
		t.Fatalf("owner takes admin: %d", code)
	}

	// A suspended account gets no role.
	suspended := store.UserSuspended
	if err := env.App.Store.UpdateUser(context.Background(), bob.ID, store.UserUpdate{Status: &suspended}); err != nil {
		t.Fatal(err)
	}
	if code, ecode := put(asOwner, bob, "support"); code != http.StatusConflict || ecode != "not_active" {
		t.Errorf("suspended → support: %d %s", code, ecode)
	}

	// Handing ownership over needs the new owner's 2FA; then the old owner is admin.
	if code, ecode := put(asOwner, admin, "owner"); code != http.StatusConflict || ecode != "target_2fa_required" {
		t.Errorf("owner to someone without 2FA: %d %s", code, ecode)
	}
	twoFactorOn(t, env, admin)
	if code, _ := put(asOwner, admin, "owner"); code != http.StatusOK {
		t.Fatalf("handover: %d", code)
	}
	if roleOf(t, env, admin.ID) != "owner" || roleOf(t, env, owner.ID) != "admin" {
		t.Fatalf("after handover: new %q, old %q", roleOf(t, env, admin.ID), roleOf(t, env, owner.ID))
	}
	// The team lists everyone with a role, owner first.
	var team struct {
		Members []struct {
			Email     string `json:"email"`
			Role      string `json:"role"`
			TwoFactor bool   `json:"twoFactor"`
		} `json:"members"`
		HasOwner bool `json:"hasOwner"`
	}
	if code := asAdmin.Get("/api/admin/team", &team); code != http.StatusOK || !team.HasOwner || len(team.Members) != 4 ||
		team.Members[0].Email != "admin@uplance.test" || !team.Members[0].TwoFactor {
		t.Fatalf("team: %d %+v", code, team)
	}
	// Every change is audited.
	var n int
	if err := env.App.Store.Reader().QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = 'admin.user.role'`).Scan(&n); err != nil || n < 6 {
		t.Errorf("audit entries: %d %v", n, err)
	}
}

// The store keeps one owner and is_admin in step, whatever the path.
func TestStaffRoleStore(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("uplance.test")
	st, ctx := env.App.Store, context.Background()
	a := env.Admin("a@uplance.test", pw)
	b := env.User("b@uplance.test", pw)
	if roleOf(t, env, a.ID) != "admin" {
		t.Fatal("an admin created with IsAdmin has role admin")
	}
	setRole(t, env, a, store.RoleOwner)
	setRole(t, env, b, store.RoleOwner) // hands over
	if roleOf(t, env, a.ID) != "admin" || roleOf(t, env, b.ID) != "owner" {
		t.Fatal("handover in the store")
	}
	if _, err := st.SetStaffRole(ctx, b.ID, store.RoleNone); err == nil {
		t.Error("the owner role was taken away without a handover")
	}
	f := false
	if err := st.UpdateUser(ctx, b.ID, store.UserUpdate{IsAdmin: &f}); err == nil {
		t.Error("the old admin switch demoted the owner")
	}
	setRole(t, env, a, store.RoleSupport)
	tr := true
	if err := st.UpdateUser(ctx, a.ID, store.UserUpdate{IsAdmin: &tr}); err != nil || roleOf(t, env, a.ID) != "admin" {
		t.Fatalf("old switch on: %v %q", err, roleOf(t, env, a.ID))
	}
	if err := st.UpdateUser(ctx, a.ID, store.UserUpdate{IsAdmin: &f}); err != nil || roleOf(t, env, a.ID) != "" {
		t.Fatalf("old switch off: %v", err)
	}
	if _, err := st.SetStaffRole(ctx, a.ID, "root"); err == nil {
		t.Error("unknown role stored")
	}
	if _, err := st.CreateUser(ctx, store.CreateUserParams{Email: "c@uplance.test", PasswordHash: "x", AllowV1: true, StaffRole: store.RoleOwner}); err == nil {
		t.Error("created an owner")
	}
}

// What each role reaches: the route gate (httpapi.Staff) and /api/me.
func TestStaffGate(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("uplance.test")
	for _, r := range []string{"support", "moderator"} {
		u := env.User(r+"@uplance.test", pw)
		setRole(t, env, u, r)
		c := env.Login(r+"@uplance.test", pw)
		var me struct {
			User struct {
				IsAdmin     bool     `json:"isAdmin"`
				StaffRole   string   `json:"staffRole"`
				Permissions []string `json:"permissions"`
			} `json:"user"`
		}
		c.Get("/api/me", &me)
		want := map[string]string{"support": "users,support", "moderator": "users,moderate"}[r]
		got := ""
		for i, p := range me.User.Permissions {
			if i > 0 {
				got += ","
			}
			got += p
		}
		if me.User.IsAdmin || me.User.StaffRole != r || got != want {
			t.Errorf("%s /api/me: %+v", r, me.User)
		}
		if code := c.Get("/api/admin/settings", nil); code != http.StatusForbidden {
			t.Errorf("%s reaches an admin route: %d", r, code)
		}
	}
}

// Administrators still edit their own name, storage and plan in the panel;
// the rank rule is about other accounts.
func TestAdminEditsOwnAccount(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("uplance.test")
	owner := env.Admin("owner@uplance.test", pw)
	setRole(t, env, owner, store.RoleOwner)
	c := env.Login("owner@uplance.test", pw)
	path := "/api/admin/users/" + strconv.FormatInt(owner.ID, 10)
	if code := c.Patch(path, map[string]any{"displayName": "Boss", "quotaBytes": 0}, nil); code != http.StatusOK {
		t.Fatalf("owner edits own account: %d", code)
	}
	if code := c.Patch(path, map[string]any{"status": "suspended"}, nil); code != http.StatusBadRequest {
		t.Errorf("self-suspend: %d", code)
	}
	mod := env.User("mod@uplance.test", pw)
	setRole(t, env, mod, store.RoleModerator)
	m := env.Login("mod@uplance.test", pw)
	if code := m.Patch("/api/admin/users/"+strconv.FormatInt(mod.ID, 10), map[string]any{"status": "active"}, nil); code != http.StatusForbidden {
		t.Errorf("moderator acts on own account: %d", code)
	}
}

// A change decided on roles that changed before the write does nothing.
func TestChangeStaffRoleGuard(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("uplance.test")
	st, ctx := env.App.Store, context.Background()
	admin := env.Admin("admin@uplance.test", pw)
	b := env.User("b@uplance.test", pw)
	setRole(t, env, b, store.RoleModerator)
	// The admin decided while b was a moderator; meanwhile the owner made b admin.
	g := store.RoleGuard{ActorID: admin.ID, ActorRole: store.RoleAdmin, TargetRole: store.RoleModerator}
	setRole(t, env, b, store.RoleAdmin)
	if err := st.ChangeStaffRole(ctx, b.ID, store.RoleNone, g); !errors.Is(err, store.ErrRoleChanged) || roleOf(t, env, b.ID) != "admin" {
		t.Fatalf("stale target role: %v, role %q", err, roleOf(t, env, b.ID))
	}
	// The actor lost their role meanwhile.
	setRole(t, env, b, store.RoleModerator)
	setRole(t, env, admin, store.RoleNone)
	if err := st.ChangeStaffRole(ctx, b.ID, store.RoleNone, g); !errors.Is(err, store.ErrRoleChanged) || roleOf(t, env, b.ID) != "moderator" {
		t.Fatalf("stale actor role: %v", err)
	}
	setRole(t, env, admin, store.RoleAdmin)
	if err := st.ChangeStaffRole(ctx, b.ID, store.RoleNone, g); err != nil || roleOf(t, env, b.ID) != "" {
		t.Fatalf("fresh guard: %v", err)
	}
}

// The sign-in answer applies the staff two-factor rule like GET /api/me: no
// permissions yet, the stored role still told.
func TestSignInAnswerFollowsStaffTwoFactorRule(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("uplance.test")
	mod := env.User("mod@uplance.test", pw)
	setRole(t, env, mod, store.RoleModerator)
	if err := env.App.Store.SetSetting(context.Background(), auth.SettingRequireAdminMFA, "1"); err != nil {
		t.Fatal(err)
	}
	var sess httpapi.SessionDTO
	if code := env.Client().Post("/api/auth/login", map[string]string{"email": "mod@uplance.test", "password": pw}, &sess); code != http.StatusOK {
		t.Fatalf("login: %d", code)
	}
	if sess.User.StaffRole != "moderator" || len(sess.User.Permissions) != 0 {
		t.Fatalf("sign-in answer: role %q, permissions %v", sess.User.StaffRole, sess.User.Permissions)
	}
}

// A refused new password comes with a field code the app translates.
func TestWeakPasswordFieldCode(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("uplance.test")
	owner := env.Admin("owner@uplance.test", pw)
	setRole(t, env, owner, store.RoleOwner)
	c := env.Login("owner@uplance.test", pw)
	for pw, want := range map[string]string{"Passwort2026!": "password_common", "1234567890": "password_sequence", "kurz": "password_too_short"} {
		var e apptest.APIError
		code := c.Do(http.MethodPost, "/api/admin/users", map[string]any{"email": "newbie@uplance.test", "password": pw, "setup": "password"}, nil, &e)
		if code != http.StatusUnprocessableEntity || e.Error.FieldCodes["password"] != want || e.Error.Fields["password"] == "" {
			t.Errorf("%q: %d %+v", pw, code, e.Error)
		}
	}
}
