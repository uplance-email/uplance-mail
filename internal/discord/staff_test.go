package discord_test

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/auth"
	"uplancemail/internal/discord"
	"uplancemail/internal/events"
	"uplancemail/internal/store"
)

// Team role ids of the tests, and one the feature does not manage.
const (
	roleTeam    = "300000000000000003"
	roleMod     = "300000000000000004"
	roleSupport = "300000000000000005"
	roleForeign = "500000000000000009" // given by hand on Discord: never touched
)

type adminView struct {
	RoleTeam      string `json:"roleTeam"`
	RoleModerator string `json:"roleModerator"`
	RoleSupport   string `json:"roleSupport"`
	LastSync      *struct {
		Failed    int  `json:"failed"`
		Forbidden bool `json:"forbidden"`
	} `json:"lastSync"`
	RoleError *struct {
		Source    string `json:"source"`
		Error     string `json:"error"`
		Forbidden bool   `json:"forbidden"`
	} `json:"roleError"`
}

// staffRoles configures the three team roles.
func staffRoles(t *testing.T, admin *apptest.Client) {
	t.Helper()
	if code := admin.Put("/api/admin/discord", map[string]any{"roleTeam": roleTeam, "roleModerator": roleMod,
		"roleSupport": roleSupport}, nil); code != 200 {
		t.Fatalf("team role settings: %d", code)
	}
}

// setRole changes a staff role the way the role route does: the store, then
// store.EventRoleChanged to the user.
func setRole(t *testing.T, env *apptest.Env, userID int64, role string) {
	t.Helper()
	prev, err := env.App.Store.SetStaffRole(context.Background(), userID, role)
	if err != nil {
		t.Fatal(err)
	}
	env.App.Bus.Publish(events.Event{Type: store.EventRoleChanged, UserID: userID, Data: store.RoleChange{Role: role, Previous: prev}})
}

func sameRoles(got, want []string) bool {
	a, b := slices.Clone(got), slices.Clone(want)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

// waitRoles waits until the member holds exactly want at Discord (the
// worker applies changes in the background).
func waitRoles(t *testing.T, f *fake, id string, want ...string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !sameRoles(f.roles(id), want) {
		if time.Now().After(deadline) {
			t.Fatalf("roles of %s: %v, want %v", id, f.roles(id), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func missingPermissions(w http.ResponseWriter) {
	writeJSON(w, 403, map[string]any{"message": "Missing Permissions", "code": 50013})
}

func TestStaffRolesGivenOnLink(t *testing.T) {
	env, f, _, admin := start(t) // owner@ has the staff role admin
	staffRoles(t, admin)
	vera := env.User("vera@uplance.test", pw)
	setRole(t, env, vera.ID, store.RoleModerator) // not linked yet: nothing to do
	v := env.Login("vera@uplance.test", pw)
	const veraDC, adminDC = "400000000000000201", "400000000000000202"
	if got := link(t, env, v, f.user(veraDC, "vera_dc")); got != linked {
		t.Fatalf("link: %q", got)
	}
	if got := f.roles(veraDC); !sameRoles(got, []string{roleVerified, roleEarly, roleMod}) {
		t.Fatalf("moderator after the link: %v", got)
	}
	if got := link(t, env, admin, f.user(adminDC, "owner_dc")); got != linked {
		t.Fatalf("link: %q", got)
	}
	if got := f.roles(adminDC); !sameRoles(got, []string{roleVerified, roleEarly, roleTeam}) {
		t.Fatalf("admin after the link: %v", got)
	}
	// The settings page names the roles by kind, the team role too.
	var st status
	if v.Get("/api/account/discord", &st); !slices.Equal(st.Roles, []string{"verified", "early_adopter", "moderator"}) {
		t.Fatalf("status: %+v", st)
	}
	var d adminView
	if admin.Get("/api/admin/discord", &d); d.RoleTeam != roleTeam || d.RoleModerator != roleMod || d.RoleSupport != roleSupport {
		t.Fatalf("admin view: %+v", d)
	}
}

func TestStaffRoleFollowsRoleChanges(t *testing.T) {
	env, f, _, admin := start(t)
	staffRoles(t, admin)
	vera := env.User("vera@uplance.test", pw)
	v := env.Login("vera@uplance.test", pw)
	const id = "400000000000000211"
	link(t, env, v, f.user(id, "vera_dc"))
	f.setRoles(id, roleVerified, roleEarly, roleForeign)

	for _, x := range []struct {
		role string
		want []string
	}{
		{store.RoleModerator, []string{roleVerified, roleEarly, roleMod, roleForeign}},
		{store.RoleSupport, []string{roleVerified, roleEarly, roleSupport, roleForeign}},
		{store.RoleAdmin, []string{roleVerified, roleEarly, roleTeam, roleForeign}},
		{store.RoleNone, []string{roleVerified, roleEarly, roleForeign}},
	} {
		setRole(t, env, vera.ID, x.role)
		waitRoles(t, f, id, x.want...)
	}
	// The worker recorded what it matched: nothing left for the next tick.
	var synced string
	_ = env.App.Store.Reader().QueryRow(`SELECT staff_synced FROM discord_links WHERE user_id = ?`, vera.ID).Scan(&synced)
	if synced != "" {
		t.Fatalf("staff_synced %q", synced)
	}
	before := f.allCalls()
	discord.SyncStaff(env.App)
	if n := f.allCalls() - before; n != 0 {
		t.Fatalf("%d calls with nothing to do", n)
	}
}

func TestStaffRoleTakenBackOnUnlinkAndSuspension(t *testing.T) {
	env, f, _, admin := start(t)
	ctx := context.Background()
	staffRoles(t, admin)
	vera := env.User("vera@uplance.test", pw)
	otto := env.User("otto@uplance.test", pw)
	setRole(t, env, vera.ID, store.RoleModerator)
	setRole(t, env, otto.ID, store.RoleSupport)
	v := env.Login("vera@uplance.test", pw)
	o := env.Login("otto@uplance.test", pw)
	const veraDC, ottoDC = "400000000000000221", "400000000000000222"
	link(t, env, v, f.user(veraDC, "vera_dc"))
	link(t, env, o, f.user(ottoDC, "otto_dc"))
	f.setRoles(veraDC, roleVerified, roleEarly, roleMod, roleForeign)

	// Unlinking takes every role of the feature back, the team role too.
	if code := v.Delete("/api/account/discord"); code != 204 {
		t.Fatalf("unlink: %d", code)
	}
	if got := f.roles(veraDC); !slices.Equal(got, []string{roleForeign}) {
		t.Fatalf("roles after unlink: %v", got)
	}

	// A suspended account loses its team role at the next tick (no event).
	suspended, active := store.UserSuspended, store.UserActive
	if err := env.App.Store.UpdateUser(ctx, otto.ID, store.UserUpdate{Status: &suspended}); err != nil {
		t.Fatal(err)
	}
	discord.SyncStaff(env.App)
	if got := f.roles(ottoDC); !sameRoles(got, []string{roleVerified, roleEarly}) {
		t.Fatalf("suspended: %v", got)
	}
	if err := env.App.Store.UpdateUser(ctx, otto.ID, store.UserUpdate{Status: &active}); err != nil {
		t.Fatal(err)
	}
	discord.SyncStaff(env.App)
	if got := f.roles(ottoDC); !sameRoles(got, []string{roleVerified, roleEarly, roleSupport}) {
		t.Fatalf("active again: %v", got)
	}
}

func TestStaffRoleChangeWithoutEvent(t *testing.T) {
	env, f, _, admin := start(t)
	ctx := context.Background()
	staffRoles(t, admin)
	vera := env.User("vera@uplance.test", pw)
	otto := env.User("otto@uplance.test", pw)
	v := env.Login("vera@uplance.test", pw)
	const id = "400000000000000231"
	link(t, env, v, f.user(id, "vera_dc"))

	// The CLI changes roles without a running server: no event. The tick
	// notices the difference.
	if _, err := env.App.Store.SetStaffRole(ctx, vera.ID, store.RoleSupport); err != nil {
		t.Fatal(err)
	}
	discord.SyncStaff(env.App)
	if got := f.roles(id); !sameRoles(got, []string{roleVerified, roleEarly, roleSupport}) {
		t.Fatalf("after the tick: %v", got)
	}
	// A role change of an account without a link calls nobody.
	before := f.allCalls()
	setRole(t, env, otto.ID, store.RoleModerator)
	discord.SyncStaff(env.App)
	time.Sleep(50 * time.Millisecond) // the worker had its chance too
	if n := f.allCalls() - before; n != 0 {
		t.Fatalf("%d calls for an account without a link", n)
	}
}

func TestStaffRoleSettingsValidation(t *testing.T) {
	_, _, _, admin := start(t)
	for _, x := range []struct {
		in    map[string]any
		field string
		msg   string
	}{
		{map[string]any{"roleTeam": roleVerified}, "roleTeam", "Must differ from the Verified role."},
		{map[string]any{"roleSupport": roleEarly}, "roleSupport", "Must differ from the Early Adopter role."},
		{map[string]any{"roleTeam": roleTeam, "roleModerator": roleTeam}, "roleModerator", "Must differ from the Team role."},
		{map[string]any{"roleModerator": roleMod, "roleSupport": roleMod}, "roleSupport", "Must differ from the Moderator role."},
		{map[string]any{"roleModerator": "123"}, "roleModerator", "Not a Discord id"},
		{map[string]any{"roleSupport": "12ab"}, "roleSupport", "Not a Discord id"},
		{map[string]any{"roleTeam": "99999999999999999999"}, "roleTeam", "Not a Discord id"}, // above 2^64
	} {
		var e apptest.APIError
		if code := admin.Do("PUT", "/api/admin/discord", x.in, nil, &e); code != 422 || !strings.HasPrefix(e.Error.Fields[x.field], x.msg) {
			t.Fatalf("%v: %d %+v", x.in, code, e)
		}
	}
	var d adminView
	if admin.Get("/api/admin/discord", &d); d.RoleTeam != "" || d.RoleModerator != "" || d.RoleSupport != "" {
		t.Fatalf("a refused request saved: %+v", d)
	}
	staffRoles(t, admin)
	// Checked against the settings as they will be: Verified may not take
	// the team role's id (reported on the later field).
	var e apptest.APIError
	if code := admin.Do("PUT", "/api/admin/discord", map[string]any{"roleVerified": roleTeam}, nil, &e); code != 422 ||
		e.Error.Fields["roleTeam"] != "Must differ from the Verified role." {
		t.Fatalf("verified = team: %d %+v", code, e)
	}
	// Empty: not given.
	if code := admin.Put("/api/admin/discord", map[string]any{"roleSupport": ""}, nil); code != 200 {
		t.Fatalf("clear: %d", code)
	}
	if admin.Get("/api/admin/discord", &d); d.RoleTeam != roleTeam || d.RoleModerator != roleMod || d.RoleSupport != "" {
		t.Fatalf("after clearing support: %+v", d)
	}
}

func TestStaffRoleIdChangeRetiresTheOldOne(t *testing.T) {
	env, f, _, admin := start(t)
	ctx := context.Background()
	staffRoles(t, admin)
	vera := env.User("vera@uplance.test", pw)
	setRole(t, env, vera.ID, store.RoleModerator)
	v := env.Login("vera@uplance.test", pw)
	const veraDC, adminDC = "400000000000000241", "400000000000000242"
	link(t, env, v, f.user(veraDC, "vera_dc"))
	link(t, env, admin, f.user(adminDC, "owner_dc"))
	waitRoles(t, f, veraDC, roleVerified, roleEarly, roleMod)
	waitRoles(t, f, adminDC, roleVerified, roleEarly, roleTeam)

	// A new moderator role; the team role's id becomes the support role
	// (in use again, so not retired), the team role is left empty.
	newMod := "300000000000000006"
	if code := admin.Put("/api/admin/discord", map[string]any{"roleModerator": newMod, "roleTeam": "", "roleSupport": roleTeam}, nil); code != 200 {
		t.Fatalf("settings: %d", code)
	}
	retired := func() []string {
		var out []string
		rows, err := env.App.Store.Reader().QueryContext(ctx, `SELECT role_id FROM discord_retired_roles ORDER BY role_id`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var r string
			_ = rows.Scan(&r)
			out = append(out, r)
		}
		return out
	}
	// Taken back right away by the sync after the change, or still waiting.
	if got := retired(); len(got) > 0 && !slices.Equal(got, []string{roleMod, roleSupport}) {
		t.Fatalf("retired: %v", got)
	}
	if r := discord.Resync(env.App); r == nil || r.Failed != 0 {
		t.Fatalf("resync: %+v", r)
	}
	if got := f.roles(veraDC); !sameRoles(got, []string{roleVerified, roleEarly, newMod}) {
		t.Fatalf("moderator after the change: %v", got)
	}
	if got := f.roles(adminDC); !sameRoles(got, []string{roleVerified, roleEarly}) {
		t.Fatalf("admin after the change: %v", got)
	}
	if got := retired(); len(got) != 0 {
		t.Fatalf("retired roles left after a clean resync: %v", got)
	}
}

func TestStaffRoleRefusedByDiscord(t *testing.T) {
	env, f, logs, admin := start(t)
	staffRoles(t, admin)
	vera := env.User("vera@uplance.test", pw)
	v := env.Login("vera@uplance.test", pw)
	const id = "400000000000000251"
	link(t, env, v, f.user(id, "vera_dc"))
	waitRoles(t, f, id, roleVerified, roleEarly)

	// The team role is above the bot's own: Discord refuses.
	f.failOnce("/roles/"+roleTeam, missingPermissions)
	setRole(t, env, vera.ID, store.RoleAdmin)
	var d adminView
	deadline := time.Now().Add(5 * time.Second)
	for admin.Get("/api/admin/discord", &d); d.RoleError == nil; admin.Get("/api/admin/discord", &d) {
		if time.Now().After(deadline) {
			t.Fatal("the refusal is not shown on the admin page")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !d.RoleError.Forbidden || d.RoleError.Source != "staff" || !strings.Contains(d.RoleError.Error, roleTeam) ||
		!strings.Contains(d.RoleError.Error, "403") {
		t.Fatalf("role error: %+v", d.RoleError)
	}
	if got := f.roles(id); !sameRoles(got, []string{roleVerified, roleEarly}) {
		t.Fatalf("roles after the refusal: %v", got)
	}
	out := logs.String()
	if !strings.Contains(out, "staff roles not synced") {
		t.Fatalf("not logged:\n%s", out)
	}
	for _, s := range []string{fakeBot, fakeSecret, id, "vera@uplance.test"} {
		if strings.Contains(out, s) {
			t.Fatalf("log carries %q:\n%s", s, out)
		}
	}
	// The member waits (back-off): the next tick sends nothing.
	before := f.allCalls()
	discord.SyncStaff(env.App)
	if n := f.allCalls() - before; n != 0 {
		t.Fatalf("%d calls during the back-off", n)
	}
	// Fixed on Discord: after the back-off the role is given and the error
	// is gone.
	discord.Advance(env.App, 2*time.Minute)
	discord.SyncStaff(env.App)
	if got := f.roles(id); !sameRoles(got, []string{roleVerified, roleEarly, roleTeam}) {
		t.Fatalf("roles after the back-off: %v", got)
	}
	if admin.Get("/api/admin/discord", &d); d.RoleError != nil {
		t.Fatalf("role error still shown: %+v", d.RoleError)
	}

	// A refused removal whose cause went away without an event (the CLI
	// put the role back): nothing waits any more, the next clean resync
	// ends the error.
	ctx := context.Background()
	f.failOnce("/roles/"+roleTeam, missingPermissions)
	if _, err := env.App.Store.SetStaffRole(ctx, vera.ID, store.RoleNone); err != nil {
		t.Fatal(err)
	}
	discord.SyncStaff(env.App)
	if admin.Get("/api/admin/discord", &d); d.RoleError == nil || !d.RoleError.Forbidden {
		t.Fatalf("refused removal: %+v", d.RoleError)
	}
	if _, err := env.App.Store.SetStaffRole(ctx, vera.ID, store.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	discord.SyncStaff(env.App)
	if r := discord.Resync(env.App); r == nil || r.Failed != 0 {
		t.Fatalf("resync: %+v", r)
	}
	if admin.Get("/api/admin/discord", &d); d.RoleError != nil {
		t.Fatalf("role error after a clean resync: %+v", d.RoleError)
	}

	// The full resync reports a refusal as such too.
	f.setRoles(id, roleVerified, roleEarly)
	f.failOnce("/roles/"+roleTeam, missingPermissions)
	if r := discord.Resync(env.App); r == nil || r.Failed != 1 || !r.Forbidden {
		t.Fatalf("resync: %+v", r)
	}
	if admin.Get("/api/admin/discord", &d); d.LastSync == nil || !d.LastSync.Forbidden {
		t.Fatalf("admin view: %+v", d.LastSync)
	}
}

func TestStaffRoleTakenBackWhileSwitchedOff(t *testing.T) {
	env, f, _, admin := start(t)
	staffRoles(t, admin)
	vera := env.User("vera@uplance.test", pw)
	setRole(t, env, vera.ID, store.RoleModerator)
	v := env.Login("vera@uplance.test", pw)
	const id = "400000000000000261"
	link(t, env, v, f.user(id, "vera_dc"))
	waitRoles(t, f, id, roleVerified, roleEarly, roleMod)
	if code := admin.Put("/api/admin/discord", map[string]any{"enabled": false}, nil); code != 200 {
		t.Fatal(code)
	}
	discord.Resync(env.App)

	// Losing a role does not wait for the switch; nothing is granted.
	setRole(t, env, vera.ID, store.RoleNone)
	waitRoles(t, f, id, roleVerified, roleEarly)
	setRole(t, env, vera.ID, store.RoleSupport)
	discord.SyncStaff(env.App)
	time.Sleep(50 * time.Millisecond)
	if got := f.roles(id); !sameRoles(got, []string{roleVerified, roleEarly}) {
		t.Fatalf("granted while switched off: %v", got)
	}
	// Switched on: the resync after the change gives it.
	if code := admin.Put("/api/admin/discord", map[string]any{"enabled": true}, nil); code != 200 {
		t.Fatal(code)
	}
	discord.Resync(env.App)
	waitRoles(t, f, id, roleVerified, roleEarly, roleSupport)
}

// secondFactor gives the user a TOTP secret (confirmed = 2FA on; not
// confirmed = enrollment started, which does not count).
func secondFactor(t *testing.T, env *apptest.Env, userID int64, confirmed bool) {
	t.Helper()
	at := 0
	if confirmed {
		at = 1
	}
	ctx := context.Background()
	if err := env.App.Store.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO auth_totp (user_id, secret, confirmed_at, created_at) VALUES (?, 'JBSWY3DPEHPK3PXP', ?, 1)
			ON CONFLICT (user_id) DO UPDATE SET confirmed_at = excluded.confirmed_at`, userID, at)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// With the staff two-factor rule on, a team member without 2FA is an
// ordinary user (docs/TEAM.md), on Discord too: someone with only their
// password must not get the team role by linking their own account.
func TestStaffRoleNeedsTwoFactorUnderTheRule(t *testing.T) {
	env, f, _, admin := start(t)
	ctx := context.Background()
	staffRoles(t, admin)
	vera := env.User("vera@uplance.test", pw)
	otto := env.User("otto@uplance.test", pw)
	setRole(t, env, vera.ID, store.RoleModerator)
	setRole(t, env, otto.ID, store.RoleSupport)
	v := env.Login("vera@uplance.test", pw)
	o := env.Login("otto@uplance.test", pw)
	const veraDC, ottoDC = "400000000000000271", "400000000000000272"
	// Otto links while the rule is off: the team role, without 2FA.
	link(t, env, o, f.user(ottoDC, "otto_dc"))
	waitRoles(t, f, ottoDC, roleVerified, roleEarly, roleSupport)

	rule := func(on string) {
		t.Helper()
		if err := env.App.Store.SetSetting(ctx, auth.SettingRequireAdminMFA, on); err != nil {
			t.Fatal(err)
		}
	}
	rule("1")
	// Switched on: otto loses the role at the next tick.
	discord.SyncStaff(env.App)
	if got := f.roles(ottoDC); !sameRoles(got, []string{roleVerified, roleEarly}) {
		t.Fatalf("otto under the rule without 2FA: %v", got)
	}
	// Vera links under the rule without 2FA: no team role, none shown.
	if got := link(t, env, v, f.user(veraDC, "vera_dc")); got != linked {
		t.Fatalf("link: %q", got)
	}
	if got := f.roles(veraDC); !sameRoles(got, []string{roleVerified, roleEarly}) {
		t.Fatalf("vera linked without 2FA: %v", got)
	}
	var st status
	if v.Get("/api/account/discord", &st); !slices.Equal(st.Roles, []string{"verified", "early_adopter"}) {
		t.Fatalf("status without 2FA: %+v", st)
	}
	// An enrollment that was started but never confirmed is no second factor.
	secondFactor(t, env, vera.ID, false)
	discord.SyncStaff(env.App)
	if got := f.roles(veraDC); !sameRoles(got, []string{roleVerified, roleEarly}) {
		t.Fatalf("vera with an unconfirmed authenticator: %v", got)
	}
	// 2FA on: the role follows within the minute.
	secondFactor(t, env, vera.ID, true)
	discord.SyncStaff(env.App)
	if got := f.roles(veraDC); !sameRoles(got, []string{roleVerified, roleEarly, roleMod}) {
		t.Fatalf("vera with 2FA: %v", got)
	}
	if v.Get("/api/account/discord", &st); !slices.Equal(st.Roles, []string{"verified", "early_adopter", "moderator"}) {
		t.Fatalf("status with 2FA: %+v", st)
	}
	// The full resync applies the same rule.
	if r := discord.Resync(env.App); r == nil || r.Failed != 0 {
		t.Fatalf("resync: %+v", r)
	}
	if got := f.roles(ottoDC); !sameRoles(got, []string{roleVerified, roleEarly}) {
		t.Fatalf("otto after the resync: %v", got)
	}
	if got := f.roles(veraDC); !sameRoles(got, []string{roleVerified, roleEarly, roleMod}) {
		t.Fatalf("vera after the resync: %v", got)
	}
	// Switched off again: otto gets the role back.
	rule("0")
	discord.SyncStaff(env.App)
	if got := f.roles(ottoDC); !sameRoles(got, []string{roleVerified, roleEarly, roleSupport}) {
		t.Fatalf("otto after the rule was switched off: %v", got)
	}
}
