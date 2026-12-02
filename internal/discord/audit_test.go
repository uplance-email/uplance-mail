package discord_test

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/discord"
	"uplancemail/internal/store"
)

// The role check corrects roles changed by hand on Discord: a member who is
// not linked loses every managed role, a linked member gets exactly the
// roles of the rules. Foreign roles, the guild's owner and bots stay.
func TestRoleCheckCorrectsDrift(t *testing.T) {
	env, f, _, admin := start(t)
	staffRoles(t, admin)
	vera := env.User("vera@uplance.test", pw)
	v := env.Login("vera@uplance.test", pw)
	const (
		veraDC     = "400000000000000301" // linked, no staff role
		strangerDC = "400000000000000302" // not linked, roles given by hand
		ownerDC    = "400000000000000303" // the guild's owner, not linked
		botDC      = "400000000000000304"
		plainDC    = "400000000000000305" // not linked, only a foreign role
	)
	if got := link(t, env, v, f.user(veraDC, "vera_dc")); got != linked {
		t.Fatalf("link: %q", got)
	}
	discord.Resync(env.App) // the one the settings started is over
	// By hand on Discord: Vera loses Verified and gets Team; a stranger gets
	// Verified, Team and a foreign role.
	f.setRoles(veraDC, roleEarly, roleTeam, roleForeign)
	f.setRoles(strangerDC, roleVerified, roleTeam, roleForeign)
	f.setRoles(ownerDC, roleTeam)
	f.setRoles(botDC, roleVerified)
	f.setRoles(plainDC, roleForeign)
	f.mu.Lock()
	f.owner, f.bots[botDC] = ownerDC, true
	f.mu.Unlock()

	res := discordCheck(t, env)
	if res.Fixed != 2 || res.Failed != 0 || res.Members != 5 {
		t.Fatalf("result: %+v", res)
	}
	waitRoles(t, f, veraDC, roleVerified, roleEarly, roleForeign)
	waitRoles(t, f, strangerDC, roleForeign)
	waitRoles(t, f, ownerDC, roleTeam)
	waitRoles(t, f, botDC, roleVerified)
	waitRoles(t, f, plainDC, roleForeign)

	// Nothing drifted: no role call at all.
	before := f.allCalls()
	if res := discordCheck(t, env); res.Fixed != 0 || res.Failed != 0 {
		t.Fatalf("second run: %+v", res)
	}
	if n := f.allCalls() - before; n != 2 { // the guild and one page of members
		t.Fatalf("calls without drift: %d", n)
	}

	// A staff role on Discord follows the account, the check included.
	setRole(t, env, vera.ID, store.RoleSupport)
	waitRoles(t, f, veraDC, roleVerified, roleEarly, roleSupport, roleForeign)
	f.setRoles(veraDC, roleVerified, roleEarly, roleForeign) // support taken by hand
	discordCheck(t, env)
	waitRoles(t, f, veraDC, roleVerified, roleEarly, roleSupport, roleForeign)

	var d struct {
		LastCheck *struct {
			Members int `json:"members"`
		} `json:"lastCheck"`
	}
	if admin.Get("/api/admin/discord", &d); d.LastCheck == nil || d.LastCheck.Members != 5 {
		t.Fatalf("admin view: %+v", d.LastCheck)
	}
}

// More than one page of members: the check reads them all.
func TestRoleCheckPages(t *testing.T) {
	env, f, _, _ := start(t)
	for i := range 1001 {
		f.setRoles(fmt.Sprintf("4000000000%08d", i+1))
	}
	last := fmt.Sprintf("4000000000%08d", 1001)
	f.setRoles(last, roleVerified)
	res := discordCheck(t, env)
	if res.Members != 1001 || res.Fixed != 1 {
		t.Fatalf("result: %+v", res)
	}
	waitRoles(t, f, last)
}

// Without the Server Members Intent the list is refused: shown on the admin
// page, nothing changed.
func TestRoleCheckWithoutIntent(t *testing.T) {
	env, f, _, admin := start(t)
	const strangerDC = "400000000000000311"
	f.setRoles(strangerDC, roleVerified)
	f.mu.Lock()
	f.noIntent = true
	f.mu.Unlock()
	res := discordCheck(t, env)
	if !res.Intent || res.Failed != 1 {
		t.Fatalf("result: %+v", res)
	}
	waitRoles(t, f, strangerDC, roleVerified)
	var d adminView
	if admin.Get("/api/admin/discord", &d); d.RoleError == nil || d.RoleError.Source != "audit" || !d.RoleError.Forbidden {
		t.Fatalf("role error: %+v", d.RoleError)
	}
	// A clean resync (it never reads the member list) keeps it.
	if r := discord.Resync(env.App); r == nil || r.Failed != 0 {
		t.Fatalf("resync: %+v", r)
	}
	if admin.Get("/api/admin/discord", &d); d.RoleError == nil || d.RoleError.Source != "audit" {
		t.Fatalf("role error after a resync: %+v", d.RoleError)
	}
	// Granted later: the next clean check clears it.
	f.mu.Lock()
	f.noIntent = false
	f.mu.Unlock()
	if res := discordCheck(t, env); res.Intent || res.Fixed != 1 {
		t.Fatalf("after the intent: %+v", res)
	}
	if admin.Get("/api/admin/discord", &d); d.RoleError != nil {
		t.Fatalf("role error kept: %+v", d.RoleError)
	}
}

// Switched off: no check.
func TestRoleCheckOnlyWhileEnabled(t *testing.T) {
	env, f, _, admin := start(t)
	if code := admin.Put("/api/admin/discord", map[string]any{"enabled": false}, nil); code != 200 {
		t.Fatalf("settings: %d", code)
	}
	f.setRoles("400000000000000321", roleVerified)
	if res := discordCheckRaw(env); res != nil {
		t.Fatalf("ran while off: %+v", res)
	}
	waitRoles(t, f, "400000000000000321", roleVerified)
}

// discordCheckRaw runs the role check now.
func discordCheckRaw(env *apptest.Env) *discord.AuditResult { return discord.CheckRoles(env.App) }

func discordCheck(t *testing.T, env *apptest.Env) *discord.AuditResult {
	t.Helper()
	res := discordCheckRaw(env)
	if res == nil {
		t.Fatal("role check did not run")
	}
	return res
}

// A member list whose last id does not move on (malformed) is refused at
// once instead of being read again up to the page limit.
func TestRoleCheckStopsOnAStuckPage(t *testing.T) {
	env, f, _, _ := start(t)
	f.failOnce("/guilds/"+fakeGuild+"/members", func(w http.ResponseWriter) {
		page := make([]map[string]any, 1000)
		for i := range page {
			page[i] = map[string]any{"user": map[string]any{"id": ""}, "roles": []string{}}
		}
		writeJSON(w, 200, page)
	})
	res := discordCheck(t, env)
	if res.Failed != 1 || res.Fixed != 0 {
		t.Fatalf("result: %+v", res)
	}
	if n := f.countCalls("GET", "/api/v10/guilds/"+fakeGuild+"/members"); n != 1 {
		t.Fatalf("member list read %d times", n)
	}
}

// A 429 during a resync ends it: the rest would only be refused locally,
// one pace per member, and counted as failed.
func TestResyncStopsWhileRateLimited(t *testing.T) {
	env, f, _, _ := start(t)
	ids := []string{"400000000000000341", "400000000000000342", "400000000000000343"}
	for i, id := range ids {
		addr := fmt.Sprintf("u%d@uplance.test", i)
		env.User(addr, pw)
		if got := link(t, env, env.Login(addr, pw), f.user(id, fmt.Sprintf("u%d_dc", i))); got != linked {
			t.Fatalf("link %d: %q", i, got)
		}
	}
	discord.Resync(env.App)
	for _, id := range ids {
		f.setRoles(id)
	}
	f.failOnce("/members/"+ids[0], rateLimited(30))
	before := f.allCalls()
	r := discord.Resync(env.App)
	if r == nil || r.Members != 1 || r.Failed != 1 || r.Error == "" {
		t.Fatalf("resync: %+v", r)
	}
	if n := f.allCalls() - before; n != 1 {
		t.Fatalf("%d calls during the back-off", n)
	}
	discord.Advance(env.App, 31*time.Second)
	if r := discord.Resync(env.App); r == nil || r.Members != 3 || r.Failed != 0 || r.Changed != 3 {
		t.Fatalf("resync after the back-off: %+v", r)
	}
}
