package discord_test

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/discord"
	"uplancemail/internal/store"
)

// countCalls counts the calls the fake got for a path.
func (f *fake) countCalls(method, path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c == method+" "+path {
			n++
		}
	}
	return n
}

func (f *fake) allCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func rateLimited(retryAfter float64) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		writeJSON(w, 429, map[string]any{"message": "You are being rate limited.", "retry_after": retryAfter, "global": false})
	}
}

func TestUsernameLookupCachedSharedAndBackedOff(t *testing.T) {
	env, f, _, _ := start(t)
	env.User("vera@uplance.test", pw)
	c := env.Login("vera@uplance.test", pw)
	const id = "400000000000000061"
	const path = "/api/v10/users/" + id
	if got := link(t, env, c, f.user(id, "vera_dc")); got != linked {
		t.Fatalf("link: %q", got)
	}
	discord.Resync(env.App) // let the sync after the settings change finish
	discord.ForgetNames(env.App)

	// Discord fails slowly: concurrent status calls share one lookup.
	f.failOnce(path, func(w http.ResponseWriter) {
		time.Sleep(300 * time.Millisecond)
		writeJSON(w, 500, map[string]any{"message": "oops"})
	})
	var wg sync.WaitGroup
	names := make([]string, 5)
	for i := range names {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var st status
			if code := c.Get("/api/account/discord", &st); code != 200 {
				t.Errorf("status: %d", code)
			}
			names[i] = st.Username
		}(i)
	}
	wg.Wait()
	if n := f.countCalls("GET", path); n != 1 {
		t.Fatalf("%d lookups for concurrent status calls, want 1", n)
	}
	for _, n := range names {
		if n != "" {
			t.Fatalf("names %q", names)
		}
	}
	// The failure is cached: no new call for a minute.
	var st status
	c.Get("/api/account/discord", &st)
	if n := f.countCalls("GET", path); n != 1 || st.Username != "" {
		t.Fatalf("after the failure: %d calls, name %q", n, st.Username)
	}
	discord.Advance(env.App, 2*time.Minute)
	if c.Get("/api/account/discord", &st); st.Username != "vera_dc" || f.countCalls("GET", path) != 2 {
		t.Fatalf("after a minute: %q, %d calls", st.Username, f.countCalls("GET", path))
	}

	// A 429 with a long Retry-After: nothing of this module reaches Discord
	// until it has passed.
	discord.ForgetNames(env.App)
	f.failOnce(path, rateLimited(30))
	c.Get("/api/account/discord", &st)
	before := f.allCalls()
	discord.ForgetNames(env.App)
	c.Get("/api/account/discord", &st)
	if r := discord.Resync(env.App); r == nil || r.Failed != 1 {
		t.Fatalf("resync while backing off: %+v", r)
	}
	if n := f.allCalls(); n != before {
		t.Fatalf("%d calls reached Discord during the back-off", n-before)
	}
	discord.Advance(env.App, 31*time.Second)
	if r := discord.Resync(env.App); r == nil || r.Failed != 0 {
		t.Fatalf("resync after the back-off: %+v", r)
	}

	// The status route has its own rate limit.
	limited := false
	for range 40 {
		if code := c.Get("/api/account/discord", nil); code == 429 {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("status is not rate limited")
	}
}

func TestEarlyRoleMustDifferFromVerifiedAfterMerge(t *testing.T) {
	_, _, _, admin := start(t)
	for _, in := range []map[string]any{{"roleEarlyAdopter": roleVerified}, {"roleVerified": roleEarly}} {
		var e apptest.APIError
		if code := admin.Do("PUT", "/api/admin/discord", in, nil, &e); code != 422 || e.Error.Fields["roleEarlyAdopter"] == "" {
			t.Fatalf("%v: %d %+v", in, code, e)
		}
	}
	var d struct {
		RoleVerified     string `json:"roleVerified"`
		RoleEarlyAdopter string `json:"roleEarlyAdopter"`
	}
	if admin.Get("/api/admin/discord", &d); d.RoleVerified != roleVerified || d.RoleEarlyAdopter != roleEarly {
		t.Fatalf("settings changed: %+v", d)
	}
}

func TestRetiredRoleSurvivesRestart(t *testing.T) {
	env, f, _, admin := start(t)
	ctx := context.Background()
	env.User("vera@uplance.test", pw)
	v := env.Login("vera@uplance.test", pw)
	const id = "400000000000000071"
	link(t, env, v, f.user(id, "vera_dc"))
	discord.Resync(env.App)

	// Replaced while switched off: the resync takes nothing back yet.
	newEarly := "300000000000000008"
	if code := admin.Put("/api/admin/discord", map[string]any{"enabled": false, "roleEarlyAdopter": newEarly}, nil); code != 200 {
		t.Fatal(code)
	}
	discord.Resync(env.App)
	var retired string
	if err := env.App.Store.Reader().QueryRowContext(ctx, `SELECT role_id FROM discord_retired_roles`).Scan(&retired); err != nil || retired != roleEarly {
		t.Fatalf("retired role not stored: %q %v", retired, err)
	}
	discord.Restart(env.App)
	if err := env.App.Store.SetSetting(ctx, discord.SettingEnabled, "1"); err != nil {
		t.Fatal(err)
	}
	if r := discord.Resync(env.App); r == nil || r.Failed != 0 {
		t.Fatalf("resync: %+v", r)
	}
	if got := f.roles(id); !slices.Equal(got, []string{roleVerified, newEarly}) {
		t.Fatalf("roles after the restart: %v", got)
	}
	var n int
	_ = env.App.Store.Reader().QueryRowContext(ctx, `SELECT count(*) FROM discord_retired_roles`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d retired roles left after a clean resync", n)
	}
}

func TestRelinkDuringUnlink(t *testing.T) {
	env, f, _, _ := start(t)
	ctx := context.Background()
	vera := env.User("vera@uplance.test", pw)
	v := env.Login("vera@uplance.test", pw)
	const id = "400000000000000081"
	link(t, env, v, f.user(id, "vera_dc"))
	discord.Resync(env.App)

	// While the worker takes the first role back, the account is linked again.
	f.failOnce("/members/"+id+"/roles/"+roleVerified, func(w http.ResponseWriter) {
		if err := env.App.Store.Write(ctx, func(tx *store.Tx) error {
			if _, err := tx.ExecContext(ctx, `INSERT INTO discord_links (user_id, discord_user_id, linked_at) VALUES (?, ?, 0)`, vera.ID, id); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `DELETE FROM discord_unlinks WHERE discord_user_id = ?`, id)
			return err
		}); err != nil {
			t.Error(err)
		}
		f.mu.Lock()
		delete(f.members[id], roleVerified)
		f.mu.Unlock()
		w.WriteHeader(204)
	})
	if code := v.Delete("/api/account/discord"); code != 204 {
		t.Fatalf("unlink: %d", code)
	}
	if got := f.roles(id); !slices.Equal(got, []string{roleVerified, roleEarly}) {
		t.Fatalf("roles after the relink: %v", got)
	}
	if n := discord.PendingUnlinks(env.App); n != 0 {
		t.Fatalf("%d removals queued", n)
	}
}

func TestUnlinkQueueBackoff(t *testing.T) {
	env, f, logs, _ := start(t)
	ctx := context.Background()
	discord.Resync(env.App)
	discord.Restart(env.App) // a service without the worker: only this test drains the queue
	ids := []string{"400000000000000091", "400000000000000092", "400000000000000093"}
	queue := func(ids ...string) {
		t.Helper()
		now := time.Now().UnixMilli()
		if err := env.App.Store.Write(ctx, func(tx *store.Tx) error {
			for i, id := range ids {
				if _, err := tx.ExecContext(ctx, `INSERT INTO discord_unlinks (discord_user_id, queued_at) VALUES (?, ?)`, id, now+int64(i)); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		for _, id := range ids {
			f.setRoles(id, roleVerified)
		}
	}
	warnings := func() int { return strings.Count(logs.String(), "roles not taken back yet") }
	queue(ids...)

	// The head of the queue gets a 403: the batch stops there.
	f.failOnce("/members/"+ids[0]+"/roles/"+roleVerified, func(w http.ResponseWriter) {
		writeJSON(w, 403, map[string]any{"message": "Missing Permissions", "code": 50013})
	})
	discord.ProcessUnlinks(env.App)
	if len(f.roles(ids[1])) != 1 || len(f.roles(ids[2])) != 1 || discord.PendingUnlinks(env.App) != 3 {
		t.Fatalf("the batch went on after a 403: %v %v", f.roles(ids[1]), f.roles(ids[2]))
	}
	var next int64
	var attempts int
	_ = env.App.Store.Reader().QueryRowContext(ctx, `SELECT next_attempt_at, attempts FROM discord_unlinks WHERE discord_user_id = ?`, ids[0]).Scan(&next, &attempts)
	if attempts != 1 || next <= time.Now().UnixMilli() {
		t.Fatalf("no back-off: next %d, attempts %d", next, attempts)
	}
	if w := warnings(); w != 1 {
		t.Fatalf("%d warnings", w)
	}
	// The failed row waits; the rows behind it are not blocked.
	discord.ProcessUnlinks(env.App)
	if len(f.roles(ids[1])) != 0 || len(f.roles(ids[2])) != 0 || discord.PendingUnlinks(env.App) != 1 || len(f.roles(ids[0])) != 1 {
		t.Fatalf("after the second batch: %d queued", discord.PendingUnlinks(env.App))
	}
	discord.Advance(env.App, 2*time.Minute)
	discord.ProcessUnlinks(env.App)
	if discord.PendingUnlinks(env.App) != 0 || len(f.roles(ids[0])) != 0 {
		t.Fatalf("after the back-off: %d queued", discord.PendingUnlinks(env.App))
	}

	// Other failures do not stop the batch, and log one warning for all.
	more := []string{"400000000000000094", "400000000000000095"}
	queue(more...)
	for _, id := range more {
		f.failOnce("/members/"+id+"/roles/"+roleVerified, func(w http.ResponseWriter) { writeJSON(w, 500, map[string]any{"message": "oops"}) })
	}
	before := warnings()
	discord.ProcessUnlinks(env.App)
	if f.countCalls("DELETE", "/api/v10/guilds/"+fakeGuild+"/members/"+more[1]+"/roles/"+roleVerified) != 1 {
		t.Fatal("the second row was not tried")
	}
	if w := warnings() - before; w != 1 {
		t.Fatalf("%d warnings for one batch", w)
	}
}

func TestLiveStatesPerUserCapped(t *testing.T) {
	env, f, _, _ := start(t)
	env.User("vera@uplance.test", pw)
	c := env.Login("vera@uplance.test", pw)
	var states []string
	for range 4 {
		states = append(states, startLink(t, c))
	}
	if got := callback(t, c, env.URL, url.Values{"state": {states[0]}, "code": {f.user("400000000000000101", "vera_dc")}}); got != failed("state") {
		t.Fatalf("oldest state: %q", got)
	}
	if got := callback(t, c, env.URL, url.Values{"state": {states[1]}, "code": {f.user("400000000000000101", "vera_dc")}}); got != linked {
		t.Fatalf("second state: %q", got)
	}
}
