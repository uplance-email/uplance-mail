package discord_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/discord"
	"uplancemail/internal/store"
)

// A link lookup that fails is never read as "not linked": the unlink queue
// and the role check take no role then, and try again later.
func TestUnreadableLinkTakesNoRole(t *testing.T) {
	env, f, logs, _ := start(t)
	env.User("vera@uplance.test", pw)
	v := env.Login("vera@uplance.test", pw)
	const veraDC = "400000000000000351"
	if got := link(t, env, v, f.user(veraDC, "vera_dc")); got != linked {
		t.Fatalf("link: %q", got)
	}
	discord.Resync(env.App)

	boom := errors.New("database is locked")
	discord.FailLinkLookups(env.App, boom)
	if code := v.Delete("/api/account/discord"); code != 204 {
		t.Fatalf("unlink: %d", code)
	}
	if got := f.roles(veraDC); len(got) == 0 || discord.PendingUnlinks(env.App) != 1 {
		t.Fatalf("roles taken on an unreadable link: %v, %d queued", got, discord.PendingUnlinks(env.App))
	}
	if !strings.Contains(logs.String(), "link unreadable") {
		t.Fatal("not logged")
	}

	// The role check: a member who is not linked keeps the roles while the
	// lookup fails; counted as failed.
	const strangerDC = "400000000000000352"
	f.setRoles(strangerDC, roleVerified)
	res := discordCheck(t, env)
	if res.Fixed != 0 || res.Failed == 0 {
		t.Fatalf("role check: %+v", res)
	}
	waitRoles(t, f, strangerDC, roleVerified)

	discord.FailLinkLookups(env.App, nil)
	discord.ProcessUnlinks(env.App)
	if n := discord.PendingUnlinks(env.App); n != 0 || len(f.roles(veraDC)) != 0 {
		t.Fatalf("after the database is back: %d queued, roles %v", n, f.roles(veraDC))
	}
	if res := discordCheck(t, env); res.Failed != 0 || res.Fixed != 1 {
		t.Fatalf("role check after: %+v", res)
	}
	waitRoles(t, f, strangerDC)
}

// While backing off from a 429 the callback says "rate", not "discord".
func TestCallbackRateLimited(t *testing.T) {
	env, f, _, _ := start(t)
	env.User("vera@uplance.test", pw)
	v := env.Login("vera@uplance.test", pw)
	f.failOnce("/oauth2/token", rateLimited(30))
	if got := link(t, env, v, f.user("400000000000000361", "vera_dc")); got != failed("rate") {
		t.Fatalf("callback: %q", got)
	}
	// Still backing off: nothing reaches Discord, the same reason.
	before := f.allCalls()
	if got := link(t, env, v, f.user("400000000000000361", "vera_dc")); got != failed("rate") || f.allCalls() != before {
		t.Fatalf("callback during the back-off: %q, %d calls", got, f.allCalls()-before)
	}
	discord.Advance(env.App, 31*time.Second)
	if got := link(t, env, v, f.user("400000000000000361", "vera_dc")); got != linked {
		t.Fatalf("callback after the back-off: %q", got)
	}
}

// A database error during the callback lands on the settings page with
// reason "server", not on a JSON error.
func TestCallbackDatabaseError(t *testing.T) {
	env, f, _, _ := start(t)
	env.User("vera@uplance.test", pw)
	v := env.Login("vera@uplance.test", pw)
	ctx := context.Background()
	if err := env.App.Store.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `ALTER TABLE discord_links RENAME TO discord_links_gone`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := link(t, env, v, f.user("400000000000000371", "vera_dc")); got != failed("server") {
		t.Fatalf("callback: %q", got)
	}
}
