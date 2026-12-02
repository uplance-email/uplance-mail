package discord_test

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "uplancemail/internal/admin" // the admin route that deletes accounts
	"uplancemail/internal/apptest"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/discord"
	"uplancemail/internal/store"
)

type status struct {
	Available bool     `json:"available"`
	Linked    bool     `json:"linked"`
	Username  string   `json:"username"`
	Roles     []string `json:"roles"`
}

// startLink asks for the authorize URL and returns its state.
func startLink(t *testing.T, c *apptest.Client) string {
	t.Helper()
	var out struct {
		URL string `json:"url"`
	}
	if code := c.Post("/api/account/discord/start", nil, &out); code != 200 {
		t.Fatalf("start: %d", code)
	}
	u, err := url.Parse(out.URL)
	if err != nil || u.Scheme != "https" || u.Host != "discord.com" || u.Path != "/oauth2/authorize" {
		t.Fatalf("authorize URL %q", out.URL)
	}
	q := u.Query()
	if q.Get("scope") != "identify guilds.join" || q.Get("prompt") != "consent" || q.Get("client_id") != fakeClientID ||
		q.Get("redirect_uri") != publicURL+"/api/discord/callback" || q.Get("response_type") != "code" {
		t.Fatalf("authorize query %v", q)
	}
	if len(q.Get("state")) < 43 { // 32 bytes, base64url
		t.Fatalf("state too short: %q", q.Get("state"))
	}
	return q.Get("state")
}

// callback plays the browser coming back from Discord; it returns where the
// server sends it.
func callback(t *testing.T, c *apptest.Client, base string, q url.Values) string {
	t.Helper()
	hc := *c.HTTP
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Get(base + "/api/discord/callback?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("callback: HTTP %d", resp.StatusCode)
	}
	return resp.Header.Get("Location")
}

func link(t *testing.T, env *apptest.Env, c *apptest.Client, code string) string {
	t.Helper()
	state := startLink(t, c)
	return callback(t, c, env.URL, url.Values{"state": {state}, "code": {code}})
}

const linked = "/settings/account?discord=linked"

func failed(reason string) string { return "/settings/account?discord=error&reason=" + reason }

// Several accounts in one browser (review L2): a link started in slot 1
// completes for that slot's account; Discord's redirect names no slot.
func TestLinkFromSecondSlot(t *testing.T) {
	env, f, _, _ := start(t)
	env.User("wim@uplance.test", pw)
	env.User("xena@uplance.test", pw)
	c := env.Client()
	var s struct {
		CSRFToken string `json:"csrfToken"`
	}
	if code := c.Post("/api/auth/login", map[string]string{"email": "wim@uplance.test", "password": pw}, &s); code != 200 {
		t.Fatalf("slot 0 sign-in: %d", code)
	}
	second := *c
	second.Header = http.Header{httpapi.AccountHeader: {"1"}}
	if code := second.Post("/api/auth/login", map[string]string{"email": "xena@uplance.test", "password": pw}, &s); code != 200 {
		t.Fatalf("slot 1 sign-in: %d", code)
	}
	second.CSRF = s.CSRFToken
	code := f.user("400000000000000077", "xena_dc")
	state := startLink(t, &second)
	plain := *c // the redirect from Discord: no slot named
	if got := callback(t, &plain, env.URL, url.Values{"state": {state}, "code": {code}}); got != linked {
		t.Fatalf("link from slot 1: %q", got)
	}
	var st status
	if second.Get("/api/account/discord", &st); !st.Linked || st.Username != "xena_dc" {
		t.Fatalf("slot 1 account after: %+v", st)
	}
	if c.Get("/api/account/discord", &st); st.Linked {
		t.Fatalf("slot 0 account was linked: %+v", st)
	}
}

func TestLinkFlow(t *testing.T) {
	env, f, _, _ := start(t)
	env.User("vera@uplance.test", pw)
	c := env.Login("vera@uplance.test", pw)

	var st status
	if c.Get("/api/account/discord", &st); !st.Available || st.Linked {
		t.Fatalf("before: %+v", st)
	}
	// A wrong state, and one without code, are refused.
	if got := callback(t, c, env.URL, url.Values{"state": {"made-up"}, "code": {"x"}}); got != failed("state") {
		t.Fatalf("wrong state: %q", got)
	}
	code := f.user("400000000000000001", "vera_dc")
	state := startLink(t, c)
	if got := callback(t, c, env.URL, url.Values{"state": {state}, "code": {code}}); got != linked {
		t.Fatalf("link: %q", got)
	}
	// Replayed: the state is single use.
	if got := callback(t, c, env.URL, url.Values{"state": {state}, "code": {code}}); got != failed("state") {
		t.Fatalf("replay: %q", got)
	}
	if !f.isMember("400000000000000001") || !slices.Equal(f.roles("400000000000000001"), []string{roleVerified, roleEarly}) {
		t.Fatalf("roles at Discord: %v", f.roles("400000000000000001"))
	}
	f.mu.Lock()
	revoked := f.revoked["access-"+code]
	f.mu.Unlock()
	if !revoked {
		t.Fatal("the access token was not revoked after the callback")
	}
	if c.Get("/api/account/discord", &st); !st.Linked || st.Username != "vera_dc" || !slices.Equal(st.Roles, []string{"verified", "early_adopter"}) {
		t.Fatalf("after: %+v", st)
	}
	// Only the id is stored (besides the Uplance staff role its roles were
	// last matched to), and the audit entry names no Discord id.
	var cols string
	_ = env.App.Store.Reader().QueryRow(`SELECT group_concat(name, ',') FROM (SELECT name FROM pragma_table_info('discord_links') ORDER BY cid)`).Scan(&cols)
	if cols != "user_id,discord_user_id,linked_at,staff_synced" {
		t.Fatalf("discord_links has columns %s", cols)
	}
	entries, _ := env.App.Store.ListAudit(context.Background(), 0, 50)
	found := false
	for _, e := range entries {
		if e.Action == "discord.link" {
			found = true
			if strings.Contains(e.Target, "4000") || len(e.Detail) > 0 {
				t.Fatalf("audit entry carries details: %+v", e)
			}
		}
	}
	if !found {
		t.Fatal("no discord.link audit entry")
	}
	// The user denied the request at Discord.
	state = startLink(t, c)
	if got := callback(t, c, env.URL, url.Values{"state": {state}, "error": {"access_denied"}}); got != failed("denied") {
		t.Fatalf("denied: %q", got)
	}
}

func TestCallbackNeedsTheSameSession(t *testing.T) {
	env, f, _, _ := start(t)
	env.User("vera@uplance.test", pw)
	env.User("otto@uplance.test", pw)
	a := env.Login("vera@uplance.test", pw)
	b := env.Login("vera@uplance.test", pw) // same user, other session
	o := env.Login("otto@uplance.test", pw)
	code := f.user("400000000000000002", "vera_dc")

	state := startLink(t, a)
	if got := callback(t, b, env.URL, url.Values{"state": {state}, "code": {code}}); got != failed("session") {
		t.Fatalf("other session: %q", got)
	}
	// The state is gone after a refused try, even for the right session.
	if got := callback(t, a, env.URL, url.Values{"state": {state}, "code": {code}}); got != failed("state") {
		t.Fatalf("after refusal: %q", got)
	}
	state = startLink(t, a)
	if got := callback(t, o, env.URL, url.Values{"state": {state}, "code": {code}}); got != failed("session") {
		t.Fatalf("other user: %q", got)
	}
	state = startLink(t, a)
	if got := callback(t, env.Client(), env.URL, url.Values{"state": {state}, "code": {code}}); got != failed("session") {
		t.Fatalf("signed out: %q", got)
	}
	if f.isMember("400000000000000002") {
		t.Fatal("refused callbacks reached Discord")
	}
}

func TestDiscordAccountLinkedElsewhere(t *testing.T) {
	env, f, _, _ := start(t)
	env.User("vera@uplance.test", pw)
	env.User("otto@uplance.test", pw)
	v := env.Login("vera@uplance.test", pw)
	o := env.Login("otto@uplance.test", pw)
	if got := link(t, env, v, f.user("400000000000000003", "vera_dc")); got != linked {
		t.Fatalf("first: %q", got)
	}
	if got := link(t, env, o, f.user("400000000000000003", "vera_dc")); got != failed("taken") {
		t.Fatalf("second account: %q", got)
	}
	var st status
	if o.Get("/api/account/discord", &st); st.Linked {
		t.Fatal("otto linked")
	}
	// Linking the same Discord account again to the same Uplance account is fine.
	if got := link(t, env, v, f.user("400000000000000003", "vera_dc")); got != linked {
		t.Fatalf("again: %q", got)
	}
}

func TestEarlyAdopterRanks(t *testing.T) {
	env, f, _, admin := start(t) // owner@ is account 1 (rank 1)
	ctx := context.Background()
	pm := env.User("postmaster@uplance.test", pw) // 2: a role mailbox, not ranked
	env.User("alice@uplance.test", pw)            // 3: rank 2
	env.User("bob@uplance.test", pw)              // 4: rank 3
	if code := admin.Put("/api/admin/discord", map[string]any{"earlyAdopterCount": 2}, nil); code != 200 {
		t.Fatalf("count: %d", code)
	}
	al := env.Login("alice@uplance.test", pw)
	bo := env.Login("bob@uplance.test", pw)
	pmc := env.Login("postmaster@uplance.test", pw)
	for _, x := range []struct {
		c    *apptest.Client
		id   string
		want []string
	}{
		{al, "400000000000000011", []string{roleVerified, roleEarly}},
		{bo, "400000000000000012", []string{roleVerified}},
		{pmc, "400000000000000013", []string{roleVerified}},
	} {
		if got := link(t, env, x.c, f.user(x.id, "u"+x.id)); got != linked {
			t.Fatalf("link %s: %q", x.id, got)
		}
		if got := f.roles(x.id); !slices.Equal(got, x.want) {
			t.Fatalf("%s: roles %v, want %v", x.id, got, x.want)
		}
	}
	var st status
	if bo.Get("/api/account/discord", &st); !slices.Equal(st.Roles, []string{"verified"}) {
		t.Fatalf("bob: %+v", st)
	}
	// Deleting the excluded account moves nobody: bob stays rank 3.
	if err := env.App.Store.DeleteUser(ctx, pm.ID); err != nil {
		t.Fatal(err)
	}
	discord.ProcessUnlinks(env.App)
	r := discord.Resync(env.App)
	if r == nil || r.Failed != 0 {
		t.Fatalf("resync: %+v", r)
	}
	if got := f.roles("400000000000000012"); !slices.Equal(got, []string{roleVerified}) {
		t.Fatalf("bob after the deletion: %v", got)
	}
	// Raising N to 3 makes bob an early adopter at the resync after the change.
	if code := admin.Put("/api/admin/discord", map[string]any{"earlyAdopterCount": 3}, nil); code != 200 {
		t.Fatal(code)
	}
	discord.Resync(env.App)
	if got := f.roles("400000000000000012"); !slices.Equal(got, []string{roleVerified, roleEarly}) {
		t.Fatalf("bob with N=3: %v", got)
	}
}

func TestUnlinkAndAccountDeletion(t *testing.T) {
	env, f, _, admin := start(t)
	ctx := context.Background()
	env.User("vera@uplance.test", pw)
	otto := env.User("otto@uplance.test", pw)
	v := env.Login("vera@uplance.test", pw)
	o := env.Login("otto@uplance.test", pw)
	link(t, env, v, f.user("400000000000000021", "vera_dc"))
	link(t, env, o, f.user("400000000000000022", "otto_dc"))

	if code := v.Delete("/api/account/discord"); code != 204 {
		t.Fatalf("unlink: %d", code)
	}
	if got := f.roles("400000000000000021"); len(got) != 0 {
		t.Fatalf("roles after unlink: %v", got)
	}
	var st status
	if v.Get("/api/account/discord", &st); st.Linked {
		t.Fatal("still linked")
	}
	if n := discord.PendingUnlinks(env.App); n != 0 {
		t.Fatalf("%d removals still queued", n)
	}

	// Deleting the account (admin route) queues the same removal.
	if code := admin.Delete("/api/admin/users/" + strconv.FormatInt(otto.ID, 10)); code != 204 && code != 200 {
		t.Fatalf("delete account: %d", code)
	}
	if n := discord.PendingUnlinks(env.App); n != 1 {
		t.Fatalf("queued after deletion: %d", n)
	}
	discord.ProcessUnlinks(env.App)
	if got := f.roles("400000000000000022"); len(got) != 0 {
		t.Fatalf("roles after deletion: %v", got)
	}
	if n := discord.PendingUnlinks(env.App); n != 0 {
		t.Fatalf("%d removals still queued", n)
	}
	var links int
	_ = env.App.Store.Reader().QueryRowContext(ctx, `SELECT count(*) FROM discord_links`).Scan(&links)
	if links != 0 {
		t.Fatalf("%d links left", links)
	}
	// A failed removal stays queued for the worker.
	link(t, env, v, f.user("400000000000000021", "vera_dc"))
	f.failOnce("/roles/"+roleVerified, func(w http.ResponseWriter) { writeJSON(w, 500, map[string]any{"message": "oops"}) })
	if code := v.Delete("/api/account/discord"); code != 204 {
		t.Fatalf("unlink: %d", code)
	}
	if n := discord.PendingUnlinks(env.App); n != 1 {
		t.Fatalf("queued after a failure: %d", n)
	}
	discord.Advance(env.App, 2*time.Minute) // past the back-off
	discord.ProcessUnlinks(env.App)
	if n := discord.PendingUnlinks(env.App); n != 0 || len(f.roles("400000000000000021")) != 0 {
		t.Fatalf("after retry: %d queued, roles %v", n, f.roles("400000000000000021"))
	}
}

func TestResync(t *testing.T) {
	env, f, _, admin := start(t)
	env.User("vera@uplance.test", pw)
	env.User("otto@uplance.test", pw)
	v := env.Login("vera@uplance.test", pw)
	o := env.Login("otto@uplance.test", pw)
	link(t, env, v, f.user("400000000000000031", "vera_dc"))
	link(t, env, o, f.user("400000000000000032", "otto_dc"))

	// Someone took a role away by hand; otto left the guild.
	f.setRoles("400000000000000031", "500000000000000009")
	f.leave("400000000000000032")
	r := discord.Resync(env.App)
	if r == nil || r.Members != 2 || r.Changed != 1 || r.Skipped != 1 || r.Failed != 0 {
		t.Fatalf("resync: %+v", r)
	}
	if got := f.roles("400000000000000031"); !slices.Equal(got, []string{roleVerified, roleEarly, "500000000000000009"}) {
		t.Fatalf("roles: %v", got)
	}
	if f.isMember("400000000000000032") {
		t.Fatal("a member who left was added back")
	}
	// A replaced role is taken back at the next resync.
	newEarly := "300000000000000007"
	if code := admin.Put("/api/admin/discord", map[string]any{"roleEarlyAdopter": newEarly}, nil); code != 200 {
		t.Fatal(code)
	}
	discord.Resync(env.App)
	if got := f.roles("400000000000000031"); !slices.Equal(got, []string{roleVerified, "500000000000000009", newEarly}) &&
		!slices.Equal(got, []string{roleVerified, newEarly, "500000000000000009"}) {
		t.Fatalf("after role change: %v", got)
	}
	var d struct {
		Linked   int `json:"linked"`
		LastSync *struct {
			Members int `json:"members"`
		} `json:"lastSync"`
	}
	if admin.Get("/api/admin/discord", &d); d.Linked != 2 || d.LastSync == nil || d.LastSync.Members != 2 {
		t.Fatalf("admin view: %+v", d)
	}
	if code := admin.Post("/api/admin/discord/sync", nil, nil); code != 202 {
		t.Fatalf("sync now: %d", code)
	}
}

func TestAdminRoutesNeedAdmin(t *testing.T) {
	env, _, _, admin := start(t)
	env.User("vera@uplance.test", pw)
	v := env.Login("vera@uplance.test", pw)
	for _, x := range []struct{ method, path string }{
		{"GET", "/api/admin/discord"}, {"PUT", "/api/admin/discord"}, {"POST", "/api/admin/discord/sync"},
	} {
		if code := v.Do(x.method, x.path, map[string]any{"enabled": false}, nil, nil); code != 403 {
			t.Fatalf("%s %s as a user: %d", x.method, x.path, code)
		}
	}
	// Snowflake validation.
	var e apptest.APIError
	if code := admin.Do("PUT", "/api/admin/discord", map[string]any{"roleVerified": "12ab", "roleEarlyAdopter": "1",
		"earlyAdopterCount": -1}, nil, &e); code != 422 || len(e.Error.Fields) != 3 {
		t.Fatalf("validation: %d %+v", code, e)
	}
	// The admin view: a count, no list; no secret.
	var raw map[string]any
	admin.Get("/api/admin/discord", &raw)
	if _, ok := raw["linked"]; !ok || raw["configured"] != true {
		t.Fatalf("admin view: %v", raw)
	}
	if b := mustJSON(raw); strings.Contains(b, fakeSecret) || strings.Contains(b, fakeBot) {
		t.Fatal("admin view carries a secret")
	}
}

func TestRestrictedSessionCannotLink(t *testing.T) {
	env, f, _, _ := start(t)
	ctx := context.Background()
	u := env.User("vera@uplance.test", pw)
	c := env.Login("vera@uplance.test", pw)
	state := startLink(t, c)
	if err := env.App.Store.Write(ctx, func(tx *store.Tx) error { return tx.RequirePasswordChange(ctx, u.ID) }); err != nil {
		t.Fatal(err)
	}
	if code := c.Post("/api/account/discord/start", nil, nil); code != 403 {
		t.Fatalf("start while restricted: %d", code)
	}
	if got := callback(t, c, env.URL, url.Values{"state": {state}, "code": {f.user("400000000000000041", "vera_dc")}}); got != failed("session") {
		t.Fatalf("callback while restricted: %q", got)
	}
	if f.isMember("400000000000000041") {
		t.Fatal("a restricted session linked")
	}
}

func TestUnavailable(t *testing.T) {
	env, _, _, admin := start(t)
	env.User("vera@uplance.test", pw)
	c := env.Login("vera@uplance.test", pw)
	if code := admin.Put("/api/admin/discord", map[string]any{"enabled": false}, nil); code != 200 {
		t.Fatal(code)
	}
	var st status
	if c.Get("/api/account/discord", &st); st.Available {
		t.Fatal("available while switched off")
	}
	if code := c.Post("/api/account/discord/start", nil, nil); code != 409 {
		t.Fatalf("start while off: %d", code)
	}
	// Not configured at all.
	bare := apptest.Start(t)
	bare.Domain("uplance.test")
	bare.Admin("owner@uplance.test", pw)
	ad := bare.Login("owner@uplance.test", pw)
	var d struct {
		Configured bool `json:"configured"`
	}
	if ad.Get("/api/admin/discord", &d); d.Configured {
		t.Fatal("configured without env")
	}
}

func TestNoSecretInLogsOrErrors(t *testing.T) {
	env, f, logs, _ := start(t)
	env.User("vera@uplance.test", pw)
	c := env.Login("vera@uplance.test", pw)
	// Discord answers with errors that echo the credentials.
	echo := func(w http.ResponseWriter) {
		writeJSON(w, 400, map[string]any{"error": "invalid_grant " + fakeSecret + " Bot " + fakeBot, "message": "bad " + fakeBot})
	}
	f.failOnce("/oauth2/token", echo)
	if got := link(t, env, c, f.user("400000000000000051", "vera_dc")); got != failed("discord") {
		t.Fatalf("exchange failure: %q", got)
	}
	f.failOnce("/members/400000000000000052", echo)
	if got := link(t, env, c, f.user("400000000000000052", "vera_dc")); got != failed("join") {
		t.Fatalf("join failure: %q", got)
	}
	f.failOnce("/roles/"+roleVerified, echo)
	if got := link(t, env, c, f.user("400000000000000053", "vera_dc")); got != linked {
		t.Fatalf("role failure: %q", got)
	}
	f.failOnce("/members/400000000000000053", echo)
	r := discord.Resync(env.App)
	if r == nil || r.Failed != 1 || strings.Contains(r.Error, fakeBot) || strings.Contains(r.Error, fakeSecret) {
		t.Fatalf("resync result: %+v", r)
	}
	out := logs.String()
	if !strings.Contains(out, "discord") {
		t.Fatal("nothing was logged")
	}
	for _, sec := range []string{fakeSecret, fakeBot, "access-code-"} {
		if strings.Contains(out, sec) {
			t.Fatalf("log carries %q:\n%s", sec, out)
		}
	}
	for _, id := range []string{"400000000000000051", "400000000000000052", "400000000000000053"} {
		if strings.Contains(out, id) {
			t.Fatalf("log carries a Discord id:\n%s", out)
		}
	}
	var raw map[string]any
	env.Login("owner@uplance.test", pw).Get("/api/admin/discord", &raw)
	if b := mustJSON(raw); strings.Contains(b, fakeSecret) || strings.Contains(b, fakeBot) {
		t.Fatalf("admin view carries a secret: %s", b)
	}
}
