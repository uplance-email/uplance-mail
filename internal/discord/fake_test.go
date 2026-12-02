package discord_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/config"
	"uplancemail/internal/discord"
)

// Made-up credentials: shaped like the real ones, valid nowhere.
const (
	fakeClientID = "112233445566778899"
	fakeSecret   = "fakeClientSecretForTestsOnly0123456789"
	fakeBot      = "MTEyMjMzNDQ1NTY2Nzc4ODk5" + ".GfAkEt." + "fake-bot-token-for-tests-only-abcdefgh"
	fakeGuild    = "998877665544332211"
	roleVerified = "300000000000000001"
	roleEarly    = "300000000000000002"
	publicURL    = "https://mail.uplance.test"
	pw           = "correct horse battery staple"
)

// fake answers as discord.com would, for the calls this feature makes.
type fake struct {
	mu       sync.Mutex
	srv      *httptest.Server
	codes    map[string]string                    // authorization code → Discord user id
	tokens   map[string]string                    // access token → Discord user id
	users    map[string]string                    // Discord user id → username
	members  map[string]map[string]bool           // guild members → roles held
	revoked  map[string]bool                      // access tokens revoked
	calls    []string                             // "METHOD path"
	failNext map[string]func(http.ResponseWriter) // path suffix → canned answer (once)
	owner    string                               // the guild's owner
	bots     map[string]bool                      // members that are bots
	noIntent bool                                 // the member list is refused (no Server Members Intent)
}

func newFake(t *testing.T) *fake {
	f := &fake{codes: map[string]string{}, tokens: map[string]string{}, users: map[string]string{},
		members: map[string]map[string]bool{}, revoked: map[string]bool{}, bots: map[string]bool{}, failNext: map[string]func(http.ResponseWriter){}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

// user registers a Discord user and returns a code that authorizes as them.
func (f *fake) user(id, name string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.users[id] = name
	code := fmt.Sprintf("code-%s-%d", id, len(f.codes))
	f.codes[code] = id
	return code
}

func (f *fake) roles(id string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.members[id]
	if !ok {
		return nil
	}
	out := []string{}
	for _, r := range []string{roleVerified, roleEarly} {
		if m[r] {
			out = append(out, r)
		}
	}
	for r := range m {
		if r != roleVerified && r != roleEarly {
			out = append(out, r)
		}
	}
	return out
}

func (f *fake) setRoles(id string, roles ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := map[string]bool{}
	for _, r := range roles {
		m[r] = true
	}
	f.members[id] = m
}

func (f *fake) leave(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.members, id)
}

func (f *fake) isMember(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.members[id]
	return ok
}

func (f *fake) failOnce(suffix string, h func(http.ResponseWriter)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failNext[suffix] = h
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func notMember(w http.ResponseWriter) {
	writeJSON(w, 404, map[string]any{"message": "Unknown Member", "code": 10007})
}

func (f *fake) serve(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Orig-Host") != "discord.com" {
		http.Error(w, "wrong host", 400)
		return
	}
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	for k, h := range f.failNext {
		if strings.HasSuffix(r.URL.Path, k) {
			delete(f.failNext, k)
			f.mu.Unlock()
			h(w)
			return
		}
	}
	defer f.mu.Unlock()
	p := r.URL.Path
	auth := r.Header.Get("Authorization")
	botOK := auth == "Bot "+fakeBot
	switch {
	case r.Method == "POST" && p == "/api/oauth2/token":
		if auth != "Basic "+base64.StdEncoding.EncodeToString([]byte(fakeClientID+":"+fakeSecret)) {
			writeJSON(w, 401, map[string]any{"error": "invalid_client"})
			return
		}
		form, _ := url.ParseQuery(string(body))
		if form.Get("redirect_uri") != publicURL+"/api/discord/callback" || form.Get("grant_type") != "authorization_code" {
			writeJSON(w, 400, map[string]any{"error": "invalid_request"})
			return
		}
		id, ok := f.codes[form.Get("code")]
		if !ok {
			writeJSON(w, 400, map[string]any{"error": "invalid_grant"})
			return
		}
		delete(f.codes, form.Get("code"))
		tok := "access-" + form.Get("code")
		f.tokens[tok] = id
		writeJSON(w, 200, map[string]any{"access_token": tok, "token_type": "Bearer", "scope": "identify guilds.join"})
	case r.Method == "POST" && p == "/api/oauth2/token/revoke":
		form, _ := url.ParseQuery(string(body))
		f.revoked[form.Get("token")] = true
		w.WriteHeader(200)
	case r.Method == "GET" && p == "/api/v10/users/@me":
		id, ok := f.tokens[strings.TrimPrefix(auth, "Bearer ")]
		if !ok || !strings.HasPrefix(auth, "Bearer ") {
			writeJSON(w, 401, map[string]any{"message": "401: Unauthorized", "code": 0})
			return
		}
		writeJSON(w, 200, map[string]any{"id": id, "username": f.users[id], "discriminator": "0"})
	case !botOK:
		writeJSON(w, 401, map[string]any{"message": "401: Unauthorized", "code": 0})
	case r.Method == "GET" && strings.HasPrefix(p, "/api/v10/users/"):
		id := strings.TrimPrefix(p, "/api/v10/users/")
		name, ok := f.users[id]
		if !ok {
			writeJSON(w, 404, map[string]any{"message": "Unknown User", "code": 10013})
			return
		}
		writeJSON(w, 200, map[string]any{"id": id, "username": name, "discriminator": "0"})
	case r.Method == "GET" && p == "/api/v10/guilds/"+fakeGuild:
		writeJSON(w, 200, map[string]any{"id": fakeGuild, "owner_id": f.owner})
	case r.Method == "GET" && p == "/api/v10/guilds/"+fakeGuild+"/members":
		if f.noIntent {
			writeJSON(w, 403, map[string]any{"message": "Missing Access", "code": 50001})
			return
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
		var ids []uint64
		for id := range f.members {
			if n, _ := strconv.ParseUint(id, 10, 64); n > after {
				ids = append(ids, n)
			}
		}
		slices.Sort(ids)
		if limit > 0 && len(ids) > limit {
			ids = ids[:limit]
		}
		out := []map[string]any{}
		for _, n := range ids {
			id := strconv.FormatUint(n, 10)
			roles := []string{}
			for r := range f.members[id] {
				roles = append(roles, r)
			}
			out = append(out, map[string]any{"user": map[string]any{"id": id, "bot": f.bots[id]}, "roles": roles})
		}
		writeJSON(w, 200, out)
	case strings.HasPrefix(p, "/api/v10/guilds/"+fakeGuild+"/members/"):
		rest := strings.Split(strings.TrimPrefix(p, "/api/v10/guilds/"+fakeGuild+"/members/"), "/")
		id := rest[0]
		m, member := f.members[id]
		switch {
		case len(rest) == 1 && r.Method == "PUT":
			var in struct {
				AccessToken string `json:"access_token"`
			}
			_ = json.Unmarshal(body, &in)
			if f.tokens[in.AccessToken] != id {
				writeJSON(w, 403, map[string]any{"message": "Invalid OAuth2 access token", "code": 50025})
				return
			}
			if member {
				w.WriteHeader(204)
				return
			}
			f.members[id] = map[string]bool{}
			writeJSON(w, 201, map[string]any{"user": map[string]string{"id": id}, "roles": []string{}})
		case len(rest) == 1 && r.Method == "GET":
			if !member {
				notMember(w)
				return
			}
			roles := []string{}
			for r := range m {
				roles = append(roles, r)
			}
			writeJSON(w, 200, map[string]any{"roles": roles})
		case len(rest) == 3 && rest[1] == "roles":
			if !member {
				notMember(w)
				return
			}
			if r.Method == "PUT" {
				m[rest[2]] = true
			} else {
				delete(m, rest[2])
			}
			w.WriteHeader(204)
		default:
			http.Error(w, "unexpected", 400)
		}
	default:
		http.Error(w, "unexpected "+r.Method+" "+p, 400)
	}
}

// rewrite sends every request for discord.com to the fake (and refuses
// any other host: the feature must not call anything else).
type rewrite struct{ target *url.URL }

func (rw rewrite) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || r.URL.Host != "discord.com" {
		return nil, fmt.Errorf("unexpected host %s://%s", r.URL.Scheme, r.URL.Host)
	}
	r2 := r.Clone(r.Context())
	r2.Header.Set("X-Orig-Host", r.URL.Host)
	r2.URL.Scheme, r2.URL.Host, r2.Host = rw.target.Scheme, rw.target.Host, rw.target.Host
	return http.DefaultTransport.RoundTrip(r2)
}

// logBuf collects the server log.
type logBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// start runs a server with Discord configured, the fake behind it, the
// feature switched on with both roles, and an admin.
func start(t *testing.T, opts ...apptest.Option) (*apptest.Env, *fake, *logBuf, *apptest.Client) {
	t.Helper()
	f := newFake(t)
	target, _ := url.Parse(f.srv.URL)
	logs := &logBuf{}
	restore := discord.SetTestHooks(rewrite{target}, slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	t.Cleanup(restore)
	all := append([]apptest.Option{
		apptest.WithEnv(discord.EnvClientID, fakeClientID),
		apptest.WithEnv(discord.EnvClientSecret, fakeSecret),
		apptest.WithEnv(discord.EnvBotToken, fakeBot),
		apptest.WithEnv(discord.EnvGuildID, fakeGuild),
		apptest.WithConfig(func(cfg *config.Config) { cfg.PublicURL = publicURL }),
	}, opts...)
	env := apptest.Start(t, all...)
	env.Domain("uplance.test")
	env.Admin("owner@uplance.test", pw)
	admin := env.Login("owner@uplance.test", pw)
	enabled := true
	if code := admin.Put("/api/admin/discord", map[string]any{"enabled": enabled, "roleVerified": roleVerified,
		"roleEarlyAdopter": roleEarly, "earlyAdopterCount": 100}, nil); code != 200 {
		t.Fatalf("settings: %d", code)
	}
	return env, f, logs, admin
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
