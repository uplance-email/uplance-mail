package news_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/config"
	"uplancemail/internal/news"
)

const ownerChat = "4242"

func botEnv() map[string]string {
	return map[string]string{news.EnvBotToken: fakeToken, news.EnvTelegramChat: "@uplancetest", news.EnvDiscordWebhook: fakeHook,
		news.EnvAdminChat: ownerChat}
}

func httpsURL() apptest.Option {
	return apptest.WithConfig(func(c *config.Config) { c.PublicURL = "https://mail.test" })
}

// hook posts an update to the webhook; the answer is the reply (or nil).
func hook(t *testing.T, f *fixture, secret string, update any) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(update)
	req, _ := http.NewRequest(http.MethodPost, f.env.URL+"/api/telegram/webhook", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		req.Header.Set("X-Telegram-Bot-Api-Secret-Token", secret)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if len(bytes.TrimSpace(data)) > 0 && resp.StatusCode == 200 {
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("reply %q: %v", data, err)
		}
	}
	return resp.StatusCode, out
}

func msg(chat int64, typ, lang, text string) map[string]any {
	return map[string]any{"update_id": 1, "message": map[string]any{"message_id": 5, "text": text,
		"chat": map[string]any{"id": chat, "type": typ}, "from": map[string]any{"id": 9, "is_bot": false, "language_code": lang, "first_name": "Ann"}}}
}

func replyText(t *testing.T, f *fixture, secret string, update any) string {
	t.Helper()
	st, r := hook(t, f, secret, update)
	if st != 200 {
		t.Fatalf("webhook: %d", st)
	}
	if r == nil {
		return ""
	}
	if r["method"] != "sendMessage" || r["parse_mode"] != "HTML" {
		t.Fatalf("reply %+v", r)
	}
	return r["text"].(string)
}

func registerBot(t *testing.T, f *fixture) string {
	t.Helper()
	var bot struct {
		Username  string  `json:"username"`
		WebhookAt *string `json:"webhookAt"`
	}
	var e apptest.APIError
	if st := f.admin.Do(http.MethodPost, "/api/admin/news/telegram/webhook", map[string]any{}, &bot, &e); st != 200 || bot.Username != "UplanceTestBot" || bot.WebhookAt == nil {
		t.Fatalf("register: %d %+v %+v", st, bot, e)
	}
	secret, _, _ := f.env.App.Store.GetSetting(context.Background(), news.SettingSecret)
	if len(secret) < 32 {
		t.Fatalf("secret %q", secret)
	}
	return secret
}

func subscribers(t *testing.T, f *fixture) int {
	var n int
	if err := f.env.App.Store.Reader().QueryRow(`SELECT COUNT(*) FROM news_tg_subscribers`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestBotWebhookAndCommands(t *testing.T) {
	f := setup(t, botEnv(), httpsURL())
	secret := registerBot(t, f)
	cs := f.fake.take()
	wh := f.fake.find(t, cs, "api.telegram.org", "/setWebhook")
	if wh.Body["secret_token"] != secret || wh.Body["url"] != "https://mail.test/api/telegram/webhook" || fmt.Sprint(wh.Body["allowed_updates"]) != "[message]" {
		t.Fatalf("setWebhook %+v", wh.Body)
	}
	langs := map[string]bool{}
	for _, c := range cs {
		if strings.HasSuffix(c.Path, "/setMyCommands") {
			langs[fmt.Sprint(c.Body["language_code"])] = true
		}
	}
	if !langs["de"] || !langs["<nil>"] {
		t.Fatalf("setMyCommands %v", langs)
	}

	// Wrong or missing secret: 401, nothing answered.
	for _, s := range []string{"", "wrong", secret[:len(secret)-1]} {
		if st, _ := hook(t, f, s, msg(864201357, "private", "de", "/start")); st != http.StatusUnauthorized {
			t.Fatalf("secret %q: %d", s, st)
		}
	}

	if r := replyText(t, f, secret, msg(864201357, "private", "de", "/start")); !strings.Contains(r, "Hallo") || !strings.Contains(r, "https://mail.test/help") || !strings.Contains(r, "https://t.me/uplancetest") {
		t.Fatalf("start de %q", r)
	}
	if r := replyText(t, f, secret, msg(864201358, "private", "en-GB", "/help")); !strings.Contains(r, "Hi!") {
		t.Fatalf("help en %q", r)
	}
	if r := replyText(t, f, secret, msg(864201357, "private", "de", "/status")); !strings.Contains(r, "Mail-Empfang: in Betrieb") {
		t.Fatalf("status de %q", r)
	}
	if r := replyText(t, f, secret, msg(864201358, "private", "en", "/status")); !strings.Contains(r, "Receiving mail: operational") {
		t.Fatalf("status en %q", r)
	}
	if r := replyText(t, f, secret, msg(864201357, "private", "de", "/news")); r != "Noch keine Neuigkeiten." {
		t.Fatalf("news de %q", r)
	}
	if r := replyText(t, f, secret, msg(864201358, "private", "en", "/news")); r != "No news yet." {
		t.Fatalf("news en %q", r)
	}
	// Unknown text: help, never the text itself.
	if r := replyText(t, f, secret, msg(864201357, "private", "de", "mein geheimes passwort")); strings.Contains(r, "geheim") || !strings.Contains(r, "/help") {
		t.Fatalf("unknown %q", r)
	}

	// Subscribe, then a post reaches the chat.
	if r := replyText(t, f, secret, msg(864201357, "private", "de", "/subscribe")); !strings.Contains(r, "Abonniert") || !strings.Contains(r, "Chat-ID") {
		t.Fatalf("subscribe %q", r)
	}
	if r := replyText(t, f, secret, msg(864201357, "private", "de", "/subscribe")); !strings.Contains(r, "schon") {
		t.Fatalf("subscribe again %q", r)
	}
	if r := replyText(t, f, secret, msg(864201358, "private", "en", "/subscribe")); !strings.Contains(r, "Subscribed") {
		t.Fatalf("subscribe en %q", r)
	}
	f.fake.take()
	publish(t, f, map[string]any{"title": "Für Abonnenten", "body": "x", "channels": map[string]bool{"home": true}})
	news.WaitBackground()
	got := map[string]bool{}
	for _, c := range f.fake.take() {
		if strings.HasSuffix(c.Path, "/sendMessage") {
			got[fmt.Sprint(c.Body["chat_id"])] = true
		}
	}
	if !got["864201357"] || !got["864201358"] {
		t.Fatalf("fan-out reached %v", got)
	}
	if r := replyText(t, f, secret, msg(864201357, "private", "de", "/news")); !strings.Contains(r, "Für Abonnenten") {
		t.Fatalf("news %q", r)
	}
	if r := replyText(t, f, secret, msg(864201357, "private", "de", "/stop")); !strings.Contains(r, "Abbestellt") || subscribers(t, f) != 1 {
		t.Fatalf("stop %q", r)
	}
	if r := replyText(t, f, secret, msg(864201357, "private", "de", "/unsubscribe")); !strings.Contains(r, "nichts abonniert") {
		t.Fatalf("unsubscribe again %q", r)
	}

	// A chat that blocked the bot is removed on the next fan-out.
	f.fake.setFail("api.telegram.org /sendMessage", func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"ok":false,"error_code":403,"description":"Forbidden: bot was blocked by the user"}`)
	})
	publish(t, f, map[string]any{"body": "y", "channels": map[string]bool{"home": true}})
	news.WaitBackground()
	f.fake.setFail("api.telegram.org /sendMessage", nil)
	if n := subscribers(t, f); n != 0 {
		t.Fatalf("blocked chat kept: %d", n)
	}

	// Groups: only /status and /news addressed to the bot.
	for text, want := range map[string]bool{
		"/status": false, "/status@UplanceTestBot": true, "/news@uplancetestbot": true, "/status@OtherBot": false,
		"/subscribe@UplanceTestBot": false, "/help@UplanceTestBot": false, "hallo zusammen": false,
	} {
		if r := replyText(t, f, secret, msg(-100123, "supergroup", "de", text)); (r != "") != want {
			t.Errorf("group %q answered %q", text, r)
		}
	}
	// The group is public: English even for a German user.
	if r := replyText(t, f, secret, msg(-100123, "supergroup", "de", "/status@UplanceTestBot")); !strings.Contains(r, "Receiving mail: operational") || germanText(r) {
		t.Errorf("group status not English: %q", r)
	}

	// Rate limit per chat.
	answered := 0
	for range 20 {
		if replyText(t, f, secret, msg(555, "private", "de", "/help")) != "" {
			answered++
		}
	}
	if answered == 0 || answered >= 20 {
		t.Fatalf("rate limit: %d of 20 answered", answered)
	}
	if replyText(t, f, secret, msg(556, "private", "de", "/help")) == "" {
		t.Fatal("rate limit is not per chat")
	}

	logs := f.logs.String()
	for _, s := range []string{"geheim", "864201357", "Ann", fakeToken, secret} {
		if strings.Contains(logs, s) {
			t.Errorf("log contains %q", s)
		}
	}
}

func TestBotNeedsHTTPSAndToken(t *testing.T) {
	f := setup(t, botEnv())
	if st := f.admin.Post("/api/admin/news/telegram/webhook", map[string]any{}, nil); st != http.StatusConflict {
		t.Fatalf("http public URL: %d", st)
	}
	if st, _ := hook(t, f, "", msg(1, "private", "de", "/start")); st != http.StatusUnauthorized {
		t.Fatalf("unregistered webhook: %d", st)
	}
	g := setup(t, map[string]string{}, httpsURL())
	if st, _ := hook(t, g, "x", msg(1, "private", "de", "/start")); st != http.StatusNotFound {
		t.Fatalf("no bot: %d", st)
	}
}

// ---------------------------------------------------------------- status

type statusDTO struct {
	Services []struct {
		ID    string `json:"id"`
		State string `json:"state"`
	} `json:"services"`
	Active   []incidentDTO `json:"active"`
	Upcoming []incidentDTO `json:"upcoming"`
	History  []incidentDTO `json:"history"`
}

type incidentDTO struct {
	ID         int64    `json:"id"`
	Kind       string   `json:"kind"`
	Title      string   `json:"title"`
	Services   []string `json:"services"`
	ResolvedAt *string  `json:"resolvedAt"`
	Updates    []struct {
		State string `json:"state"`
		Text  string `json:"text"`
	} `json:"updates"`
}

func (s statusDTO) state(id string) string {
	for _, x := range s.Services {
		if x.ID == id {
			return x.State
		}
	}
	return ""
}

func groupPosts(cs []call) []string {
	var out []string
	for _, c := range cs {
		if strings.HasSuffix(c.Path, "/sendMessage") && c.Body["chat_id"] == "@uplancetest" {
			out = append(out, c.Body["text"].(string))
		}
	}
	return out
}

// germanText reports words of the old German public texts: public posts,
// /status and group replies are always in English.
func germanText(s string) bool {
	for _, w := range []string{"Störung", "Behoben", "Wartung", "Betroffen", "Mail-Empfang", "Versand", "Uhr", "Neu in",
		"Kalender", "untersuchen", "in Betrieb", "Danke", "Neuigkeiten"} {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

func ownerDMs(cs []call) []string {
	var out []string
	for _, c := range cs {
		if strings.HasSuffix(c.Path, "/sendMessage") && c.Body["chat_id"] == ownerChat {
			out = append(out, c.Body["text"].(string))
		}
	}
	return out
}

func TestStatusDetection(t *testing.T) {
	f := setup(t, botEnv(), httpsURL())
	failing := false
	news.SetProbe("smtp", []string{"inbound"}, func(context.Context) error {
		if failing {
			return fmt.Errorf("no greeting from 127.0.0.1:25")
		}
		return nil
	})
	t0 := time.Now()
	at := func(min int, fail bool) {
		failing = fail
		news.Tick(t0.Add(time.Duration(min) * time.Minute))
	}
	count := func() int {
		var n int
		_ = f.env.App.Store.Reader().QueryRow(`SELECT COUNT(*) FROM news_incidents`).Scan(&n)
		return n
	}
	// Flapping: never ten minutes in a row.
	at(0, true)
	at(5, true)
	at(6, false)
	at(10, true)
	at(19, true)
	if count() != 0 {
		t.Fatal("incident opened while flapping")
	}
	at(20, true)
	at(21, true)
	at(25, true)
	if count() != 1 {
		t.Fatalf("incidents: %d", count())
	}
	news.WaitBackground()
	cs := f.fake.take()
	posts := groupPosts(cs)
	if len(posts) != 1 || !strings.Contains(posts[0], "Outage: Receiving mail") || !strings.Contains(posts[0], "Affected: Receiving mail") ||
		germanText(posts[0]) || strings.Contains(posts[0], "127.0.0.1") || strings.Contains(posts[0], "smtp") {
		t.Fatalf("group posts %q", posts)
	}
	if dms := ownerDMs(cs); len(dms) != 1 || !strings.Contains(dms[0], "/admin/news/status") || strings.Contains(dms[0], "127.0.0.1") {
		t.Fatalf("owner DMs %q", dms)
	}
	f.fake.find(t, cs, "discord.com", http.MethodPost)
	var st statusDTO
	f.anon.Get("/api/public/status", &st)
	if st.state("inbound") != "degraded" || st.state("outbound") != "ok" || len(st.Active) != 1 {
		t.Fatalf("status %+v", st)
	}
	raw, _ := json.Marshal(st)
	if strings.Contains(string(raw), "127.0.0.1") || strings.Contains(string(raw), "smtp") {
		t.Fatalf("internal detail in public status: %s", raw)
	}

	// Recovery: five minutes of passing, a failure in between restarts the clock.
	at(26, false)
	at(29, true)
	at(30, false)
	at(34, false)
	if count() != 1 || len(groupPosts(f.fake.take())) != 0 {
		t.Fatal("resolved too early")
	}
	at(35, false)
	news.WaitBackground()
	cs = f.fake.take()
	if posts := groupPosts(cs); len(posts) != 1 || !strings.Contains(posts[0], "Resolved: Receiving mail") || !strings.Contains(posts[0], "Everything is working again") || germanText(posts[0]) {
		t.Fatalf("resolved posts %q", posts)
	}
	f.anon.Get("/api/public/status", &st)
	if st.state("inbound") != "ok" || len(st.Active) != 0 || len(st.History) != 1 || st.History[0].Updates[1].State != "resolved" {
		t.Fatalf("after recovery %+v", st)
	}

	// owner: incident and DM, no public post. off: incident only.
	for _, mode := range []string{"owner", "off"} {
		if code := f.admin.Put("/api/admin/status/settings", map[string]any{"autoPublish": mode, "failMinutes": 10, "recoverMinutes": 5}, nil); code != 200 {
			t.Fatalf("settings: %d", code)
		}
		before := count()
		base := 100
		if mode == "off" {
			base = 200
		}
		at(base, true)
		at(base+10, true)
		at(base+11, false)
		at(base+16, false)
		news.WaitBackground()
		cs = f.fake.take()
		if count() != before+1 || len(groupPosts(cs)) != 0 {
			t.Fatalf("%s: incidents %d, posts %q", mode, count()-before, groupPosts(cs))
		}
		if len(ownerDMs(cs)) != 2 {
			t.Fatalf("%s: owner DMs %q", mode, ownerDMs(cs))
		}
	}
}

func TestManualIncidentsAndMaintenance(t *testing.T) {
	f := setup(t, nil)
	var e apptest.APIError
	if st := f.admin.Do(http.MethodPost, "/api/admin/status/incidents", map[string]any{"kind": "incident", "title": "x", "text": "y"}, nil, &e); st != 422 || e.Error.Fields["services"] == "" {
		t.Fatalf("no services: %d %+v", st, e)
	}
	start := time.Now().Add(48 * time.Hour).UTC()
	var m incidentDTO
	if st := f.admin.Post("/api/admin/status/incidents", map[string]any{"kind": "maintenance", "title": "Server-Update", "text": "Kurz offline.",
		"services": []string{"inbound", "web"}, "startsAt": start, "endsAt": start.Add(time.Hour), "channels": map[string]bool{"telegram": true}}, &m); st != 201 {
		t.Fatalf("maintenance: %d", st)
	}
	if posts := groupPosts(f.fake.take()); len(posts) != 1 || !strings.Contains(posts[0], "Scheduled maintenance: Server-Update") ||
		!strings.Contains(posts[0], "Affected: Receiving mail, Web app") || strings.Contains(posts[0], "Uhr") || strings.Contains(posts[0], "Betroffen") {
		t.Fatalf("maintenance post %q", posts)
	}
	var in incidentDTO
	f.admin.Post("/api/admin/status/incidents", map[string]any{"kind": "incident", "title": "Langsamer Versand", "text": "Wir schauen nach.",
		"services": []string{"outbound"}, "severity": "outage", "channels": map[string]bool{"home": true}}, &in)
	var st statusDTO
	f.anon.Get("/api/public/status", &st)
	if len(st.Upcoming) != 1 || len(st.Active) != 1 || st.state("outbound") != "outage" || st.state("inbound") != "ok" {
		t.Fatalf("status %+v", st)
	}
	f.admin.Post(fmt.Sprintf("/api/admin/status/incidents/%d/updates", in.ID), map[string]any{"text": "Ursache gefunden."}, nil)
	if code := f.admin.Post(fmt.Sprintf("/api/admin/status/incidents/%d/updates", in.ID), map[string]any{"resolve": true, "channels": map[string]bool{"home": true}}, &in); code != 200 || in.ResolvedAt == nil || len(in.Updates) != 3 {
		t.Fatalf("resolve: %d %+v", code, in)
	}
	f.anon.Get("/api/public/status", &st)
	if len(st.Active) != 0 || len(st.History) != 1 || st.state("outbound") != "ok" {
		t.Fatalf("after resolve %+v", st)
	}
	var pub publicNews
	f.anon.Get("/api/public/news", &pub)
	if len(pub.Posts) != 2 || pub.Posts[0].Title != "Resolved: Langsamer Versand" || !strings.Contains(pub.Posts[1].Body, "Affected: Sending mail") {
		t.Fatalf("home posts %+v", pub)
	}
	if code := f.user.Post("/api/admin/status/incidents", map[string]any{}, nil); code != http.StatusForbidden {
		t.Fatalf("user: %d", code)
	}
}

// ---------------------------------------------------------------- release notes

func TestReleaseDraft(t *testing.T) {
	news.SetVersion("v1.4.0")
	f := setup(t, botEnv(), httpsURL())
	news.WaitBackground()
	var page struct {
		Items []postDTO `json:"items"`
	}
	f.admin.Get("/api/admin/news/posts", &page)
	if len(page.Items) != 1 || !page.Items[0].Draft || page.Items[0].Title != "What's new in v1.4.0" ||
		!strings.Contains(page.Items[0].Body, "Calendar and contacts") || germanText(page.Items[0].Body) {
		t.Fatalf("draft %+v", page.Items)
	}
	cs := f.fake.take()
	if len(groupPosts(cs)) != 0 {
		t.Fatal("the draft was published")
	}
	if dms := ownerDMs(cs); len(dms) != 1 || !strings.Contains(dms[0], "https://mail.test/admin/news") {
		t.Fatalf("owner DM %q", dms)
	}
	var pub publicNews
	f.anon.Get("/api/public/news", &pub)
	if len(pub.Posts) != 0 {
		t.Fatal("draft on the homepage")
	}
	d := page.Items[0]
	var p postDTO
	if code := f.admin.Post(fmt.Sprintf("/api/admin/news/posts/%d/publish", d.ID), map[string]any{"title": d.Title, "body": d.Body, "channels": all()}, &p); code != 200 || p.Draft {
		t.Fatalf("publish draft: %d %+v", code, p)
	}
	if st, _ := p.ch("telegram"); st != "sent" {
		t.Fatalf("telegram %s", st)
	}

	news.SetVersion("v9.9.9")
	g := setup(t, botEnv(), httpsURL())
	news.WaitBackground()
	g.admin.Get("/api/admin/news/posts", &page)
	if len(page.Items) != 0 || len(ownerDMs(g.fake.take())) != 0 {
		t.Fatalf("draft without release notes: %+v", page.Items)
	}
}
