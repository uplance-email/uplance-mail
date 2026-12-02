package news_test

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/news"
)

type postDTO struct {
	ID        int64   `json:"id"`
	Title     string  `json:"title"`
	Body      string  `json:"body"`
	Draft     bool    `json:"draft"`
	Retryable bool    `json:"retryable"`
	DeletedAt *string `json:"deletedAt"`
	Channels  []struct {
		Channel   string `json:"channel"`
		Status    string `json:"status"`
		ErrorOp   string `json:"errorOp"`
		ErrorCode string `json:"errorCode"`
		Error     string `json:"error"`
		Pinned    bool   `json:"pinned"`
		PinError  string `json:"pinError"`
	} `json:"channels"`
}

func (p postDTO) ch(name string) (status, errText string) {
	for _, c := range p.Channels {
		if c.Channel == name {
			return c.Status, c.Error
		}
	}
	return "", ""
}

type publicNews struct {
	Posts []struct {
		ID    int64  `json:"id"`
		Title string `json:"title"`
		Body  string `json:"body"`
		Link  string `json:"link"`
	} `json:"posts"`
}

func all() map[string]bool { return map[string]bool{"telegram": true, "discord": true, "home": true} }

func publish(t *testing.T, f *fixture, in map[string]any) postDTO {
	t.Helper()
	var p postDTO
	var e apptest.APIError
	if st := f.admin.Do(http.MethodPost, "/api/admin/news/posts", in, &p, &e); st != http.StatusCreated {
		t.Fatalf("publish: %d %+v", st, e)
	}
	return p
}

// Publish, edit and delete reach both fakes with the right bodies, and the
// stored message ids are used for edit and delete.
func TestPublishEditDelete(t *testing.T) {
	f := setup(t, nil)
	p := publish(t, f, map[string]any{"title": "A & B <neu>", "body": "Zeile 1\n<script>x</script> @everyone *fett*", "link": "https://uplance.cloud/a_b",
		"channels": all(), "pin": true})
	for _, ch := range []string{"telegram", "discord", "home"} {
		if st, e := p.ch(ch); st != "sent" {
			t.Fatalf("%s: %s %s", ch, st, e)
		}
	}
	cs := f.fake.take()
	tg := f.fake.find(t, cs, "api.telegram.org", "/sendMessage")
	if !strings.HasPrefix(tg.Path, "/bot"+fakeToken+"/") || tg.Body["parse_mode"] != "HTML" || tg.Body["chat_id"] != "@uplancetest" {
		t.Fatalf("telegram call: %+v", tg)
	}
	want := "<b>A &amp; B &lt;neu&gt;</b>\n\nZeile 1\n&lt;script&gt;x&lt;/script&gt; @everyone *fett*\n\nhttps://uplance.cloud/a_b"
	if tg.Body["text"] != want {
		t.Fatalf("telegram text %q", tg.Body["text"])
	}
	tgID := ""
	pin := f.fake.find(t, cs, "api.telegram.org", "/pinChatMessage")
	tgID = fmt.Sprint(pin.Body["message_id"])
	dc := f.fake.find(t, cs, "discord.com", http.MethodPost)
	if dc.Query != "wait=true" || dc.Path != "/api/webhooks/112233445566778899/"+fakeHookTok {
		t.Fatalf("discord call %+v", dc)
	}
	am, _ := dc.Body["allowed_mentions"].(map[string]any)
	if parse, ok := am["parse"].([]any); !ok || len(parse) != 0 {
		t.Fatalf("allowed_mentions %v", dc.Body["allowed_mentions"])
	}
	embed := dc.Body["embeds"].([]any)[0].(map[string]any)
	if d := embed["description"].(string); !strings.Contains(d, `\*fett\*`) || !strings.HasSuffix(d, "https://uplance.cloud/a_b") {
		t.Fatalf("discord description %q", d)
	}

	var pub publicNews
	f.anon.Get("/api/public/news", &pub)
	if len(pub.Posts) != 1 || pub.Posts[0].Title != "A & B <neu>" {
		t.Fatalf("public %+v", pub)
	}

	// Edit: Telegram editMessageText on the stored id, Discord PATCH on its id.
	var ed postDTO
	if st := f.admin.Put(fmt.Sprintf("/api/admin/news/posts/%d", p.ID), map[string]any{"title": "Neu", "body": "Geändert"}, &ed); st != http.StatusOK {
		t.Fatalf("edit: %d", st)
	}
	cs = f.fake.take()
	e := f.fake.find(t, cs, "api.telegram.org", "/editMessageText")
	if fmt.Sprint(e.Body["message_id"]) != tgID || e.Body["text"] != "<b>Neu</b>\n\nGeändert" {
		t.Fatalf("edit body %+v (id %s)", e.Body, tgID)
	}
	patch := f.fake.find(t, cs, "discord.com", http.MethodPatch)
	if !strings.Contains(patch.Path, "/messages/9") {
		t.Fatalf("patch path %s", patch.Path)
	}
	dcID := patch.Path[strings.LastIndex(patch.Path, "/")+1:]
	f.anon.Get("/api/public/news", &pub)
	if pub.Posts[0].Body != "Geändert" {
		t.Fatalf("public after edit %+v", pub)
	}

	// Delete everywhere.
	var del postDTO
	if st := f.admin.Do(http.MethodDelete, fmt.Sprintf("/api/admin/news/posts/%d", p.ID), nil, &del, nil); st != http.StatusOK {
		t.Fatalf("delete: %d", st)
	}
	cs = f.fake.take()
	if d := f.fake.find(t, cs, "api.telegram.org", "/deleteMessage"); fmt.Sprint(d.Body["message_id"]) != tgID {
		t.Fatalf("deleteMessage %+v", d.Body)
	}
	if d := f.fake.find(t, cs, "discord.com", http.MethodDelete); !strings.HasSuffix(d.Path, "/messages/"+dcID) {
		t.Fatalf("discord delete %s", d.Path)
	}
	for _, ch := range []string{"telegram", "discord", "home"} {
		if st, _ := del.ch(ch); st != "deleted" {
			t.Fatalf("%s after delete: %s", ch, st)
		}
	}
	pub = publicNews{}
	f.anon.Get("/api/public/news", &pub)
	if len(pub.Posts) != 0 {
		t.Fatalf("public after delete %+v", pub)
	}
}

// One channel fails, the others go out; the pin refusal is reported; retry
// sends only what is missing.
func TestPartialFailureAndRetry(t *testing.T) {
	f := setup(t, nil)
	f.fake.setFail("discord.com POST", func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"message":"Invalid Webhook Token","code":50027}`)
	})
	f.fake.setFail("api.telegram.org /pinChatMessage", func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"ok":false,"error_code":400,"description":"Bad Request: not enough rights to manage pinned messages in the chat"}`)
	})
	p := publish(t, f, map[string]any{"body": "Hallo", "channels": all(), "pin": true})
	if st, e := p.ch("discord"); st != "failed" || !strings.Contains(e, "Invalid Webhook Token") {
		t.Fatalf("discord: %s %q", st, e)
	}
	if st, _ := p.ch("telegram"); st != "sent" {
		t.Fatalf("telegram: %s", st)
	}
	if !strings.Contains(p.Channels[0].PinError, "not enough rights") || !p.Retryable {
		t.Fatalf("pin error not reported: %+v", p)
	}
	f.fake.take()
	f.fake.setFail("discord.com POST", nil)
	f.fake.setFail("api.telegram.org /pinChatMessage", nil)
	var r postDTO
	if st := f.admin.Post(fmt.Sprintf("/api/admin/news/posts/%d/retry", p.ID), nil, &r); st != http.StatusOK {
		t.Fatalf("retry: %d", st)
	}
	cs := f.fake.take()
	for _, c := range cs {
		if strings.HasSuffix(c.Path, "/sendMessage") {
			t.Fatal("retry resent the Telegram message")
		}
	}
	f.fake.find(t, cs, "discord.com", http.MethodPost)
	f.fake.find(t, cs, "api.telegram.org", "/pinChatMessage")
	if st, _ := r.ch("discord"); st != "sent" || r.Retryable || !r.Channels[0].Pinned {
		t.Fatalf("after retry: %+v", r)
	}
}

// A 5xx answer to an edit is retried once; a send is not (see
// TestSendNotRepeatedAfter5xx): it may have gone out.
func TestServerErrorRetriedOnce(t *testing.T) {
	f := setup(t, nil)
	p := publish(t, f, map[string]any{"body": "x", "channels": map[string]bool{"discord": true}})
	n := 0
	f.fake.setFail("discord.com PATCH", func(w http.ResponseWriter) {
		n++
		if n == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":"5"}`)
	})
	var r postDTO
	var e apptest.APIError
	if st := f.admin.Do(http.MethodPut, fmt.Sprintf("/api/admin/news/posts/%d", p.ID), map[string]any{"body": "y"}, &r, &e); st != 200 {
		t.Fatalf("edit: %d %+v", st, e)
	}
	if st, e := r.ch("discord"); st != "sent" || e != "" || n != 2 {
		t.Fatalf("discord %s %s after %d calls", st, e, n)
	}
}

func TestAccess(t *testing.T) {
	f := setup(t, nil)
	in := map[string]any{"body": "x", "channels": all()}
	for name, c := range map[string]*apptest.Client{"anon": f.anon, "user": f.user} {
		want := http.StatusForbidden
		if name == "anon" {
			want = http.StatusUnauthorized
		}
		for _, req := range []struct{ m, p string }{
			{"GET", "/api/admin/news"}, {"GET", "/api/admin/news/posts"}, {"POST", "/api/admin/news/posts"},
			{"PUT", "/api/admin/news/posts/1"}, {"POST", "/api/admin/news/posts/1/retry"}, {"POST", "/api/admin/news/posts/1/publish"},
			{"DELETE", "/api/admin/news/posts/1"},
		} {
			var body any
			if req.m != "GET" && req.m != "DELETE" {
				body = in
			}
			if st := c.Do(req.m, req.p, body, nil, nil); st != want {
				t.Errorf("%s %s %s: %d", name, req.m, req.p, st)
			}
		}
	}
	if len(f.fake.take()) != 0 {
		t.Fatal("a refused request reached a channel")
	}
}

func TestValidation(t *testing.T) {
	f := setup(t, map[string]string{news.EnvBotToken: fakeToken, news.EnvTelegramChat: "@uplancetest"})
	cases := map[string]struct {
		in    map[string]any
		field string
	}{
		"long":       {map[string]any{"body": strings.Repeat("a", news.MaxBody+1), "channels": map[string]bool{"home": true}}, "body"},
		"empty":      {map[string]any{"body": "  ", "channels": map[string]bool{"home": true}}, "body"},
		"http link":  {map[string]any{"body": "x", "link": "http://example.org", "channels": map[string]bool{"home": true}}, "link"},
		"js link":    {map[string]any{"body": "x", "link": "javascript:alert(1)", "channels": map[string]bool{"home": true}}, "link"},
		"no channel": {map[string]any{"body": "x", "channels": map[string]bool{}}, "channels"},
		"no discord": {map[string]any{"body": "x", "channels": map[string]bool{"discord": true}}, "channels"},
		"title":      {map[string]any{"title": "a\nb", "body": "x", "channels": map[string]bool{"home": true}}, "title"},
	}
	for name, c := range cases {
		var e apptest.APIError
		if st := f.admin.Do(http.MethodPost, "/api/admin/news/posts", c.in, nil, &e); st != http.StatusUnprocessableEntity || e.Error.Fields[c.field] == "" {
			t.Errorf("%s: %d %+v", name, st, e)
		}
	}
	// Exactly the limit is fine.
	publish(t, f, map[string]any{"body": strings.Repeat("ä", news.MaxBody), "channels": map[string]bool{"home": true}})

	var info struct {
		Channels []struct {
			ID    string   `json:"id"`
			State string   `json:"state"`
			Env   []string `json:"env"`
		} `json:"channels"`
	}
	f.admin.Get("/api/admin/news", &info)
	if info.Channels[1].ID != "discord" || info.Channels[1].State != "missing" || info.Channels[1].Env[0] != news.EnvDiscordWebhook {
		t.Fatalf("info %+v", info)
	}
}

func TestPublicOnlyHomeAndAtom(t *testing.T) {
	f := setup(t, nil)
	publish(t, f, map[string]any{"title": "Nur Telegram", "body": "x", "channels": map[string]bool{"telegram": true}})
	publish(t, f, map[string]any{"title": "Startseite & <Feed>", "body": "Text ]]> mit\nZeilen", "link": "https://uplance.cloud/x?a=1&b=2", "channels": map[string]bool{"home": true}})
	publish(t, f, map[string]any{"body": "Ohne Titel", "channels": map[string]bool{"home": true, "discord": true}})
	var pub publicNews
	f.anon.Get("/api/public/news", &pub)
	if len(pub.Posts) != 2 || pub.Posts[1].Title != "Startseite & <Feed>" || pub.Posts[0].Body != "Ohne Titel" {
		t.Fatalf("public %+v", pub)
	}

	resp, err := f.anon.HTTP.Get(f.env.URL + "/news.atom")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/atom+xml") {
		t.Fatalf("atom: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	var feed struct {
		XMLName xml.Name
		ID      string `xml:"id"`
		Title   string `xml:"title"`
		Updated string `xml:"updated"`
		Author  struct {
			Name string `xml:"name"`
		} `xml:"author"`
		Entries []struct {
			ID      string `xml:"id"`
			Title   string `xml:"title"`
			Updated string `xml:"updated"`
			Content string `xml:"content"`
			Link    struct {
				Href string `xml:"href,attr"`
			} `xml:"link"`
		} `xml:"entry"`
	}
	if err := xml.Unmarshal(b, &feed); err != nil {
		t.Fatalf("atom does not parse: %v\n%s", err, b)
	}
	// RFC 4287 requires id, title, updated and an author on the feed, id/title/updated per entry.
	if feed.XMLName.Space != "http://www.w3.org/2005/Atom" || feed.XMLName.Local != "feed" || feed.ID == "" || feed.Title == "" ||
		feed.Updated == "" || feed.Author.Name == "" || len(feed.Entries) != 2 {
		t.Fatalf("feed %+v", feed)
	}
	e := feed.Entries[1]
	if e.Title != "Startseite & <Feed>" || e.Content != "Text ]]> mit\nZeilen" || e.Link.Href != "https://uplance.cloud/x?a=1&b=2" ||
		!strings.HasPrefix(e.ID, "tag:") || e.Updated == "" {
		t.Fatalf("entry %+v", e)
	}
	if feed.Entries[0].Title != "Ohne Titel" {
		t.Fatalf("untitled entry title %q", feed.Entries[0].Title)
	}
}

// Neither the token nor the webhook URL shows up in answers, logs or the audit log.
func TestNoSecretsLeak(t *testing.T) {
	f := setup(t, nil)
	f.fake.setFail("discord.com POST", func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(w, `{"message":"bad webhook %s token %s"}`, fakeHook, fakeHookTok)
	})
	f.fake.setFail("api.telegram.org /sendMessage", func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(w, `{"ok":false,"description":"Bad Request: token %s rejected"}`, fakeToken)
	})
	p := publish(t, f, map[string]any{"body": "x", "channels": all()})
	raw, _ := json.Marshal(p)
	if st, e := p.ch("telegram"); st != "failed" || !strings.Contains(e, "[redacted]") {
		t.Fatalf("telegram: %s %q", st, e)
	}
	// A network error: the client's error text would carry the URL.
	f.fake.srv.Close()
	var r postDTO
	f.admin.Post(fmt.Sprintf("/api/admin/news/posts/%d/retry", p.ID), nil, &r)
	raw2, _ := json.Marshal(r)
	if st, e := r.ch("telegram"); st != "failed" || e == "" {
		t.Fatalf("telegram after network error: %s %q", st, e)
	}
	entries, err := f.env.App.Store.ListAudit(context.Background(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	audit, _ := json.Marshal(entries)
	var list json.RawMessage
	f.admin.Get("/api/admin/news/posts", &list)
	for name, s := range map[string]string{"answer": string(raw), "retry": string(raw2), "list": string(list), "audit": string(audit), "log": f.logs.String()} {
		for _, secret := range []string{fakeToken, fakeHookTok, "112233445566778899/"} {
			if strings.Contains(s, secret) {
				t.Errorf("%s contains a secret: %s", name, s)
			}
		}
	}
	if !strings.Contains(string(audit), "news.publish") || !strings.Contains(string(audit), "news.retry") {
		t.Fatalf("audit entries missing: %s", audit)
	}
	if !strings.Contains(f.logs.String(), "news: channel call failed") {
		t.Fatal("failures are not logged")
	}
}

func TestWebhookValidation(t *testing.T) {
	f := setup(t, map[string]string{news.EnvDiscordWebhook: "https://evil.example/api/webhooks/112233445566778899/" + fakeHookTok})
	var info struct {
		Channels []struct {
			ID    string `json:"id"`
			State string `json:"state"`
		} `json:"channels"`
	}
	f.admin.Get("/api/admin/news", &info)
	if info.Channels[1].State != "invalid" || info.Channels[0].State != "missing" {
		t.Fatalf("%+v", info)
	}
}
