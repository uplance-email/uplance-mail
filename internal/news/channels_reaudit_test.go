package news_test

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/news"
)

// Re-audit L2 and L5: fan-outs run one at a time; chats that are gone
// (403, 400 chat not found) are removed; a 5xx to a send is not repeated.
func TestFanOutQueueDropsAndNoResend(t *testing.T) {
	f := setup(t, botEnv(), httpsURL())
	for _, c := range []int{1, 2, 3, 4, 5} {
		execSQL(t, f, `INSERT INTO news_tg_subscribers (chat_id, lang, created_at) VALUES (?, 'de', 0)`, c)
	}
	var mu sync.Mutex
	var order []string // "chat:text" of the DMs, in the order they came
	f.fake.byCall = func(c call, w http.ResponseWriter) bool {
		if !strings.HasSuffix(c.Path, "/sendMessage") || c.Body["chat_id"] == "@uplancetest" {
			return false
		}
		chat := fmt.Sprint(c.Body["chat_id"])
		mu.Lock()
		order = append(order, chat+":"+fmt.Sprint(c.Body["text"]))
		mu.Unlock()
		switch chat {
		case "2":
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}`)
		case "3":
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"ok":false,"error_code":403,"description":"Forbidden: bot was blocked by the user"}`)
		case "4":
			w.WriteHeader(http.StatusBadGateway)
			fmt.Fprint(w, `{"ok":false,"error_code":502,"description":"Bad Gateway"}`)
		default:
			return false
		}
		return true
	}
	publish(t, f, map[string]any{"body": "eins", "channels": map[string]bool{"home": true}})
	publish(t, f, map[string]any{"body": "zwei", "channels": map[string]bool{"home": true}})
	news.WaitBackground()
	mu.Lock()
	defer mu.Unlock()
	// All of the first post, then the second (one fan-out at a time); chat
	// 4's 502 is not retried (once per post).
	want := []string{"1:eins", "2:eins", "3:eins", "4:eins", "5:eins", "1:zwei", "4:zwei", "5:zwei"}
	if strings.Join(order, " ") != strings.Join(want, " ") {
		t.Fatalf("DMs %q, want %q", order, want)
	}
	if n := subscribers(t, f); n != 3 {
		t.Fatalf("subscribers: %d, want 3 (chat not found and blocked removed)", n)
	}
	if !strings.Contains(f.logs.String(), "failed=1") {
		t.Fatalf("log: %s", f.logs.String())
	}
}

// Re-audit L5: a send answered 5xx is not repeated (it may have gone out).
func TestSendNotRepeatedAfter5xx(t *testing.T) {
	f := setup(t, nil)
	f.fake.setFail("discord.com POST", func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprint(w, `{"message":"oops"}`)
	})
	f.fake.setFail("api.telegram.org /sendMessage", func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusBadGateway)
		fmt.Fprint(w, `{"ok":false,"description":"Bad Gateway"}`)
	})
	publish(t, f, map[string]any{"body": "x", "channels": all()})
	posts, sends := 0, 0
	for _, c := range f.fake.take() {
		if c.Host == "discord.com" && c.Method == http.MethodPost {
			posts++
		}
		if strings.HasSuffix(c.Path, "/sendMessage") {
			sends++
		}
	}
	if posts != 1 || sends != 1 {
		t.Fatalf("discord POSTs %d, telegram sends %d: want 1 each", posts, sends)
	}
}

// Re-audit L3: edits and deletes go only where the post was sent.
func TestEditRefusedInOtherTarget(t *testing.T) {
	f := setup(t, nil)
	p := publish(t, f, map[string]any{"body": "x", "channels": all()})
	targets := map[string]string{}
	rows, err := f.env.App.Store.Reader().Query(`SELECT channel, target FROM news_deliveries WHERE post_id = ?`, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var ch, tg string
		_ = rows.Scan(&ch, &tg)
		targets[ch] = tg
	}
	rows.Close()
	if targets["telegram"] != "@uplancetest" || targets["discord"] != "112233445566778899" || targets["home"] != "" {
		t.Fatalf("targets %v", targets)
	}
	// As if the env had pointed at another group and webhook then.
	execSQL(t, f, `UPDATE news_deliveries SET target = CASE channel WHEN 'telegram' THEN '@oldgroup' WHEN 'discord' THEN '998877665544332211' ELSE '' END WHERE post_id = ?`, p.ID)
	f.fake.take()
	var r postDTO
	var e apptest.APIError
	if st := f.admin.Do(http.MethodPut, fmt.Sprintf("/api/admin/news/posts/%d", p.ID), map[string]any{"body": "y"}, &r, &e); st != 200 {
		t.Fatalf("edit: %d %+v", st, e)
	}
	for _, c := range r.Channels {
		if c.Channel != "home" && (c.ErrorOp != "edit" || c.ErrorCode != "moved" || !strings.Contains(c.Error, "another")) {
			t.Fatalf("%s: %+v", c.Channel, c)
		}
	}
	if st := f.admin.Do(http.MethodDelete, fmt.Sprintf("/api/admin/news/posts/%d", p.ID), nil, &r, &e); st != 200 {
		t.Fatalf("delete: %d %+v", st, e)
	}
	for _, c := range f.fake.take() {
		if c.Host == "discord.com" || strings.Contains(c.Path, "Message") {
			t.Fatalf("call to the other target: %+v", c)
		}
	}
}

// Re-audit L4: a post that exceeds Discord's 4096 characters once escaped
// is refused with a clear error; Telegram alone takes it.
func TestDiscordLengthAfterEscaping(t *testing.T) {
	f := setup(t, nil)
	long := strings.Repeat("*_", 1200) // 2400 characters, 4800 escaped
	var e apptest.APIError
	if st := f.admin.Do(http.MethodPost, "/api/admin/news/posts", map[string]any{"body": long, "channels": all()}, nil, &e); st != http.StatusBadRequest && st != http.StatusUnprocessableEntity {
		t.Fatalf("long for discord: %d", st)
	}
	if !strings.Contains(fmt.Sprint(e), "Discord") {
		t.Fatalf("error %+v", e)
	}
	publish(t, f, map[string]any{"body": long, "channels": map[string]bool{"telegram": true}})
	p := publish(t, f, map[string]any{"body": "kurz", "channels": all()})
	if st := f.admin.Do(http.MethodPut, fmt.Sprintf("/api/admin/news/posts/%d", p.ID), map[string]any{"body": long}, nil, &e); st != http.StatusBadRequest && st != http.StatusUnprocessableEntity {
		t.Fatalf("edit long for discord: %d", st)
	}
}
