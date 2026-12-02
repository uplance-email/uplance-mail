package support

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func testNotifier(env map[string]string) *notifier {
	n := newNotifier(func(k string) string { return env[k] }, "https://mail.example", slog.New(slog.DiscardHandler))
	n.retryDelay = time.Millisecond
	return n
}

// The chat messages carry the number, the subject (cut), the category and a
// link: never a body or an address.
func TestPayloadHasNoBodyOrAddress(t *testing.T) {
	n := testNotifier(map[string]string{"UPLANCEMAIL_SUPPORT_TELEGRAM_CHAT_ID": "42"})
	ev := notice{kind: noticeNew, ticket: 17, subject: strings.Repeat("Passwort vergessen ", 10), category: "account"}
	for name, body := range map[string][]byte{"discord": n.discordPayload(ev), "telegram": n.telegramPayload(ev)} {
		var p map[string]any
		if err := json.Unmarshal(body, &p); err != nil {
			t.Fatal(err)
		}
		text, _ := p["content"].(string)
		if text == "" {
			text, _ = p["text"].(string)
		}
		if !strings.Contains(text, "#17") || !strings.Contains(text, "account") || !strings.Contains(text, "https://mail.example/admin/support/17") {
			t.Errorf("%s: %q", name, text)
		}
		if strings.Contains(text, "@") || len([]rune(text)) > 200 {
			t.Errorf("%s: address or full subject in %q", name, text)
		}
	}
	var d map[string]any
	_ = json.Unmarshal(n.discordPayload(ev), &d)
	if am, _ := d["allowed_mentions"].(map[string]any); am == nil {
		t.Error("discord: mentions not disabled")
	}
	// An address the customer typed into the subject is masked too.
	ev.subject = "Konto alice@example.org gesperrt"
	if s := n.text(ev); strings.Contains(s, "alice@example.org") || !strings.Contains(s, "gesperrt") {
		t.Errorf("address in %q", s)
	}
}

// Both channels are posted to, retried on a server error, and never block.
func TestNotifierRetries(t *testing.T) {
	var mu sync.Mutex
	hits := map[string]int{}
	bodies := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		key := "discord"
		if strings.Contains(r.URL.Path, "sendMessage") {
			key = "telegram"
		}
		hits[key]++
		bodies[key] = string(b)
		if hits[key] == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	n := testNotifier(map[string]string{
		"UPLANCEMAIL_SUPPORT_DISCORD_WEBHOOK":    srv.URL + "/webhook",
		"UPLANCEMAIL_SUPPORT_TELEGRAM_BOT_TOKEN": "123:secret",
		"UPLANCEMAIL_SUPPORT_TELEGRAM_CHAT_ID":   "42",
	})
	n.telegramAPI = srv.URL
	start := time.Now()
	n.send(notice{kind: noticeReply, ticket: 5, subject: "Hallo"})
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("send blocked")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		done := hits["discord"] == 2 && hits["telegram"] == 2
		mu.Unlock()
		if done {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("hits: %v", hits)
		}
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(bodies["telegram"], `"chat_id":"42"`) || !strings.Contains(bodies["discord"], "#5") {
		t.Fatalf("bodies: %v", bodies)
	}
	// Off when unset.
	if testNotifier(map[string]string{}).enabled() {
		t.Fatal("enabled without configuration")
	}
}

// A flood of tickets does not flood the chat (audit M5): over the per-window
// budget, notices are summed up in one message at the end of the window.
func TestNotifierThrottle(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	n := testNotifier(map[string]string{"UPLANCEMAIL_SUPPORT_DISCORD_WEBHOOK": srv.URL + "/webhook"})
	n.perWindow, n.window = 2, 300*time.Millisecond
	for i := 1; i <= 7; i++ {
		n.send(notice{kind: noticeNew, ticket: int64(i), subject: "flood"})
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		got := append([]string(nil), bodies...)
		mu.Unlock()
		if len(got) >= 3 {
			time.Sleep(100 * time.Millisecond)
			mu.Lock()
			got = append([]string(nil), bodies...)
			mu.Unlock()
			summary := 0
			for _, b := range got {
				if strings.Contains(b, "5 weitere") {
					summary++
				}
			}
			if len(got) != 3 || summary != 1 {
				t.Fatalf("posts: %q", got)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("posts: %q", got)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// UPLANCEMAIL_SUPPORT_TELEGRAM_CHAT_ID: a numeric id (positive for a private
// chat, negative for a group) is used as given; a public @username, or
// anything else, turns Telegram off with a warning, so that ticket subjects
// never reach a public chat.
func TestTelegramChatID(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		warn     bool
	}{
		{"123456789", "123456789", false},
		{" 123456789 ", "123456789", false},
		{"-1001234567890", "-1001234567890", false},
		{"", "", false},
		{"@uplance_support", "", true},
		{"uplance_support", "", true},
		{"12 34", "", true},
		{"--5", "", true},
	} {
		var logged strings.Builder
		log := slog.New(slog.NewTextHandler(&logged, nil))
		n := newNotifier(func(k string) string {
			return map[string]string{"UPLANCEMAIL_SUPPORT_TELEGRAM_BOT_TOKEN": "tok",
				"UPLANCEMAIL_SUPPORT_TELEGRAM_CHAT_ID": tc.in}[k]
		}, "https://mail.example", log)
		if n.tgChat != tc.want || n.enabled() != (tc.want != "") {
			t.Errorf("%q: chat %q enabled %v, want %q", tc.in, n.tgChat, n.enabled(), tc.want)
		}
		if got := strings.Contains(logged.String(), "level=WARN"); got != tc.warn {
			t.Errorf("%q: warning logged %v, want %v: %s", tc.in, got, tc.warn, logged.String())
		}
		if strings.Contains(logged.String(), "uplance_support") {
			t.Errorf("%q: the configured name is in the log", tc.in)
		}
		if tc.want != "" {
			var p map[string]any
			if err := json.Unmarshal(n.telegramText("x"), &p); err != nil || p["chat_id"] != tc.want {
				t.Errorf("%q: payload chat_id %v %v", tc.in, p["chat_id"], err)
			}
		}
	}
}
