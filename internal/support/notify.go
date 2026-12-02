package support

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Notifications to the team's chat: fire-and-forget, a few retries with a
// timeout each, at most a handful in flight (more are dropped), never on
// the delivery path. They carry the ticket number, the subject (truncated),
// the category and a link to the admin page: no message body, no address.
// A flood cannot spam the channels: at most notifyPerWindow notices go out
// per notifyWindow; the rest are counted and announced in one summary when
// the window ends.

const (
	noticeNew   = "new"
	noticeReply = "reply"

	notifyAttempts   = 3
	notifyTimeout    = 10 * time.Second
	notifyInFlight   = 8
	noticeSubjectMax = 80
	notifyPerWindow  = 6
	notifyWindow     = time.Minute
)

type notice struct {
	kind     string // noticeNew | noticeReply
	ticket   int64
	subject  string
	category string
}

type notifier struct {
	discord     string // webhook URL
	tgToken     string
	tgChat      string
	base        string // public URL of the web UI
	client      *http.Client
	log         *slog.Logger
	slots       chan struct{}
	retryDelay  time.Duration
	telegramAPI string

	mu          sync.Mutex
	window      time.Duration
	perWindow   int
	windowStart time.Time
	sent        int         // notices sent in the current window
	suppressed  int         // notices held back in the current window
	summary     *time.Timer // pending summary of the held-back notices
}

func newNotifier(getenv func(string) string, base string, log *slog.Logger) *notifier {
	return &notifier{
		discord:     strings.TrimSpace(getenv("UPLANCEMAIL_SUPPORT_DISCORD_WEBHOOK")),
		tgToken:     firstEnv(getenv, "UPLANCEMAIL_SUPPORT_TELEGRAM_BOT_TOKEN", "UPLANCEMAIL_TELEGRAM_BOT_TOKEN"),
		tgChat:      telegramChatID(supportChat(getenv), log),
		base:        strings.TrimSuffix(base, "/"),
		client:      &http.Client{Timeout: notifyTimeout},
		log:         log,
		slots:       make(chan struct{}, notifyInFlight),
		retryDelay:  2 * time.Second,
		telegramAPI: "https://api.telegram.org",
		window:      notifyWindow,
		perWindow:   notifyPerWindow,
	}
}

// firstEnv is the first of keys that is set. The support bot token falls
// back to the shared UPLANCEMAIL_TELEGRAM_BOT_TOKEN (internal/news).
func firstEnv(getenv func(string) string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

// supportChat is UPLANCEMAIL_SUPPORT_TELEGRAM_CHAT_ID, else the owner's
// private chat UPLANCEMAIL_TELEGRAM_ADMIN_CHAT (positive ids only).
func supportChat(getenv func(string) string) string {
	if v := strings.TrimSpace(getenv("UPLANCEMAIL_SUPPORT_TELEGRAM_CHAT_ID")); v != "" {
		return v
	}
	if v := strings.TrimSpace(getenv("UPLANCEMAIL_TELEGRAM_ADMIN_CHAT")); privateChatRE.MatchString(v) {
		return v
	}
	return ""
}

var privateChatRE = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)

// telegramChatRE is a numeric Telegram chat id: positive for a private
// chat with a person (the owner's DM), negative for a group or channel.
var telegramChatRE = regexp.MustCompile(`^-?[0-9]{1,20}$`)

// telegramChatID checks UPLANCEMAIL_SUPPORT_TELEGRAM_CHAT_ID. Only a numeric
// id is taken: a public @username names a public channel or group, where
// ticket subjects must not go, so Telegram notifications stay off (with a
// warning) rather than post there. "" turns them off.
func telegramChatID(raw string, log *slog.Logger) string {
	raw = strings.TrimSpace(raw)
	switch {
	case raw == "":
		return ""
	case telegramChatRE.MatchString(raw):
		return raw
	case strings.HasPrefix(raw, "@"):
		log.Warn("support: UPLANCEMAIL_SUPPORT_TELEGRAM_CHAT_ID is a public @username; Telegram notifications are off (use the numeric id of a private chat)")
	default:
		log.Warn("support: UPLANCEMAIL_SUPPORT_TELEGRAM_CHAT_ID is not a numeric chat id; Telegram notifications are off")
	}
	return ""
}

func (n *notifier) enabled() bool { return n.discord != "" || (n.tgToken != "" && n.tgChat != "") }

// text is the one message both channels get.
func (n *notifier) text(ev notice) string {
	var b strings.Builder
	if ev.kind == noticeNew {
		fmt.Fprintf(&b, "Neues Support-Ticket #%d", ev.ticket)
	} else {
		fmt.Fprintf(&b, "Neue Antwort auf Ticket #%d", ev.ticket)
	}
	if ev.category != "" {
		fmt.Fprintf(&b, " · %s", ev.category)
	}
	b.WriteString("\n")
	subject := emailLike.ReplaceAllString(oneLine(ev.subject), "[…]")
	b.WriteString(clip(subject, noticeSubjectMax))
	if utf8.RuneCountInString(subject) > noticeSubjectMax {
		b.WriteString("…")
	}
	if n.base != "" {
		fmt.Fprintf(&b, "\n%s/admin/support/%d", n.base, ev.ticket)
	}
	return b.String()
}

// emailLike matches anything that looks like an address (masked in notices).
var emailLike = regexp.MustCompile(`[^\s<>()]+@[^\s<>()]+`)

// summaryText announces notices held back by the throttle.
func (n *notifier) summaryText(count int) string {
	s := fmt.Sprintf("%d weitere Support-Benachrichtigungen in der letzten Minute zusammengefasst", count)
	if n.base != "" {
		s += "\n" + n.base + "/admin/support"
	}
	return s
}

// discordPayload is the webhook body: plain content, no mentions.
func (n *notifier) discordPayload(ev notice) []byte { return n.discordText(n.text(ev)) }

func (n *notifier) discordText(text string) []byte {
	b, _ := json.Marshal(map[string]any{
		"content":          text,
		"allowed_mentions": map[string]any{"parse": []string{}},
	})
	return b
}

// telegramPayload is the sendMessage body: plain text, no link preview.
func (n *notifier) telegramPayload(ev notice) []byte { return n.telegramText(n.text(ev)) }

func (n *notifier) telegramText(text string) []byte {
	b, _ := json.Marshal(map[string]any{
		"chat_id":                  n.tgChat,
		"text":                     text,
		"disable_web_page_preview": true,
	})
	return b
}

// send posts ev to every configured channel in the background, unless the
// throttle holds it back for the summary.
func (n *notifier) send(ev notice) {
	if !n.enabled() || !n.admit() {
		return
	}
	n.dispatch(n.text(ev), ev.ticket)
}

// admit counts one notice against the window; false means it was held back
// (and a summary is scheduled for the end of the window).
func (n *notifier) admit() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	if now.Sub(n.windowStart) >= n.window && n.summary == nil {
		n.windowStart, n.sent = now, 0
	}
	if n.sent < n.perWindow && n.summary == nil {
		n.sent++
		return true
	}
	n.suppressed++
	if n.summary == nil {
		n.summary = time.AfterFunc(n.windowStart.Add(n.window).Sub(now), n.flush)
	}
	return false
}

// flush sends the summary of the held-back notices; it opens a new window
// in which the summary is the first notice.
func (n *notifier) flush() {
	n.mu.Lock()
	count := n.suppressed
	n.suppressed, n.summary = 0, nil
	n.windowStart, n.sent = time.Now(), 1
	n.mu.Unlock()
	if count > 0 {
		n.dispatch(n.summaryText(count), 0)
	}
}

func (n *notifier) dispatch(text string, ticket int64) {
	select {
	case n.slots <- struct{}{}:
	default:
		n.log.Warn("support: notification dropped (too many in flight)", "ticket", ticket)
		return
	}
	go func() {
		defer func() { <-n.slots }()
		if n.discord != "" {
			n.post("discord", n.discord, n.discordText(text))
		}
		if n.tgToken != "" && n.tgChat != "" {
			n.post("telegram", n.telegramAPI+"/bot"+n.tgToken+"/sendMessage", n.telegramText(text))
		}
	}()
}

// post delivers one payload with retries. Errors are logged without the URL
// (it holds the webhook secret or the bot token).
func (n *notifier) post(channel, target string, body []byte) {
	for attempt := 1; attempt <= notifyAttempts; attempt++ {
		status, err := n.postOnce(target, body)
		switch {
		case err == nil && status/100 == 2:
			return
		case err == nil && status/100 == 4 && status != http.StatusTooManyRequests:
			n.log.Warn("support: notification refused", "channel", channel, "status", status)
			return
		case err != nil:
			n.log.Warn("support: notification failed", "channel", channel, "attempt", attempt, "err", scrub(err))
		default:
			n.log.Warn("support: notification failed", "channel", channel, "attempt", attempt, "status", status)
		}
		if attempt < notifyAttempts {
			time.Sleep(n.retryDelay * time.Duration(attempt*attempt))
		}
	}
}

func (n *notifier) postOnce(target string, body []byte) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), notifyTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "UplanceMail-Support")
	resp, err := n.client.Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

// scrub drops the URL from a client error.
func scrub(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}
	return err
}
