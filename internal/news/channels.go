package news

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// The chat channels. The browser never talks to them: every request leaves
// from here, only to api.telegram.org and to the configured Discord webhook
// (discord.com or discordapp.com). Tokens and webhook URLs are never logged,
// stored or returned; error texts pass through redact.

// Channel ids.
const (
	ChanTelegram = "telegram"
	ChanDiscord  = "discord"
	ChanHome     = "home"
)

var allChannels = []string{ChanTelegram, ChanDiscord, ChanHome}

// Environment variables.
const (
	EnvBotToken        = "UPLANCEMAIL_TELEGRAM_BOT_TOKEN"
	EnvSupportBotToken = "UPLANCEMAIL_SUPPORT_TELEGRAM_BOT_TOKEN" // fallback for EnvBotToken
	EnvTelegramChat    = "UPLANCEMAIL_NEWS_TELEGRAM_CHAT"
	EnvDiscordWebhook  = "UPLANCEMAIL_NEWS_DISCORD_WEBHOOK"
	EnvAdminChat       = "UPLANCEMAIL_TELEGRAM_ADMIN_CHAT"
)

// telegramAPI is fixed; tests replace the transport, never the host.
const telegramAPI = "https://api.telegram.org"

const (
	callTimeout   = 10 * time.Second
	callAttempts  = 2
	maxRetryAfter = 5 * time.Second
	maxResponse   = 64 << 10
	maxErrorText  = 300
)

// Package hooks for tests (export_test.go): a transport that answers instead
// of the real hosts, and a short retry delay.
var (
	testTransport http.RoundTripper
	retryDelay    = time.Second
)

var (
	botTokenRe  = regexp.MustCompile(`^[0-9]{5,16}:[A-Za-z0-9_-]{30,64}$`)
	chatRe      = regexp.MustCompile(`^(@[A-Za-z][A-Za-z0-9_]{4,31}|-?[0-9]{1,20})$`)
	privateRe   = regexp.MustCompile(`^[0-9]{1,20}$`)
	webhookPath = regexp.MustCompile(`^/api/(?:v[0-9]{1,2}/)?webhooks/([0-9]{15,22})/([A-Za-z0-9_-]{20,128})$`)

	// Anything shaped like a secret is removed from error texts, whatever it came from.
	tokenLike   = regexp.MustCompile(`[0-9]{5,16}:[A-Za-z0-9_-]{30,64}`)
	webhookLike = regexp.MustCompile(`(?i)(?:https?://)?(?:[a-z]+\.)?discord(?:app)?\.com/api/(?:v[0-9]+/)?webhooks/[^\s"']*`)
)

// webhookHosts are the hosts a Discord webhook may point at.
var webhookHosts = map[string]bool{
	"discord.com": true, "discordapp.com": true, "ptb.discord.com": true, "canary.discord.com": true,
}

// parseWebhook validates a Discord webhook URL and returns its canonical base
// (https://host/api/webhooks/{id}/{token}), the id and the token part.
func parseWebhook(raw string) (base, id, secret string, err error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" || u.RawQuery != "" || u.Fragment != "" ||
		!webhookHosts[strings.ToLower(u.Hostname())] {
		return "", "", "", errors.New("not a Discord webhook URL")
	}
	m := webhookPath.FindStringSubmatch(u.EscapedPath())
	if m == nil {
		return "", "", "", errors.New("not a Discord webhook URL")
	}
	return "https://" + strings.ToLower(u.Hostname()) + "/api/webhooks/" + m[1] + "/" + m[2], m[1], m[2], nil
}

// config is the channel setup read from the environment once at Init.
type config struct {
	botToken     string
	tgChat       string
	tgState      string // ready | missing | invalid
	discordBase  string
	discordID    string // the webhook id (not secret): where a delivery went
	discordToken string
	dcState      string
	adminChat    string // a private chat id, "" = none
	offline      bool
	secrets      []string
}

func readConfig(getenv func(string) string) *config {
	c := &config{}
	token := strings.TrimSpace(getenv(EnvBotToken))
	if token == "" {
		token = strings.TrimSpace(getenv(EnvSupportBotToken))
	}
	chat := strings.TrimSpace(getenv(EnvTelegramChat))
	switch {
	case token == "" || chat == "":
		c.tgState = "missing"
	case !botTokenRe.MatchString(token) || !chatRe.MatchString(chat):
		c.tgState = "invalid"
	default:
		c.tgState = "ready"
		c.tgChat = chat
	}
	if botTokenRe.MatchString(token) {
		c.botToken = token
	}
	if token != "" {
		c.secrets = append(c.secrets, token)
	}
	if admin := strings.TrimSpace(getenv(EnvAdminChat)); privateRe.MatchString(admin) && admin != "0" {
		c.adminChat = admin
	}
	hook := strings.TrimSpace(getenv(EnvDiscordWebhook))
	switch base, id, secret, err := parseWebhook(hook); {
	case hook == "":
		c.dcState = "missing"
	case err != nil:
		c.dcState = "invalid"
		c.secrets = append(c.secrets, hook)
	default:
		c.dcState = "ready"
		c.discordBase, c.discordID, c.discordToken = base, id, secret
		c.secrets = append(c.secrets, hook, base, secret)
	}
	return c
}

func (c *config) state(ch string) string {
	switch ch {
	case ChanTelegram:
		return c.tgState
	case ChanDiscord:
		return c.dcState
	}
	return "ready"
}

// envOf names the variables a channel needs (shown in the UI when missing).
func envOf(ch string) []string {
	switch ch {
	case ChanTelegram:
		return []string{EnvBotToken, EnvTelegramChat}
	case ChanDiscord:
		return []string{EnvDiscordWebhook}
	}
	return []string{}
}

// redact removes every configured secret and anything shaped like one.
func (c *config) redact(s string) string {
	for _, sec := range c.secrets {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, "[redacted]")
		}
	}
	s = webhookLike.ReplaceAllString(s, "[redacted]")
	s = tokenLike.ReplaceAllString(s, "[redacted]")
	return clipRunes(strings.TrimSpace(s), maxErrorText)
}

// callError is a failed call: refused by the remote (4xx), or unreachable.
type callError struct {
	code   string // refused | unreachable | not_configured | unknown (a send whose outcome is not known)
	status int
	reason string
}

func (e *callError) Error() string { return e.code + ": " + e.reason }

func errCode(err error) (code, reason string) {
	var ce *callError
	if errors.As(err, &ce) {
		return ce.code, ce.reason
	}
	return "unreachable", err.Error()
}

// caller makes JSON calls with a timeout, a small retry and size caps.
type caller struct {
	cfg    *config
	client *http.Client
}

func newCaller(cfg *config) *caller {
	cl := &http.Client{Timeout: callTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if testTransport != nil {
		cl.Transport = testTransport
	}
	return &caller{cfg: cfg, client: cl}
}

// do sends body (JSON, or nothing when nil) and decodes a 2xx answer into out.
// reasonOf extracts the remote's explanation from an error body. once marks
// a call that creates something (a message): it is not repeated after a 5xx,
// and not after a transport error either (the connection may have dropped
// after the remote got the request): that one answers code "unknown".
func (c *caller) do(ctx context.Context, method, target string, body, out any, reasonOf func([]byte) (string, time.Duration), once bool) error {
	if c.cfg.offline && testTransport == nil {
		return &callError{code: "unreachable", reason: "offline mode"}
	}
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return err
		}
	}
	var last error
	for attempt := 1; attempt <= callAttempts; attempt++ {
		status, resp, err := c.once(ctx, method, target, payload)
		wait := retryDelay
		switch {
		case err != nil && once && !notSent(err):
			// Sending again could post the message twice: the admin checks
			// the channel and retries by hand.
			return &callError{code: "unknown", reason: c.cfg.redact(scrub(err).Error())}
		case err != nil:
			last = &callError{code: "unreachable", reason: c.cfg.redact(scrub(err).Error())}
		case status/100 == 2:
			if out != nil && len(resp) > 0 {
				if err := json.Unmarshal(resp, out); err != nil {
					return &callError{code: "unreachable", status: status, reason: "unreadable answer"}
				}
			}
			return nil
		default:
			reason, after := reasonOf(resp)
			if reason == "" {
				reason = http.StatusText(status)
			}
			ce := &callError{code: "refused", status: status, reason: c.cfg.redact(fmt.Sprintf("%d %s", status, reason))}
			if status != http.StatusTooManyRequests && status < 500 {
				return ce
			}
			ce.code = "unreachable"
			// A 5xx answer to a send may come after the message went out:
			// sending again could post it twice. Only a 429 (nothing was
			// done) is retried; the admin's "retry" is the way after that.
			if once && status != http.StatusTooManyRequests {
				return ce
			}
			last = ce
			if after > 0 {
				if after > maxRetryAfter {
					return ce
				}
				wait = after
			}
		}
		if attempt < callAttempts {
			select {
			case <-ctx.Done():
				return last
			case <-time.After(wait):
			}
		}
	}
	return last
}

// notSent: err happened before the request could reach the remote (name
// lookup, connecting), so a send is known not to have gone out.
func notSent(err error) bool {
	var dns *net.DNSError
	var op *net.OpError
	return errors.As(err, &dns) || (errors.As(err, &op) && op.Op == "dial")
}

func (c *caller) once(ctx context.Context, method, target string, payload []byte) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	var rd io.Reader
	if payload != nil {
		rd = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, rd)
	if err != nil {
		return 0, nil, errors.New("bad request")
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "UplanceMail-News")
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	return resp.StatusCode, b, nil
}

// scrub drops the URL (it carries the token) from a client error.
func scrub(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		if ue.Timeout() {
			return errors.New("timeout")
		}
		return fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}
	return err
}

// ---------------------------------------------------------------- Telegram

type telegram struct {
	c     *caller
	token string

	paceMu sync.Mutex
	next   time.Time // the earliest start of the next call
}

// pace spaces all Bot API calls (group posts, owner notices, subscriber
// DMs) at least fanDelay apart: under Telegram's 30 messages a second.
func (t *telegram) pace(ctx context.Context) error {
	t.paceMu.Lock()
	now := time.Now()
	at := t.next
	if at.Before(now) {
		at = now
	}
	t.next = at.Add(fanDelay)
	t.paceMu.Unlock()
	if wait := at.Sub(now); wait > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
	return nil
}

type tgAnswer struct {
	OK          bool            `json:"ok"`
	Description string          `json:"description"`
	Result      json.RawMessage `json:"result"`
	Parameters  struct {
		RetryAfter int `json:"retry_after"`
	} `json:"parameters"`
}

func tgReason(b []byte) (string, time.Duration) {
	var a tgAnswer
	if json.Unmarshal(b, &a) != nil {
		return "", 0
	}
	return a.Description, time.Duration(a.Parameters.RetryAfter) * time.Second
}

// call runs one Bot API method; result (if not nil) receives the "result" field.
func (t *telegram) call(ctx context.Context, method string, body, result any) error {
	if t.token == "" {
		return &callError{code: "not_configured", reason: EnvBotToken}
	}
	if err := t.pace(ctx); err != nil {
		return &callError{code: "unreachable", reason: "cancelled"}
	}
	var a tgAnswer
	if err := t.c.do(ctx, http.MethodPost, telegramAPI+"/bot"+t.token+"/"+method, body, &a, tgReason, method == "sendMessage"); err != nil {
		return err
	}
	if !a.OK {
		return &callError{code: "refused", reason: t.c.cfg.redact(a.Description)}
	}
	if result != nil && len(a.Result) > 0 {
		return json.Unmarshal(a.Result, result)
	}
	return nil
}

// sendText sends HTML text to chat and returns the message id.
func (t *telegram) sendText(ctx context.Context, chat, html string, preview bool) (string, error) {
	var m struct {
		MessageID int64 `json:"message_id"`
	}
	err := t.call(ctx, "sendMessage", map[string]any{
		"chat_id": chat, "text": html, "parse_mode": "HTML", "disable_web_page_preview": !preview,
	}, &m)
	if err != nil {
		return "", err
	}
	return strconv.FormatInt(m.MessageID, 10), nil
}

func (t *telegram) edit(ctx context.Context, chat, id, html string, preview bool) error {
	mid, _ := strconv.ParseInt(id, 10, 64)
	err := t.call(ctx, "editMessageText", map[string]any{
		"chat_id": chat, "message_id": mid, "text": html, "parse_mode": "HTML", "disable_web_page_preview": !preview,
	}, nil)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "message is not modified") {
		return nil
	}
	return err
}

func (t *telegram) remove(ctx context.Context, chat, id string) error {
	mid, _ := strconv.ParseInt(id, 10, 64)
	err := t.call(ctx, "deleteMessage", map[string]any{"chat_id": chat, "message_id": mid}, nil)
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "message to delete not found") {
		return nil
	}
	return err
}

func (t *telegram) pin(ctx context.Context, chat, id string) error {
	mid, _ := strconv.ParseInt(id, 10, 64)
	return t.call(ctx, "pinChatMessage", map[string]any{"chat_id": chat, "message_id": mid, "disable_notification": true}, nil)
}

var htmlEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// telegramHTML is the post as Telegram shows it: bold title, text, link last.
func telegramHTML(title, body, link string) string {
	var b strings.Builder
	if title != "" {
		b.WriteString("<b>" + htmlEscaper.Replace(title) + "</b>\n\n")
	}
	b.WriteString(htmlEscaper.Replace(body))
	if link != "" {
		b.WriteString("\n\n" + htmlEscaper.Replace(link))
	}
	return b.String()
}

// telegramVisible is the length Telegram counts (UTF-16 units of the text without markup).
func telegramVisible(title, body, link string) int {
	n := utf16Len(body)
	if title != "" {
		n += utf16Len(title) + 2
	}
	if link != "" {
		n += utf16Len(link) + 2
	}
	return n
}

// ---------------------------------------------------------------- Discord

type discord struct {
	c    *caller
	base string
}

func dcReason(b []byte) (string, time.Duration) {
	var a struct {
		Message    string  `json:"message"`
		RetryAfter float64 `json:"retry_after"`
	}
	if json.Unmarshal(b, &a) != nil {
		return "", 0
	}
	return a.Message, time.Duration(a.RetryAfter * float64(time.Second))
}

func (d *discord) ready() error {
	if d.base == "" {
		return &callError{code: "not_configured", reason: EnvDiscordWebhook}
	}
	return nil
}

func (d *discord) send(ctx context.Context, payload any) (string, error) {
	if err := d.ready(); err != nil {
		return "", err
	}
	var m struct {
		ID string `json:"id"`
	}
	if err := d.c.do(ctx, http.MethodPost, d.base+"?wait=true", payload, &m, dcReason, true); err != nil {
		return "", err
	}
	if m.ID == "" {
		return "", &callError{code: "unreachable", reason: "no message id in the answer"}
	}
	return m.ID, nil
}

func (d *discord) edit(ctx context.Context, id string, payload any) error {
	if err := d.ready(); err != nil {
		return err
	}
	return d.c.do(ctx, http.MethodPatch, d.base+"/messages/"+url.PathEscape(id), payload, nil, dcReason, false)
}

func (d *discord) remove(ctx context.Context, id string) error {
	if err := d.ready(); err != nil {
		return err
	}
	err := d.c.do(ctx, http.MethodDelete, d.base+"/messages/"+url.PathEscape(id), nil, nil, dcReason, false)
	var ce *callError
	if errors.As(err, &ce) && ce.status == http.StatusNotFound {
		return nil // already gone
	}
	return err
}

// Discord's limits for an embed (characters; counted here in UTF-16 units
// like the other limits, which is never fewer).
const (
	maxDiscordTitle = 256
	maxDiscordDesc  = 4096
)

var errDiscordLong = &callError{code: "refused", reason: "Too long for Discord once its formatting characters are escaped (" +
	strconv.Itoa(maxDiscordDesc) + " at most). Shorten the text or leave Discord out."}

func discordDesc(body, link string) string {
	desc := discordEscape(body)
	if link != "" {
		desc += "\n\n" + link
	}
	return desc
}

// discordFits: the escaped post stays within Discord's embed limits.
// Escaping can double the text (each of \ * _ ~ ` | [ ] gets a backslash).
func discordFits(title, body, link string) bool {
	return utf16Len(discordDesc(body, link)) <= maxDiscordDesc && utf16Len(discordEscape(title)) <= maxDiscordTitle
}

// discordPayload is the post as one embed; nobody is pinged. A post too
// long for Discord after escaping is refused, never cut.
func discordPayload(title, body, link string) (map[string]any, error) {
	if !discordFits(title, body, link) {
		return nil, errDiscordLong
	}
	desc := discordDesc(body, link)
	embed := map[string]any{"description": desc, "color": 0xededed}
	if title != "" {
		embed["title"] = discordEscape(title)
		if link != "" {
			embed["url"] = link
		}
	}
	return map[string]any{
		"embeds":           []any{embed},
		"allowed_mentions": map[string]any{"parse": []string{}},
	}, nil
}

// discordEscape keeps plain text plain: markdown characters are escaped,
// words that are links stay as they are.
func discordEscape(s string) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		words := strings.Split(line, " ")
		for j, w := range words {
			if strings.HasPrefix(w, "https://") || strings.HasPrefix(w, "http://") {
				continue
			}
			words[j] = mdEscaper.Replace(w)
		}
		line = strings.Join(words, " ")
		if t := strings.TrimLeft(line, " "); strings.HasPrefix(t, "#") || strings.HasPrefix(t, ">") || strings.HasPrefix(t, "-") {
			line = strings.Replace(line, t[:1], `\`+t[:1], 1)
		}
		lines[i] = line
	}
	return strings.Join(lines, "\n")
}

var mdEscaper = strings.NewReplacer(`\`, `\\`, "*", `\*`, "_", `\_`, "~", `\~`, "`", "\\`", "|", `\|`, "[", `\[`, "]", `\]`)

func clipRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n]) + "…"
}
