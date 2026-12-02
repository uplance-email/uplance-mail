package news

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"uplancemail/internal/auth"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// The Telegram bot: updates arrive by webhook (POST /api/telegram/webhook,
// checked against a random secret_token kept in the setting
// news.telegram_secret), answers go back in the webhook response. Private
// chats get /start /help /status /news /subscribe /unsubscribe /stop; groups
// only /status and /news addressed to the bot (privacy mode stays on, so the
// bot never sees other messages). Per chat, at most botLimit commands are
// answered, counted in memory. Nothing of a message is stored or logged; a
// subscriber is a chat id and a language (news_tg_subscribers).

const (
	SettingSecret      = "news.telegram_secret"
	SettingBotUsername = "news.telegram_bot_username"
	SettingWebhookAt   = "news.telegram_webhook_at"
	secretHeader       = "X-Telegram-Bot-Api-Secret-Token"
)

var botLimit = auth.Limit{Max: 12, Window: time.Minute}

// fanDelay is the least time between two Bot API calls: 25 a second, under
// Telegram's broadcast limit of 30.
var fanDelay = 40 * time.Millisecond

type tgUpdate struct {
	Message *struct {
		Text string `json:"text"`
		Chat struct {
			ID   int64  `json:"id"`
			Type string `json:"type"`
		} `json:"chat"`
		From *struct {
			IsBot        bool   `json:"is_bot"`
			LanguageCode string `json:"language_code"`
		} `json:"from"`
	} `json:"message"`
}

// botState is shared by the webhook and the background senders.
type botState struct {
	wg sync.WaitGroup // fan-outs and owner DMs in flight

	ctx    context.Context // ends when the server stops
	cancel context.CancelFunc

	fanMu   sync.Mutex
	fanQ    []fanJob // posts waiting for the subscriber fan-out
	fanning bool     // the fan-out goroutine runs
}

func (s *service) secret(ctx context.Context, create bool) (string, error) {
	v, ok, err := s.a.Store.GetSetting(ctx, SettingSecret)
	if err != nil || ok || !create {
		return v, err
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	v = hex.EncodeToString(b)
	return v, s.a.Store.SetSetting(ctx, SettingSecret, v)
}

func (s *service) webhook(w http.ResponseWriter, r *http.Request) error {
	if s.cfg.botToken == "" {
		return httpapi.ErrNotFound
	}
	ctx := r.Context()
	want, err := s.secret(ctx, false)
	if err != nil {
		return err
	}
	got := sha256.Sum256([]byte(r.Header.Get(secretHeader)))
	exp := sha256.Sum256([]byte(want))
	if want == "" || subtle.ConstantTimeCompare(got[:], exp[:]) != 1 {
		return httpapi.ErrUnauthorized
	}
	var u tgUpdate
	if err := httpapi.Decode(w, r, &u); err != nil {
		return err
	}
	reply := s.answer(ctx, u)
	if reply == nil {
		w.WriteHeader(http.StatusOK)
		return nil
	}
	httpapi.JSON(w, http.StatusOK, reply)
	return nil
}

// answer returns the webhook reply (a sendMessage call) or nil.
func (s *service) answer(ctx context.Context, u tgUpdate) map[string]any {
	m := u.Message
	if m == nil || m.Chat.ID == 0 || (m.From != nil && m.From.IsBot) {
		return nil
	}
	private := m.Chat.Type == "private"
	if !private && m.Chat.Type != "group" && m.Chat.Type != "supergroup" {
		return nil
	}
	// Private chats follow the user's language; groups are public, so English.
	lang := "en"
	if private && (m.From == nil || m.From.LanguageCode == "" || strings.HasPrefix(strings.ToLower(m.From.LanguageCode), "de")) {
		lang = "de"
	}
	cmd, addressed := s.command(ctx, m.Text)
	if !private && (!addressed || (cmd != "status" && cmd != "news")) {
		return nil
	}
	chat := strconv.FormatInt(m.Chat.ID, 10)
	if _, ok := s.a.Auth.Take("tgbot:"+chat, botLimit); !ok {
		return nil
	}
	var text string
	switch cmd {
	case "start", "help":
		text = s.helpText(lang)
	case "status":
		text = s.statusText(ctx, lang)
	case "news":
		text = s.newsText(ctx, lang)
	case "subscribe":
		if !private {
			return nil
		}
		text = s.subscribe(ctx, m.Chat.ID, lang)
	case "unsubscribe", "stop":
		if !private {
			return nil
		}
		text = s.unsubscribe(ctx, m.Chat.ID, lang)
	default:
		text = tr(lang, "unknown")
	}
	s.log.Info("news: bot command", "command", cmdName(cmd), "private", private)
	return map[string]any{"method": "sendMessage", "chat_id": m.Chat.ID, "text": text, "parse_mode": "HTML", "disable_web_page_preview": true}
}

// command parses "/name@bot args"; addressed is true when the bot's name is given.
func (s *service) command(ctx context.Context, text string) (cmd string, addressed bool) {
	text = strings.TrimSpace(text)
	if !strings.HasPrefix(text, "/") {
		return "", false
	}
	word := strings.Fields(text)[0][1:]
	name, at, has := strings.Cut(word, "@")
	if has {
		user, _, _ := s.a.Store.GetSetting(ctx, SettingBotUsername)
		if user == "" || !strings.EqualFold(at, user) {
			return "", false
		}
		addressed = true
	}
	return strings.ToLower(name), addressed
}

func cmdName(c string) string {
	switch c {
	case "start", "help", "status", "news", "subscribe", "unsubscribe", "stop":
		return c
	}
	return "other"
}

var botTexts = map[string]map[string]string{
	"de": {
		"intro":        "Hallo! Ich bin der Bot von <b>Uplance Mail</b>.\n\n/status – Zustand der Dienste\n/news – die letzten Neuigkeiten\n/subscribe – Neuigkeiten und Störungen hier per Nachricht\n/unsubscribe – abbestellen",
		"helpLink":     "Hilfe: ",
		"groupLink":    "Gruppe: ",
		"unknown":      "Das verstehe ich nicht. Schreib /help für die Befehle.",
		"subscribed":   "Abonniert. Du bekommst Neuigkeiten und Störungsmeldungen hier.\n\nGespeichert wird nur diese Chat-ID und deine Sprache, sonst nichts. /unsubscribe oder /stop löscht beides.",
		"already":      "Du hast schon abonniert. /unsubscribe beendet es.",
		"unsubscribed": "Abbestellt. Deine Chat-ID ist gelöscht.",
		"notSub":       "Du hattest nichts abonniert.",
		"noNews":       "Noch keine Neuigkeiten.",
		"newsHead":     "<b>Neuigkeiten</b>",
		"statusHead":   "<b>Status</b>",
		"statusMore":   "Details: ",
		"error":        "Gerade klappt das nicht. Versuch es bitte gleich noch einmal.",
	},
	"en": {
		"intro":        "Hi! I'm the <b>Uplance Mail</b> bot.\n\n/status – state of the services\n/news – the latest news\n/subscribe – get news and incidents here\n/unsubscribe – stop them",
		"helpLink":     "Help: ",
		"groupLink":    "Group: ",
		"unknown":      "I don't understand that. Send /help for the commands.",
		"subscribed":   "Subscribed. You'll get news and incident notices here.\n\nOnly this chat id and your language are stored, nothing else. /unsubscribe or /stop deletes both.",
		"already":      "You're already subscribed. /unsubscribe ends it.",
		"unsubscribed": "Unsubscribed. Your chat id is deleted.",
		"notSub":       "You weren't subscribed.",
		"noNews":       "No news yet.",
		"newsHead":     "<b>News</b>",
		"statusHead":   "<b>Status</b>",
		"statusMore":   "Details: ",
		"error":        "That didn't work just now. Please try again in a moment.",
	},
}

func tr(lang, key string) string { return botTexts[lang][key] }

func (s *service) helpText(lang string) string {
	var b strings.Builder
	b.WriteString(tr(lang, "intro"))
	if s.a.Cfg.PublicURL != "" {
		b.WriteString("\n\n" + tr(lang, "helpLink") + htmlEscaper.Replace(s.adminURL("/help")))
	}
	if strings.HasPrefix(s.cfg.tgChat, "@") {
		b.WriteString("\n" + tr(lang, "groupLink") + "https://t.me/" + s.cfg.tgChat[1:])
	}
	return b.String()
}

func (s *service) newsText(ctx context.Context, lang string) string {
	ps, err := s.listPosts(ctx, ` WHERE deleted_at IS NULL AND draft = 0 AND id IN (SELECT post_id FROM news_deliveries WHERE status = 'sent')`, nil, 3)
	if err != nil {
		return tr(lang, "error")
	}
	if len(ps) == 0 {
		return tr(lang, "noNews")
	}
	var b strings.Builder
	b.WriteString(tr(lang, "newsHead"))
	for _, p := range ps {
		head := p.Title
		if head == "" {
			head = clipRunes(strings.SplitN(p.Body, "\n", 2)[0], 80)
		}
		b.WriteString("\n\n" + p.Created.Format("02.01.2006") + " · <b>" + htmlEscaper.Replace(head) + "</b>\n")
		b.WriteString(htmlEscaper.Replace(clipRunes(p.Body, 300)))
		if p.Link != "" {
			b.WriteString("\n" + htmlEscaper.Replace(p.Link))
		}
	}
	return b.String()
}

func (s *service) subscribe(ctx context.Context, chat int64, lang string) string {
	var added bool
	err := s.a.Store.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO news_tg_subscribers (chat_id, lang, created_at) VALUES (?, ?, ?)
			ON CONFLICT (chat_id) DO NOTHING`, chat, lang, tx.Now())
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		added = n > 0
		return nil
	})
	switch {
	case err != nil:
		return tr(lang, "error")
	case !added:
		return tr(lang, "already")
	}
	return tr(lang, "subscribed")
}

func (s *service) unsubscribe(ctx context.Context, chat int64, lang string) string {
	n, err := s.dropSubscriber(ctx, chat)
	switch {
	case err != nil:
		return tr(lang, "error")
	case n == 0:
		return tr(lang, "notSub")
	}
	return tr(lang, "unsubscribed")
}

func (s *service) dropSubscriber(ctx context.Context, chat int64) (int64, error) {
	var n int64
	err := s.a.Store.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM news_tg_subscribers WHERE chat_id = ?`, chat)
		if err == nil {
			n, _ = res.RowsAffected()
		}
		return err
	})
	return n, err
}

// fanOut queues a published post for the subscribers. One fan-out runs at a
// time, in order, through the paced Telegram client (telegram.pace); every
// subscriber is tried, however long that takes. A chat that blocked the bot
// (403) or no longer exists (400 chat not found) is removed. Only a server
// shutdown cuts a fan-out short, and the log says how many were skipped.
// The DMs are not edited or deleted later (their ids are not kept): the
// admin page says so.
func (e *extras) fanOut(ctx context.Context, p *post) {
	s := e.s
	if s == nil || s.cfg.botToken == "" || p.Draft || p.Deleted != nil {
		return
	}
	sent := false
	for _, d := range p.Deliveries {
		sent = sent || d.Status == stSent
	}
	if !sent {
		return
	}
	b := &s.bot
	b.fanMu.Lock()
	defer b.fanMu.Unlock()
	b.fanQ = append(b.fanQ, fanJob{post: p.ID})
	if b.fanning {
		return
	}
	b.fanning = true
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		for {
			b.fanMu.Lock()
			if len(b.fanQ) == 0 || b.ctx.Err() != nil {
				if n := len(b.fanQ); n > 0 {
					s.log.Warn("news: subscriber fan-outs not sent (shutdown)", "posts", n)
				}
				b.fanQ, b.fanning = nil, false
				b.fanMu.Unlock()
				return
			}
			job := b.fanQ[0]
			b.fanQ = b.fanQ[1:]
			b.fanMu.Unlock()
			// The post as it is now: deleted meanwhile, it is not sent;
			// edited, the subscribers get the current text.
			if !s.loadFanJob(b.ctx, &job) {
				continue
			}
			s.sendSubscribers(b.ctx, job)
		}
	}()
}

type fanJob struct {
	post    int64
	text    string // filled from the post when its turn comes (loadFanJob)
	preview bool
}

// loadFanJob fills job from its post as it is now; false when the post is
// gone or deleted (the fan-out is cancelled).
func (s *service) loadFanJob(ctx context.Context, job *fanJob) bool {
	p, err := s.getPost(ctx, job.post)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.log.Warn("news: subscriber fan-out: post", "post", job.post, "err", err)
		}
		return false
	}
	if p.Deleted != nil || p.Draft {
		s.log.Info("news: subscriber fan-out cancelled: post deleted", "post", job.post)
		return false
	}
	job.text, job.preview = telegramHTML(p.Title, p.Body, p.Link), p.LinkPreview
	return true
}

// gone: Telegram says the chat cannot get messages from the bot any more.
func gone(err error) bool {
	var ce *callError
	if !errors.As(err, &ce) {
		return false
	}
	return ce.status == http.StatusForbidden ||
		(ce.status == http.StatusBadRequest && strings.Contains(strings.ToLower(ce.reason), "chat not found"))
}

func (s *service) sendSubscribers(ctx context.Context, job fanJob) {
	rows, err := s.a.Store.Reader().QueryContext(ctx, `SELECT chat_id FROM news_tg_subscribers ORDER BY chat_id`)
	if err != nil {
		s.log.Warn("news: subscribers", "err", err)
		return
	}
	var chats []int64
	for rows.Next() {
		var c int64
		if rows.Scan(&c) == nil {
			chats = append(chats, c)
		}
	}
	rows.Close()
	removed, failed, skipped := 0, 0, 0
	for i, c := range chats {
		if ctx.Err() != nil {
			skipped = len(chats) - i
			break
		}
		_, err := s.tg.sendText(ctx, strconv.FormatInt(c, 10), job.text, job.preview)
		switch {
		case gone(err):
			if _, err := s.dropSubscriber(context.WithoutCancel(ctx), c); err == nil {
				removed++
			}
		case err != nil && ctx.Err() != nil:
			skipped = len(chats) - i
		case err != nil:
			failed++
		}
		if skipped > 0 {
			break
		}
	}
	if skipped > 0 {
		s.log.Warn("news: sent to subscribers, cut short by shutdown", "post", job.post, "chats", len(chats), "removed", removed, "failed", failed, "skipped", skipped)
		return
	}
	s.log.Info("news: sent to subscribers", "post", job.post, "chats", len(chats), "removed", removed, "failed", failed)
}

// notifyOwner sends a DM to UPLANCEMAIL_TELEGRAM_ADMIN_CHAT in the background.
func (s *service) notifyOwner(text string) {
	if s.cfg.adminChat == "" || s.cfg.botToken == "" {
		return
	}
	s.background(func(ctx context.Context) {
		if _, err := s.tg.sendText(ctx, s.cfg.adminChat, htmlEscaper.Replace(text), false); err != nil {
			_, reason := errCode(err)
			s.log.Warn("news: owner notice failed", "reason", s.cfg.redact(reason))
		}
	})
}

func (s *service) background(f func(ctx context.Context)) {
	s.bot.wg.Add(1)
	go func() {
		defer s.bot.wg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		f(ctx)
	}()
}

// ---------------------------------------------------------------- registration

var botCommands = map[string][]map[string]string{
	"de": {
		{"command": "status", "description": "Zustand der Dienste"},
		{"command": "news", "description": "Die letzten Neuigkeiten"},
		{"command": "subscribe", "description": "Neuigkeiten per Nachricht"},
		{"command": "unsubscribe", "description": "Abbestellen"},
		{"command": "help", "description": "Hilfe"},
	},
	"en": {
		{"command": "status", "description": "State of the services"},
		{"command": "news", "description": "The latest news"},
		{"command": "subscribe", "description": "Get news by message"},
		{"command": "unsubscribe", "description": "Stop them"},
		{"command": "help", "description": "Help"},
	},
}

var errNoPublicHTTPS = httpapi.Conflict("public_url_https", "The bot webhook needs an https public URL")

// registerWebhook points the bot at our webhook and sets its commands.
func (s *service) registerWebhook(ctx context.Context) error {
	if s.cfg.botToken == "" {
		return httpapi.Conflict("not_configured", "No bot token ("+EnvBotToken+")")
	}
	if !strings.HasPrefix(s.a.Cfg.PublicURL, "https://") {
		return errNoPublicHTTPS
	}
	secret, err := s.secret(ctx, true)
	if err != nil {
		return err
	}
	var me struct {
		Username string `json:"username"`
	}
	if err := s.tg.call(ctx, "getMe", map[string]any{}, &me); err != nil {
		return err
	}
	if me.Username != "" {
		if err := s.a.Store.SetSetting(ctx, SettingBotUsername, me.Username); err != nil {
			return err
		}
	}
	if err := s.tg.call(ctx, "setWebhook", map[string]any{
		"url": s.adminURL("/api/telegram/webhook"), "secret_token": secret, "allowed_updates": []string{"message"},
	}, nil); err != nil {
		return err
	}
	if err := s.tg.call(ctx, "setMyCommands", map[string]any{"commands": botCommands["en"]}, nil); err != nil {
		return err
	}
	if err := s.tg.call(ctx, "setMyCommands", map[string]any{"commands": botCommands["de"], "language_code": "de"}, nil); err != nil {
		return err
	}
	return s.a.Store.SetSetting(ctx, SettingWebhookAt, s.now().UTC().Format(time.RFC3339))
}

func (s *service) postWebhook(w http.ResponseWriter, r *http.Request) error {
	err := s.registerWebhook(r.Context())
	var ce *callError
	if errors.As(err, &ce) {
		return httpapi.Conflict("telegram_"+ce.code, s.cfg.redact(ce.reason))
	}
	if err != nil {
		return err
	}
	e := store.AuditEntry{Actor: "web", Action: "news.telegram_webhook", Target: "telegram", UserID: userID(r)}
	if err := s.a.Store.Audit(r.Context(), e); err != nil {
		s.log.Warn("news: audit", "err", err)
	}
	return s.getBot(w, r)
}

// BotDTO tells the admin page about the bot.
type BotDTO struct {
	Configured  bool    `json:"configured"`
	Username    string  `json:"username"`
	WebhookAt   *string `json:"webhookAt"`
	PublicHTTPS bool    `json:"publicHttps"`
	AdminChat   bool    `json:"adminChat"`
	Subscribers int     `json:"subscribers"`
}

func (s *service) botDTO(ctx context.Context) BotDTO {
	d := BotDTO{Configured: s.cfg.botToken != "", PublicHTTPS: strings.HasPrefix(s.a.Cfg.PublicURL, "https://"), AdminChat: s.cfg.adminChat != ""}
	d.Username, _, _ = s.a.Store.GetSetting(ctx, SettingBotUsername)
	if at, ok, _ := s.a.Store.GetSetting(ctx, SettingWebhookAt); ok {
		d.WebhookAt = &at
	}
	_ = s.a.Store.Reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM news_tg_subscribers`).Scan(&d.Subscribers)
	return d
}

func (s *service) getBot(w http.ResponseWriter, r *http.Request) error {
	httpapi.JSON(w, http.StatusOK, s.botDTO(r.Context()))
	return nil
}
