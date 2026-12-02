// Package news publishes announcements of the team to the Telegram group,
// a Discord channel (webhook) and the homepage, and keeps their history.
// Owner: the news feature, together with web/src/features/admin/news and
// the "Neuigkeiten" section of web/src/features/home.
//
// Routes:
//
//	GET    /api/admin/news                  admin: channels (ready | missing | invalid, env names) and limits
//	GET    /api/admin/news/posts            admin: Page[PostDTO], newest first (?cursor=, ?limit=)
//	POST   /api/admin/news/posts            admin: Input → PostDTO (published, or saved as a draft)
//	PUT    /api/admin/news/posts/{id}       admin: Input → PostDTO; edits every channel it went to
//	POST   /api/admin/news/posts/{id}/publish  admin: a draft: Input (with channels) → PostDTO
//	POST   /api/admin/news/posts/{id}/retry admin: redo what failed → PostDTO
//	DELETE /api/admin/news/posts/{id}       admin: deletes it everywhere → PostDTO
//	GET    /api/public/news                 public: the latest homepage posts (cached, ETag, rate-limited)
//	GET    /news.atom                       public: Atom feed of the homepage posts (cached, rate-limited)
//
// Every admin action is audited (news.publish, news.draft, news.edit,
// news.retry, news.delete) with the per-channel outcome, never a secret.
// Channel calls are synchronous: the answer reports sent / failed per
// channel. Env: UPLANCEMAIL_TELEGRAM_BOT_TOKEN (falls back to
// UPLANCEMAIL_SUPPORT_TELEGRAM_BOT_TOKEN), UPLANCEMAIL_NEWS_TELEGRAM_CHAT,
// UPLANCEMAIL_NEWS_DISCORD_WEBHOOK (see channels.go).
package news

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/auth"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// PublicCount is how many posts the homepage gets; FeedCount the Atom feed.
const (
	PublicCount = 5
	FeedCount   = 20
	CacheTTL    = 5 * time.Minute
)

var publicLimit = auth.Limit{Max: 60, Window: time.Minute}

// testLog, when set (export_test.go), receives the module's log.
var testLog slog.Handler

func init() {
	app.Register(app.Module{
		Name:       "news",
		Migrations: app.SubFS(migrationsFS, "migrations"),
		Init: func(a *app.App) error {
			s := newService(a)
			s.routes()
			return nil
		},
		Start: func(ctx context.Context, a *app.App) error {
			if cur != nil {
				return cur.start(ctx)
			}
			return nil
		},
		Stop: func(ctx context.Context) error {
			if cur != nil {
				cur.stop()
			}
			return nil
		},
	})
}

// cur is the running service (one per process; tests start one at a time).
var cur *service

type service struct {
	a   *app.App
	cfg *config
	tg  *telegram
	dc  *discord
	log *slog.Logger
	now func() time.Time

	mu sync.Mutex // one channel operation at a time

	cacheMu sync.Mutex
	cache   map[string]cached

	ext extras // bot, status, release notes (bot.go, status.go, release.go)
	bot botState
	st  extrasStatus
	up  uptimeState // external uptime (uptime.go)
}

type cached struct {
	body    []byte
	etag    string
	expires time.Time
}

func newService(a *app.App) *service {
	log := a.Log
	if testLog != nil {
		log = slog.New(testLog)
	}
	cfg := readConfig(a.Cfg.Getenv)
	c := newCaller(cfg)
	s := &service{a: a, cfg: cfg, tg: &telegram{c: c, token: cfg.botToken}, dc: &discord{c: c, base: cfg.discordBase},
		log: log, now: time.Now, cache: map[string]cached{}}
	cur = s
	return s
}

func (s *service) routes() {
	api := s.a.API
	api.Admin("GET /api/admin/news", s.getInfo)
	api.Admin("GET /api/admin/news/posts", s.list)
	api.Admin("POST /api/admin/news/posts", s.create)
	api.Admin("PUT /api/admin/news/posts/{id}", s.update)
	api.Admin("POST /api/admin/news/posts/{id}/publish", s.publishDraft)
	api.Admin("POST /api/admin/news/posts/{id}/retry", s.retry)
	api.Admin("DELETE /api/admin/news/posts/{id}", s.remove)
	api.Public("GET /api/public/news", s.getPublic)
	api.Public("GET /news.atom", s.getAtom)
	s.extraRoutes()
}

// ChannelDTO tells the admin page whether a channel can be used.
type ChannelDTO struct {
	ID      string   `json:"id"`
	State   string   `json:"state"` // ready | missing | invalid
	Env     []string `json:"env"`
	Target  string   `json:"target,omitempty"` // the Telegram group (not secret)
	PinNote bool     `json:"pinNote,omitempty"`
}

type infoDTO struct {
	Channels []ChannelDTO   `json:"channels"`
	Limits   map[string]int `json:"limits"`
}

func (s *service) getInfo(w http.ResponseWriter, r *http.Request) error {
	d := infoDTO{Limits: map[string]int{"title": MaxTitle, "body": MaxBody, "link": MaxLink, "telegram": MaxTelegram}}
	for _, ch := range allChannels {
		c := ChannelDTO{ID: ch, State: s.cfg.state(ch), Env: envOf(ch)}
		if ch == ChanTelegram && c.State == "ready" {
			c.Target = s.cfg.tgChat
		}
		d.Channels = append(d.Channels, c)
	}
	httpapi.JSON(w, http.StatusOK, d)
	return nil
}

func (s *service) list(w http.ResponseWriter, r *http.Request) error {
	limit, cursor, err := httpapi.PageParams(r, 20, 100)
	if err != nil {
		return err
	}
	where, args := "", []any{}
	if cursor != "" {
		n, err := strconv.ParseInt(cursor, 10, 64)
		if err != nil || n <= 0 {
			return httpapi.ErrInvalidCursor
		}
		where, args = " WHERE id < ?", []any{n}
	}
	ps, err := s.listPosts(r.Context(), where, args, limit+1)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, httpapi.NewPage(ps, limit, toDTO, func(p *post) string { return strconv.FormatInt(p.ID, 10) }))
	return nil
}

func (s *service) create(w http.ResponseWriter, r *http.Request) error {
	var in Input
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if f := in.normalize(true, s.cfg); f != nil {
		return httpapi.Invalid(f)
	}
	ctx := r.Context()
	var channels []string
	if !in.Draft {
		channels = selected(in.Channels)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	id, err := s.insertPost(ctx, in, userID(r), channels)
	if err != nil {
		return err
	}
	p, err := s.getPost(ctx, id)
	if err != nil {
		return err
	}
	action := "news.draft"
	if !in.Draft {
		action = "news.publish"
		s.reconcile(ctx, p, opPublish)
		if err := s.saveDeliveries(ctx, p); err != nil {
			return err
		}
		s.invalidate()
		s.ext.fanOut(ctx, p)
	}
	s.audit(r, action, p)
	httpapi.JSON(w, http.StatusCreated, toDTO(p))
	return nil
}

func (s *service) update(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var in Input
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if f := in.normalize(false, s.cfg); f != nil {
		return httpapi.Invalid(f)
	}
	ctx := r.Context()
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.getPost(ctx, id)
	if err != nil {
		return err
	}
	if p.Deleted != nil {
		return httpapi.Conflict("deleted", "The post was deleted")
	}
	if d := p.Deliveries[ChanDiscord]; d != nil && d.Status != stDeleted && !discordFits(in.Title, in.Body, in.Link) {
		return httpapi.Invalid(map[string]string{"body": errDiscordLong.reason})
	}
	preview := p.LinkPreview
	if in.LinkPreview != nil {
		preview = *in.LinkPreview
	}
	pin := p.Pin
	if p.Draft {
		pin = in.Pin
	}
	err = s.a.Store.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE news_posts SET title = ?, body = ?, link = ?, link_preview = ?, pin = ?, version = version + 1, updated_at = ?
			WHERE id = ?`, in.Title, in.Body, in.Link, preview, pin, tx.Now(), id)
		return err
	})
	if err != nil {
		return err
	}
	if p, err = s.getPost(ctx, id); err != nil {
		return err
	}
	s.reconcile(ctx, p, opEdit)
	if err := s.saveDeliveries(ctx, p); err != nil {
		return err
	}
	s.invalidate()
	s.audit(r, "news.edit", p)
	httpapi.JSON(w, http.StatusOK, toDTO(p))
	return nil
}

// publishDraft sends a draft (release notes) to the chosen channels.
func (s *service) publishDraft(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var in Input
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	in.Draft = false
	if f := in.normalize(true, s.cfg); f != nil {
		return httpapi.Invalid(f)
	}
	ctx := r.Context()
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.getPost(ctx, id)
	if err != nil {
		return err
	}
	if !p.Draft || p.Deleted != nil {
		return httpapi.Conflict("not_draft", "The post is not a draft")
	}
	preview := in.LinkPreview == nil || *in.LinkPreview
	err = s.a.Store.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE news_posts SET title = ?, body = ?, link = ?, link_preview = ?, pin = ?, draft = 0,
			created_at = ?, updated_at = ? WHERE id = ?`, in.Title, in.Body, in.Link, preview, in.Pin, tx.Now(), tx.Now(), id)
		if err != nil {
			return err
		}
		return insertDeliveries(ctx, tx, id, selected(in.Channels))
	})
	if err != nil {
		return err
	}
	if p, err = s.getPost(ctx, id); err != nil {
		return err
	}
	s.reconcile(ctx, p, opPublish)
	if err := s.saveDeliveries(ctx, p); err != nil {
		return err
	}
	s.invalidate()
	s.ext.fanOut(ctx, p)
	s.audit(r, "news.publish", p)
	httpapi.JSON(w, http.StatusOK, toDTO(p))
	return nil
}

func (s *service) retry(w http.ResponseWriter, r *http.Request) error {
	return s.act(w, r, "news.retry", func(ctx context.Context, p *post) error {
		if p.Draft {
			return httpapi.Conflict("draft", "Drafts are published, not retried")
		}
		s.reconcile(ctx, p, opRetry)
		return nil
	})
}

func (s *service) remove(w http.ResponseWriter, r *http.Request) error {
	return s.act(w, r, "news.delete", func(ctx context.Context, p *post) error {
		if p.Deleted == nil {
			now := s.now().UTC()
			err := s.a.Store.Write(ctx, func(tx *store.Tx) error {
				_, err := tx.ExecContext(ctx, `UPDATE news_posts SET deleted_at = ? WHERE id = ?`, now.UnixMilli(), p.ID)
				return err
			})
			if err != nil {
				return err
			}
			p.Deleted = &now
		}
		s.reconcile(ctx, p, opDelete)
		return nil
	})
}

// act loads a post, runs f under the lock, saves the deliveries, audits and answers.
func (s *service) act(w http.ResponseWriter, r *http.Request, action string, f func(context.Context, *post) error) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	s.mu.Lock()
	defer s.mu.Unlock()
	p, err := s.getPost(ctx, id)
	if err != nil {
		return err
	}
	if err := f(ctx, p); err != nil {
		return err
	}
	if err := s.saveDeliveries(ctx, p); err != nil {
		return err
	}
	s.invalidate()
	s.audit(r, action, p)
	httpapi.JSON(w, http.StatusOK, toDTO(p))
	return nil
}

func userID(r *http.Request) int64 {
	if u := httpapi.UserFrom(r.Context()); u != nil {
		return u.ID
	}
	return 0
}

// audit records the action with the outcome per channel (no text, no secret).
func (s *service) audit(r *http.Request, action string, p *post) {
	e := store.AuditEntry{Actor: "web", Action: action, Target: "news:" + strconv.FormatInt(p.ID, 10), UserID: userID(r),
		Detail: map[string]any{"channels": statuses(p)}}
	if err := s.a.Store.Audit(r.Context(), e); err != nil {
		s.log.Warn("news: audit", "err", err)
	}
}

// ---------------------------------------------------------------- public

// PublicPost is a homepage post.
type PublicPost struct {
	ID          int64     `json:"id"`
	Title       string    `json:"title"`
	Body        string    `json:"body"`
	Link        string    `json:"link"`
	PublishedAt time.Time `json:"publishedAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

// homePosts are the live posts on the homepage, newest first.
func (s *service) homePosts(ctx context.Context, n int) ([]PublicPost, error) {
	ps, err := s.listPosts(ctx, ` WHERE deleted_at IS NULL AND draft = 0 AND id IN
		(SELECT post_id FROM news_deliveries WHERE channel = 'home' AND status = 'sent')`, nil, n)
	if err != nil {
		return nil, err
	}
	out := make([]PublicPost, 0, len(ps))
	for _, p := range ps {
		out = append(out, PublicPost{ID: p.ID, Title: p.Title, Body: p.Body, Link: p.Link, PublishedAt: p.Created, UpdatedAt: p.Updated})
	}
	return out, nil
}

func (s *service) getPublic(w http.ResponseWriter, r *http.Request) error {
	return s.serveCached(w, r, "news", "application/json; charset=utf-8", func(ctx context.Context) ([]byte, error) {
		ps, err := s.homePosts(ctx, PublicCount)
		if err != nil {
			return nil, err
		}
		return json.Marshal(map[string]any{"posts": ps})
	})
}

// serveCached answers a public GET from memory (recomputed when stale or
// after a change), with an ETag and the shared per-client limit.
func (s *service) serveCached(w http.ResponseWriter, r *http.Request, key, ctype string, build func(context.Context) ([]byte, error)) error {
	if _, ok := s.a.Auth.Take("publicnews:"+auth.ClientKey(s.a.API.ClientIP(r)), publicLimit); !ok {
		return &auth.RateLimitedError{RetryAfter: publicLimit.Window}
	}
	now := s.now()
	s.cacheMu.Lock()
	c, ok := s.cache[key]
	if !ok || !now.Before(c.expires) {
		b, err := build(r.Context())
		if err != nil {
			s.cacheMu.Unlock()
			return err
		}
		sum := sha256.Sum256(b)
		c = cached{body: b, etag: `"` + hex.EncodeToString(sum[:12]) + `"`, expires: now.Add(CacheTTL)}
		s.cache[key] = c
	}
	s.cacheMu.Unlock()
	h := w.Header()
	h.Set("Cache-Control", "no-cache")
	h.Set("ETag", c.etag)
	if r.Header.Get("If-None-Match") == c.etag {
		w.WriteHeader(http.StatusNotModified)
		return nil
	}
	h.Set("Content-Type", ctype)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(c.body)
	return nil
}

// dropCached forgets one cached public answer.
func (s *service) dropCached(key string) {
	s.cacheMu.Lock()
	delete(s.cache, key)
	s.cacheMu.Unlock()
}

func (s *service) invalidate() {
	s.cacheMu.Lock()
	clear(s.cache)
	s.cacheMu.Unlock()
}
