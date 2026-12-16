// Package notices tells account holders about decisions that concern them:
// statements of reasons (DSA Art. 17: sending suspended, an alias blocked,
// a held message rejected, the account suspended, a takedown after a
// report, a forward removed), information with steps to fix it (a domain
// on a blocklist, many bounces, a DKIM key due, contacts over their limit,
// a domain released, a restriction lifted; info.go) and the notice that an
// outgoing message is held, with the sender's choice to allow a review of
// its content or withdraw it (docs/TEAM.md "Held mail"). Owner: the notices
// feature, together with web/src/features/notices.
//
// Writers call Add inside their own transaction, so a notice exists exactly
// when the decision does. The text is rendered then, in the account's
// language (web.language "en", else German), and kept as it was sent; it
// never names message content (no subject, no text, no file name). The
// worker copies every new notice into the mailbox as a plain-text system
// message (KindSystem, null sender, Reply-To the support address so that a
// reply is an appeal ticket) to the account's address, to the alias it is
// about (MailTo: the queue never pairs an alias with its account), and for
// a suspended account also to its confirmed recovery address. A local copy
// is sealed on delivery like any mail.
//
// Routes:
//
//	GET  /api/notices               user: {items: [...newest first, at most 100], unread}
//	POST /api/notices/{id}/read     user: mark one read
//	POST /api/notices/read-all      user: mark all read
//	POST /api/admin/notices/takedown  moderate: tell an account about a takedown (takedown.go)
//
// Table notices_items (migrations/0001); rows older than Retention go.
// Environment: UPLANCEMAIL_NOTICES_INTERVAL (worker pause, default 15s).
package notices

import (
	"bytes"
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"net/http"
	"strings"
	"sync"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/keyring"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Retention is how long a notice is kept (a statement is proof for both
// sides; a year covers the usual complaint and court deadlines).
const Retention = 400 * 24 * time.Hour

// maxTries is how often the worker tries to queue a mailbox copy.
const maxTries = 5

func init() {
	s := &service{}
	app.Register(app.Module{
		Name:       "notices",
		Migrations: app.SubFS(migrationsFS, "migrations"),
		Init: func(a *app.App) error {
			s.a, s.st, s.log = a, a.Store, a.Log.With("module", "notices")
			s.interval = 15 * time.Second
			if v := strings.TrimSpace(a.Cfg.Getenv("UPLANCEMAIL_NOTICES_INTERVAL")); v != "" {
				d, err := time.ParseDuration(v)
				if err != nil || d <= 0 {
					return fmt.Errorf("notices: bad UPLANCEMAIL_NOTICES_INTERVAL %q", v)
				}
				s.interval = d
			}
			s.wake = make(chan struct{}, 1)
			a.API.User("GET /api/notices", s.list)
			a.API.User("POST /api/notices/{id}/read", s.read)
			a.API.User("POST /api/notices/read-all", s.readAll)
			a.API.Staff(store.PermModerate, "POST /api/admin/notices/takedown", s.takedown)
			return nil
		},
		Start: func(ctx context.Context, a *app.App) error {
			sub := a.Bus.SubscribeAll(64)
			a.Go("notices-wake", func() error {
				defer sub.Close()
				for {
					select {
					case <-ctx.Done():
						return nil
					case ev, ok := <-sub.C:
						if !ok {
							return nil
						}
						if ev.Type == EventAdded {
							s.Wake()
						}
					}
				}
			})
			a.Go("notices", func() error { s.run(ctx); return nil })
			return nil
		},
	})
}

type service struct {
	a        *app.App
	st       *store.Store
	log      *slog.Logger
	interval time.Duration
	wake     chan struct{}
	mu       sync.Mutex // one flush at a time
}

// Wake makes the worker look for new notices now.
func (s *service) Wake() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *service) run(ctx context.Context) {
	t := time.NewTicker(s.interval)
	defer t.Stop()
	prune := time.Now()
	for {
		s.flush(ctx)
		if time.Since(prune) > 6*time.Hour {
			prune = time.Now()
			if err := s.st.Write(ctx, func(tx *store.Tx) error {
				_, err := tx.ExecContext(ctx, `DELETE FROM notices_items WHERE created_at < ?`, time.Now().Add(-Retention).UnixMilli())
				return err
			}); err != nil && ctx.Err() == nil {
				s.log.Warn("pruning notices failed", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.wake:
		}
	}
}

// base is the public origin the links of a notice use.
func (s *service) base() string { return strings.TrimRight(s.a.Cfg.PublicURL, "/") }

func (s *service) fill(text string) string { return strings.ReplaceAll(text, "{base}", s.base()) }

type pending struct {
	id, userID        int64
	title, body, to   string
	recovery          bool
	email, recoveryTo string
	tries             int
}

// flush queues the mailbox copies of new notices.
func (s *service) flush(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT n.id, n.user_id, n.title, n.body, n.mail_to, n.mail_recovery, n.mail_tries,
		u.email, COALESCE(u.recovery_email, '') FROM notices_items n JOIN users u ON u.id = n.user_id
		WHERE n.mail_state = 'pending' ORDER BY n.id LIMIT 50`)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("notice query failed", "err", err)
		}
		return
	}
	var list []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.id, &p.userID, &p.title, &p.body, &p.to, &p.recovery, &p.tries, &p.email, &p.recoveryTo); err == nil {
			list = append(list, p)
		}
	}
	rows.Close()
	for _, p := range list {
		if ctx.Err() != nil {
			return
		}
		state := "sent"
		if err := s.mailCopy(ctx, p); err != nil {
			s.log.Warn("notice mail not queued", "notice", p.id, "err", err)
			if state = "pending"; p.tries+1 >= maxTries {
				state = "failed"
			}
		}
		if err := s.st.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE notices_items SET mail_state = ?, mail_tries = mail_tries + 1 WHERE id = ?`, state, p.id)
			return err
		}); err != nil && ctx.Err() == nil {
			s.log.Warn("notice state not saved", "notice", p.id, "err", err)
		}
	}
}

// mailCopy queues one notice: to the alias or the account's address, and
// (MailRecovery) to the confirmed recovery address.
func (s *service) mailCopy(ctx context.Context, p pending) error {
	to := p.email
	if p.to != "" {
		to = p.to
	}
	if err := s.submit(ctx, p.userID, "", to, p); err != nil {
		return err
	}
	if p.recovery && p.recoveryTo != "" && !strings.EqualFold(p.recoveryTo, p.email) {
		// An outside address: our noreply sender, so SPF and DKIM pass.
		if err := s.submit(ctx, 0, "noreply@"+s.senderDomain(ctx), p.recoveryTo, p); err != nil {
			s.log.Warn("notice copy to the recovery address not queued", "notice", p.id, "err", err)
		}
	}
	return nil
}

func (s *service) submit(ctx context.Context, uid int64, mailFrom, to string, p pending) error {
	raw := s.message(ctx, to, s.fill(p.title), s.fill(p.body))
	msg, err := s.st.PrepareMessage(ctx, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	defer msg.Close()
	_, err = s.a.Outbound.Submit(ctx, submit.Submission{Kind: submit.KindSystem, UserID: uid, MailFrom: mailFrom,
		Rcpts: []string{to}, Message: msg, Source: "notice"})
	return err
}

// senderDomain is the platform domain of the web app's host (uplance.email),
// else the first verified platform domain, else the host name
// (store.SystemSenderDomain).
func (s *service) senderDomain(ctx context.Context) string {
	if name := s.st.SystemSenderDomain(ctx, s.a.Cfg.PublicURLHost()); name != "" {
		return name
	}
	if h := strings.TrimSuffix(s.a.Cfg.Hostname, "."); h != "" {
		return h
	}
	return "localhost"
}

// replyTo is the first support address on a verified local domain (the
// support desk's own rule, internal/support), "" when there is none.
func (s *service) replyTo(ctx context.Context) string {
	list := keyring.SupportDefaultAddresses
	if v, ok, err := s.st.GetSetting(ctx, keyring.SupportAddressesSetting); err == nil && ok {
		var addrs []string
		if json.Unmarshal([]byte(v), &addrs) == nil {
			list = addrs
		}
	}
	for _, a := range list {
		_, domain, err := store.SplitAddress(a)
		if err != nil {
			continue
		}
		if d, err := s.st.DomainByName(ctx, domain); err == nil && d.Verified() {
			return strings.ToLower(a)
		}
	}
	return ""
}

func (s *service) message(ctx context.Context, to, subject, body string) []byte {
	dom := s.senderDomain(ctx)
	var rnd [12]byte
	_, _ = rand.Read(rnd[:])
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s <noreply@%s>\r\n", mime.QEncoding.Encode("utf-8", "Uplance Mail"), dom)
	fmt.Fprintf(&b, "To: <%s>\r\n", to)
	if rt := s.replyTo(ctx); rt != "" {
		fmt.Fprintf(&b, "Reply-To: <%s>\r\n", rt)
	}
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", subject))
	fmt.Fprintf(&b, "Date: %s\r\n", time.Now().UTC().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <notice.%s@%s>\r\n", hex.EncodeToString(rnd[:]), dom)
	b.WriteString("Auto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	qp := quotedprintable.NewWriter(&b)
	_, _ = qp.Write([]byte(strings.ReplaceAll(body, "\n", "\r\n")))
	_ = qp.Close()
	return b.Bytes()
}

// ---------------------------------------------------------------- API

// NoticeDTO is one notice in the app (web: features/notices/types.ts).
type NoticeDTO struct {
	ID        int64  `json:"id"`
	Kind      string `json:"kind"`
	Ref       string `json:"ref"`
	Number    string `json:"number"` // the reference for an appeal, M-<id>
	Title     string `json:"title"`
	Body      string `json:"body"`
	CreatedAt string `json:"createdAt"`
	Read      bool   `json:"read"`
	// Appealable: the notice states a decision of ours that can be
	// contested (the app shows "Appeal"); false for information.
	Appealable bool `json:"appealable"`
}

// GET /api/notices
func (s *service) list(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT id, kind, ref, title, body, created_at, read_at FROM notices_items
		WHERE user_id = ? ORDER BY id DESC LIMIT 100`, u.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []NoticeDTO{}
	unread := 0
	for rows.Next() {
		var d NoticeDTO
		var at, read int64
		if err := rows.Scan(&d.ID, &d.Kind, &d.Ref, &d.Title, &d.Body, &at, &read); err != nil {
			return err
		}
		d.Number, d.Title, d.Body = refOf(d.ID), s.fill(d.Title), s.fill(d.Body)
		d.CreatedAt, d.Read = time.UnixMilli(at).UTC().Format(time.RFC3339), read > 0
		d.Appealable = !Informational(d.Kind)
		if !d.Read {
			unread++
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": out, "unread": unread})
	return nil
}

// POST /api/notices/{id}/read
func (s *service) read(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE notices_items SET read_at = CASE WHEN read_at = 0 THEN ? ELSE read_at END
			WHERE id = ? AND user_id = ?`, time.Now().UnixMilli(), id, u.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return httpapi.ErrNotFound
		}
		return nil
	})
	if err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}

// POST /api/notices/read-all
func (s *service) readAll(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	if err := s.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE notices_items SET read_at = ? WHERE user_id = ? AND read_at = 0`, time.Now().UnixMilli(), u.ID)
		return err
	}); err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}
