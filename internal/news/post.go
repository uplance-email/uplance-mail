package news

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"uplancemail/internal/store"
)

// Limits (UTF-16 units, as the browser's maxLength counts them).
const (
	MaxTitle    = 120
	MaxBody     = 3500
	MaxLink     = 500
	MaxTelegram = 4096 // Telegram's limit for the whole visible message
)

// Delivery states.
const (
	stPending = "pending"
	stSent    = "sent"
	stFailed  = "failed"
	stDeleted = "deleted"
	// stUnknown: a send whose connection dropped before the answer; the
	// message may or may not be in the channel. Never sent again on its own:
	// the admin checks the channel and retries by hand (opRetry).
	stUnknown = "unknown"
)

// Input is what the compose form sends.
type Input struct {
	Title       string          `json:"title"`
	Body        string          `json:"body"`
	Link        string          `json:"link"`
	Channels    map[string]bool `json:"channels"` // create and publish only
	Pin         bool            `json:"pin"`
	LinkPreview *bool           `json:"linkPreview"`
	Draft       bool            `json:"draft"` // create only: save without publishing
}

func utf16Len(s string) int { return len(utf16.Encode([]rune(s))) }

// normalize cleans the text and reports per-field problems (nil = valid).
// withChannels also checks the channel choice.
func (in *Input) normalize(withChannels bool, cfg *config) map[string]string {
	f := map[string]string{}
	in.Title = strings.TrimSpace(in.Title)
	in.Body = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(in.Body, "\r\n", "\n"), "\r", "\n"))
	in.Link = strings.TrimSpace(in.Link)
	switch {
	case !utf8.ValidString(in.Title) || strings.ContainsFunc(in.Title, unicode.IsControl):
		f["title"] = "One line of plain text."
	case utf16Len(in.Title) > MaxTitle:
		f["title"] = "Too long."
	}
	switch {
	case in.Body == "":
		f["body"] = "Required."
	case !utf8.ValidString(in.Body) || strings.ContainsFunc(in.Body, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' }):
		f["body"] = "Plain text only."
	case utf16Len(in.Body) > MaxBody:
		f["body"] = "Too long."
	}
	if in.Link != "" {
		if msg := checkLink(in.Link); msg != "" {
			f["link"] = msg
		}
	}
	if len(f) == 0 && telegramVisible(in.Title, in.Body, in.Link) > MaxTelegram {
		f["body"] = "Too long for Telegram together with the title and the link."
	}
	if len(f) == 0 && withChannels && !in.Draft && in.Channels[ChanDiscord] && !discordFits(in.Title, in.Body, in.Link) {
		f["body"] = errDiscordLong.reason
	}
	if withChannels && !in.Draft {
		n := 0
		for ch, on := range in.Channels {
			if !on {
				continue
			}
			switch cfg.state(ch) {
			case "ready":
				n++
			case "missing", "invalid":
				f["channels"] = "Channel not set up: " + ch
			default:
				f["channels"] = "Unknown channel."
			}
		}
		if n == 0 && f["channels"] == "" {
			f["channels"] = "Pick at least one channel."
		}
	}
	if len(f) == 0 {
		return nil
	}
	return f
}

func checkLink(s string) string {
	u, err := url.Parse(s)
	switch {
	case utf16Len(s) > MaxLink:
		return "Too long."
	case err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }):
		return "An https:// link."
	}
	return ""
}

// post is one row with its deliveries.
type post struct {
	ID          int64
	Title       string
	Body        string
	Link        string
	Pin         bool
	LinkPreview bool
	Version     int64
	Draft       bool
	Created     time.Time
	Updated     time.Time
	Deleted     *time.Time
	Deliveries  map[string]*delivery
}

type delivery struct {
	Channel   string
	Status    string
	RemoteID  string
	Target    string // the Telegram chat or Discord webhook id it went to
	Synced    int64
	Pinned    bool
	ErrorOp   string
	ErrorCode string
	Error     string
	PinError  string
	Updated   time.Time
}

const postCols = `id, title, body, link, pin, link_preview, version, draft, created_at, updated_at, deleted_at`

func scanPost(sc interface{ Scan(...any) error }) (*post, error) {
	var p post
	var created, updated int64
	var deleted sql.NullInt64
	if err := sc.Scan(&p.ID, &p.Title, &p.Body, &p.Link, &p.Pin, &p.LinkPreview, &p.Version, &p.Draft, &created, &updated, &deleted); err != nil {
		return nil, err
	}
	p.Created, p.Updated = time.UnixMilli(created).UTC(), time.UnixMilli(updated).UTC()
	if deleted.Valid {
		t := time.UnixMilli(deleted.Int64).UTC()
		p.Deleted = &t
	}
	p.Deliveries = map[string]*delivery{}
	return &p, nil
}

// loadDeliveries fills the deliveries of ps.
func loadDeliveries(ctx context.Context, db *sql.DB, ps []*post) error {
	if len(ps) == 0 {
		return nil
	}
	byID := map[int64]*post{}
	args := make([]any, 0, len(ps))
	for _, p := range ps {
		byID[p.ID] = p
		args = append(args, p.ID)
	}
	rows, err := db.QueryContext(ctx, `SELECT post_id, channel, status, remote_id, target, synced, pinned, error_op, error_code, error, pin_error, updated_at
		FROM news_deliveries WHERE post_id IN (?`+strings.Repeat(",?", len(ps)-1)+`)`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, at int64
		d := &delivery{}
		if err := rows.Scan(&id, &d.Channel, &d.Status, &d.RemoteID, &d.Target, &d.Synced, &d.Pinned, &d.ErrorOp, &d.ErrorCode, &d.Error, &d.PinError, &at); err != nil {
			return err
		}
		d.Updated = time.UnixMilli(at).UTC()
		if p := byID[id]; p != nil {
			p.Deliveries[d.Channel] = d
		}
	}
	return rows.Err()
}

func (s *service) getPost(ctx context.Context, id int64) (*post, error) {
	p, err := scanPost(s.a.Store.Reader().QueryRowContext(ctx, `SELECT `+postCols+` FROM news_posts WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return p, loadDeliveries(ctx, s.a.Store.Reader(), []*post{p})
}

// listPosts returns posts newest first; before 0 starts at the top.
func (s *service) listPosts(ctx context.Context, where string, args []any, limit int) ([]*post, error) {
	rows, err := s.a.Store.Reader().QueryContext(ctx, `SELECT `+postCols+` FROM news_posts`+where+` ORDER BY id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	var ps []*post
	for rows.Next() {
		p, err := scanPost(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		ps = append(ps, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return ps, loadDeliveries(ctx, s.a.Store.Reader(), ps)
}

// insertPost stores a new post (and a pending delivery per channel).
func (s *service) insertPost(ctx context.Context, in Input, author int64, channels []string) (int64, error) {
	preview := in.LinkPreview == nil || *in.LinkPreview
	var id int64
	err := s.a.Store.Write(ctx, func(tx *store.Tx) error {
		var a any
		if author != 0 {
			a = author
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO news_posts (title, body, link, pin, link_preview, draft, author_id, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, in.Title, in.Body, in.Link, in.Pin, preview, in.Draft, a, tx.Now(), tx.Now())
		if err != nil {
			return err
		}
		if id, err = res.LastInsertId(); err != nil {
			return err
		}
		return insertDeliveries(ctx, tx, id, channels)
	})
	return id, err
}

func insertDeliveries(ctx context.Context, tx *store.Tx, id int64, channels []string) error {
	for _, ch := range channels {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO news_deliveries (post_id, channel, updated_at) VALUES (?, ?, ?)`, id, ch, tx.Now()); err != nil {
			return err
		}
	}
	return nil
}

// saveDeliveries writes the outcome of a reconcile.
func (s *service) saveDeliveries(ctx context.Context, p *post) error {
	return s.a.Store.Write(ctx, func(tx *store.Tx) error {
		for _, d := range p.Deliveries {
			_, err := tx.ExecContext(ctx, `UPDATE news_deliveries SET status = ?, remote_id = ?, target = ?, synced = ?, pinned = ?, error_op = ?,
				error_code = ?, error = ?, pin_error = ?, updated_at = ? WHERE post_id = ? AND channel = ?`,
				d.Status, d.RemoteID, d.Target, d.Synced, d.Pinned, d.ErrorOp, d.ErrorCode, d.Error, d.PinError, d.Updated.UnixMilli(), p.ID, d.Channel)
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// selected lists the chosen channels in their fixed order.
func selected(m map[string]bool) []string {
	var out []string
	for _, ch := range allChannels {
		if m[ch] {
			out = append(out, ch)
		}
	}
	return out
}

// ---------------------------------------------------------------- sync

type op int

const (
	opPublish op = iota // pending → send
	opEdit              // sent and stale → edit
	opDelete            // sent → delete
	opRetry             // everything out of step
)

// reconcile brings each channel in line with the post: send, edit or delete
// as op allows. The network calls happen outside the store's writer.
func (s *service) reconcile(ctx context.Context, p *post, o op) {
	for _, ch := range allChannels {
		d := p.Deliveries[ch]
		if d == nil {
			continue
		}
		s.syncOne(ctx, p, d, o)
	}
}

func (s *service) syncOne(ctx context.Context, p *post, d *delivery, o op) {
	fail := func(what string, err error) {
		d.ErrorOp = what
		d.ErrorCode, d.Error = errCode(err)
		d.Error = s.cfg.redact(d.Error)
		s.log.Warn("news: channel call failed", "post", p.ID, "channel", d.Channel, "op", what, "code", d.ErrorCode, "reason", d.Error)
	}
	ok := func() { d.ErrorOp, d.ErrorCode, d.Error = "", "", "" }
	now := s.now().UTC()
	switch {
	case p.Deleted != nil:
		if o != opDelete && o != opRetry {
			return
		}
		if d.Status == stUnknown {
			// Maybe in the channel, without an id to delete it by: say so.
			d.Status, d.Updated = stDeleted, now
			d.ErrorOp, d.ErrorCode, d.Error = "delete", "unknown", "The send's outcome is unknown: check the channel and delete it there by hand if it arrived."
			return
		}
		if d.Status != stSent {
			d.Status, d.Updated = stDeleted, now
			ok()
			return
		}
		if err := s.removeRemote(ctx, d); err != nil {
			fail("delete", err)
		} else {
			d.Status, d.Pinned = stDeleted, false
			ok()
		}
	case d.Status == stPending || d.Status == stFailed || d.Status == stUnknown:
		// An unknown send is repeated only by the admin's retry.
		if (o != opPublish || d.Status == stUnknown) && o != opRetry {
			return
		}
		id, err := s.sendRemote(ctx, p, d)
		if err != nil {
			d.Status = stFailed
			if code, _ := errCode(err); code == "unknown" {
				d.Status = stUnknown
			}
			fail("send", err)
		} else {
			d.Status, d.RemoteID, d.Target, d.Synced = stSent, id, s.target(d.Channel), p.Version
			ok()
			s.maybePin(ctx, p, d)
		}
	case d.Status == stSent && d.Synced < p.Version:
		if o != opEdit && o != opRetry {
			return
		}
		if err := s.editRemote(ctx, p, d); err != nil {
			fail("edit", err)
		} else {
			d.Synced = p.Version
			ok()
		}
	case d.Status == stSent && o == opRetry:
		s.maybePin(ctx, p, d)
	default:
		return
	}
	d.Updated = now
}

func (s *service) maybePin(ctx context.Context, p *post, d *delivery) {
	if d.Channel != ChanTelegram || !p.Pin || d.Pinned {
		return
	}
	err := s.sameTarget(d)
	if err == nil {
		err = s.tg.pin(ctx, s.cfg.tgChat, d.RemoteID)
	}
	if err != nil {
		_, reason := errCode(err)
		d.PinError = s.cfg.redact(reason)
		s.log.Warn("news: pin refused", "post", p.ID, "reason", d.PinError)
		return
	}
	d.Pinned, d.PinError = true, ""
}

func (s *service) sendRemote(ctx context.Context, p *post, d *delivery) (string, error) {
	switch d.Channel {
	case ChanTelegram:
		if s.cfg.tgState != "ready" {
			return "", &callError{code: "not_configured", reason: EnvTelegramChat}
		}
		return s.tg.sendText(ctx, s.cfg.tgChat, telegramHTML(p.Title, p.Body, p.Link), p.LinkPreview)
	case ChanDiscord:
		payload, err := discordPayload(p.Title, p.Body, p.Link)
		if err != nil {
			return "", err
		}
		return s.dc.send(ctx, payload)
	}
	s.invalidate()
	return "home", nil
}

// target names where a channel sends now: the Telegram chat, the Discord
// webhook id (not its token).
func (s *service) target(ch string) string {
	switch ch {
	case ChanTelegram:
		return s.cfg.tgChat
	case ChanDiscord:
		return s.cfg.discordID
	}
	return ""
}

// sameTarget refuses to edit, pin or delete a message by its stored id in a
// chat or webhook other than the one it was sent to (the configuration
// changed since): the id would name some other message there, or nothing.
// A delivery from before targets were stored (empty Target) is refused too: where
// it went is not known, and the configuration may have changed since.
func (s *service) sameTarget(d *delivery) error {
	if d.Channel == ChanHome || (d.Target != "" && d.Target == s.target(d.Channel)) {
		return nil
	}
	what := "Telegram chat"
	if d.Channel == ChanDiscord {
		what = "Discord webhook"
	}
	if d.Target == "" {
		return &callError{code: "moved", reason: "Sent before the server recorded which " + what + " it went to; change or delete it there by hand."}
	}
	return &callError{code: "moved", reason: "Sent to another " + what + " than the one set up now; change it there by hand."}
}

func (s *service) editRemote(ctx context.Context, p *post, d *delivery) error {
	if err := s.sameTarget(d); err != nil {
		return err
	}
	switch d.Channel {
	case ChanTelegram:
		if s.cfg.tgState != "ready" {
			return &callError{code: "not_configured", reason: EnvTelegramChat}
		}
		return s.tg.edit(ctx, s.cfg.tgChat, d.RemoteID, telegramHTML(p.Title, p.Body, p.Link), p.LinkPreview)
	case ChanDiscord:
		payload, err := discordPayload(p.Title, p.Body, p.Link)
		if err != nil {
			return err
		}
		return s.dc.edit(ctx, d.RemoteID, payload)
	}
	s.invalidate()
	return nil
}

func (s *service) removeRemote(ctx context.Context, d *delivery) error {
	if err := s.sameTarget(d); err != nil {
		return err
	}
	switch d.Channel {
	case ChanTelegram:
		if s.cfg.tgState != "ready" {
			return &callError{code: "not_configured", reason: EnvTelegramChat}
		}
		return s.tg.remove(ctx, s.cfg.tgChat, d.RemoteID)
	case ChanDiscord:
		return s.dc.remove(ctx, d.RemoteID)
	}
	s.invalidate()
	return nil
}

// ---------------------------------------------------------------- JSON

// PostDTO is a post in the admin history.
type PostDTO struct {
	ID          int64         `json:"id"`
	Title       string        `json:"title"`
	Body        string        `json:"body"`
	Link        string        `json:"link"`
	Pin         bool          `json:"pin"`
	LinkPreview bool          `json:"linkPreview"`
	Draft       bool          `json:"draft"`
	CreatedAt   time.Time     `json:"createdAt"`
	UpdatedAt   time.Time     `json:"updatedAt"`
	DeletedAt   *time.Time    `json:"deletedAt"`
	Channels    []DeliveryDTO `json:"channels"`
	Retryable   bool          `json:"retryable"`
}

// DeliveryDTO is one channel of a post.
type DeliveryDTO struct {
	Channel   string    `json:"channel"`
	Status    string    `json:"status"`
	ErrorOp   string    `json:"errorOp"`
	ErrorCode string    `json:"errorCode"`
	Error     string    `json:"error"`
	Pinned    bool      `json:"pinned"`
	PinError  string    `json:"pinError"`
	UpdatedAt time.Time `json:"updatedAt"`
}

func toDTO(p *post) PostDTO {
	d := PostDTO{ID: p.ID, Title: p.Title, Body: p.Body, Link: p.Link, Pin: p.Pin, LinkPreview: p.LinkPreview, Draft: p.Draft,
		CreatedAt: p.Created, UpdatedAt: p.Updated, DeletedAt: p.Deleted, Channels: []DeliveryDTO{}}
	for _, ch := range allChannels {
		x := p.Deliveries[ch]
		if x == nil {
			continue
		}
		d.Channels = append(d.Channels, DeliveryDTO{Channel: ch, Status: x.Status, ErrorOp: x.ErrorOp, ErrorCode: x.ErrorCode,
			Error: x.Error, Pinned: x.Pinned, PinError: x.PinError, UpdatedAt: x.Updated})
		if x.Status == stFailed || x.Status == stPending || x.Status == stUnknown || x.Error != "" || x.PinError != "" ||
			(p.Deleted == nil && x.Status == stSent && x.Synced < p.Version) {
			d.Retryable = !p.Draft
		}
	}
	return d
}

func statuses(p *post) map[string]string {
	m := map[string]string{}
	for ch, d := range p.Deliveries {
		st := d.Status
		if d.Error != "" && st == stSent {
			st = d.ErrorOp + "_failed"
		}
		m[ch] = st
	}
	return m
}
