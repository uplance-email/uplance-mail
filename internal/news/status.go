package news

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"uplancemail/internal/app"
	"uplancemail/internal/diskspace"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/logip"
	"uplancemail/internal/store"
)

// The status page: maintenance windows and incidents (opened by an admin or
// by the automatic checks below), each optionally announced as a news post
// to the same channels. GET /api/public/status answers the page /status.
//
// Automatic checks run every minute from inside the server; only what can
// be judged reliably from here: the SMTP and IMAP listeners greet on
// loopback, the web listener answers /api/health, the outbound queue moves,
// the data volume has room, the TLS certificate is valid for 7 more days.
// A check that fails for status.fail_minutes (10) in a row opens one
// incident for its services; passing for status.recover_minutes (5) in a row
// resolves it ("behoben"). Any pass resets the failure clock and any failure
// the recovery clock, so a flapping check opens nothing; at most one open
// incident per check (unique index). status.auto_publish: "auto" posts to
// the channels, "owner" only tells the owner (UPLANCEMAIL_TELEGRAM_ADMIN_CHAT),
// "off" records it on the status page only. A full outage of the server
// cannot be reported by the server itself: that needs an external monitor
// (UPLANCEMAIL_STATUS_UPTIME_URL shows its view on /status, see uptime.go).
//
// Two checks a user can drive (the outbound queue: mail to domains that
// answer 4xx; the disk: large uploads) never go public by themselves: their
// incident stays off /status (public = 0) and the owner gets a DM with a
// link to publish it. The other checks follow status.auto_publish, with at
// most autoPostsPerCheck automatic posts per check and autoPostsPerDay in
// all within 24 h; past that only the owner is told.

// Services shown on the status page.
var Services = []string{"inbound", "outbound", "web", "imap", "dav"}

var serviceNames = map[string]map[string]string{
	"de": {"inbound": "Mail-Empfang", "outbound": "Versand", "web": "Web/App", "imap": "IMAP/Mail-Apps", "dav": "Kalender/Kontakte"},
	"en": {"inbound": "Receiving mail", "outbound": "Sending mail", "web": "Web app", "imap": "Mail apps (IMAP)", "dav": "Calendar & contacts"},
}

// publicLang is the language of everything public: posts to the channels,
// the homepage, /news.atom, /status and group replies of the bot. Only
// private texts (owner DMs, the bot in private chats) follow a language.
const publicLang = "en"

// Settings.
const (
	SettingAutoPublish = "status.auto_publish" // auto | owner | off
	SettingFailMinutes = "status.fail_minutes"
	SettingRecoverMins = "status.recover_minutes"
)

const (
	autoPostsPerCheck = 1 // automatic channel posts per check in 24 h
	autoPostsPerDay   = 3 // automatic channel posts in 24 h, all checks
	minSenders        = 3 // accounts whose mail must fail before the queue counts as failing

	maxIncidentTitle = 120
	maxIncidentText  = 2000
	historyDays      = 30
	probeTimeout     = 5 * time.Second
)

// probe is one automatic check: nil = healthy.
type probe struct {
	name     string
	services []string
	run      func(ctx context.Context) error
	confirm  bool // a user can make it fail: public only once the owner publishes it
}

type probeState struct {
	failSince, passSince time.Time
	lastErr              string
	ok                   bool
	checked              bool
}

type extrasStatus struct {
	mu     sync.Mutex
	probes []probe
	state  map[string]*probeState
}

// ---------------------------------------------------------------- incidents

// IncidentDTO is an incident or a maintenance window.
type IncidentDTO struct {
	ID         int64       `json:"id"`
	Kind       string      `json:"kind"`
	Title      string      `json:"title"`
	Services   []string    `json:"services"`
	Severity   string      `json:"severity"`
	StartsAt   time.Time   `json:"startsAt"`
	EndsAt     *time.Time  `json:"endsAt"`
	ResolvedAt *time.Time  `json:"resolvedAt"`
	Auto       bool        `json:"auto"`
	Public     bool        `json:"public"` // false: waits for the owner, not on /status
	Updates    []UpdateDTO `json:"updates"`
}

// UpdateDTO is one entry of an incident's timeline.
type UpdateDTO struct {
	State  string    `json:"state"`
	Text   string    `json:"text"`
	At     time.Time `json:"at"`
	PostID *int64    `json:"postId,omitempty"`
}

type incident struct {
	IncidentDTO
	check string
}

func msTime(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := time.UnixMilli(v.Int64).UTC()
	return &t
}

func (s *service) incidents(ctx context.Context, where string, args ...any) ([]*incident, error) {
	rows, err := s.a.Store.Reader().QueryContext(ctx, `SELECT id, kind, title, services, severity, starts_at, ends_at, resolved_at, auto_check, public
		FROM news_incidents `+where+` ORDER BY starts_at DESC, id DESC LIMIT 200`, args...)
	if err != nil {
		return nil, err
	}
	var out []*incident
	byID := map[int64]*incident{}
	for rows.Next() {
		var in incident
		var svc string
		var start int64
		var end, res sql.NullInt64
		if err := rows.Scan(&in.ID, &in.Kind, &in.Title, &svc, &in.Severity, &start, &end, &res, &in.check, &in.Public); err != nil {
			rows.Close()
			return nil, err
		}
		_ = json.Unmarshal([]byte(svc), &in.Services)
		if in.Services == nil {
			in.Services = []string{}
		}
		in.StartsAt, in.EndsAt, in.ResolvedAt, in.Auto = time.UnixMilli(start).UTC(), msTime(end), msTime(res), in.check != ""
		in.Updates = []UpdateDTO{}
		out = append(out, &in)
		byID[in.ID] = &in
	}
	rows.Close()
	if len(out) == 0 {
		return out, rows.Err()
	}
	urows, err := s.a.Store.Reader().QueryContext(ctx, `SELECT incident_id, state, text, post_id, created_at FROM news_incident_updates
		WHERE incident_id IN (SELECT id FROM news_incidents `+where+`) ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer urows.Close()
	for urows.Next() {
		var id, at int64
		var post sql.NullInt64
		var u UpdateDTO
		if err := urows.Scan(&id, &u.State, &u.Text, &post, &at); err != nil {
			return nil, err
		}
		u.At = time.UnixMilli(at).UTC()
		if post.Valid {
			u.PostID = &post.Int64
		}
		if in := byID[id]; in != nil {
			in.Updates = append(in.Updates, u)
		}
	}
	return out, urows.Err()
}

func dtos(in []*incident) []IncidentDTO {
	out := make([]IncidentDTO, 0, len(in))
	for _, x := range in {
		out = append(out, x.IncidentDTO)
	}
	return out
}

// incidentInput is the admin form.
type incidentInput struct {
	Kind     string          `json:"kind"` // incident | maintenance
	Title    string          `json:"title"`
	Text     string          `json:"text"`
	Services []string        `json:"services"`
	Severity string          `json:"severity"`
	StartsAt *time.Time      `json:"startsAt"`
	EndsAt   *time.Time      `json:"endsAt"`
	Channels map[string]bool `json:"channels"`
}

func cleanText(s string, max int, field string, f map[string]string, required bool) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
	switch {
	case s == "" && required:
		f[field] = "Required."
	case !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 && r != '\n' && r != '\t' }):
		f[field] = "Plain text only."
	case utf16Len(s) > max:
		f[field] = "Too long."
	}
	return s
}

func (s *service) checkChannels(ch map[string]bool, f map[string]string) {
	for c, on := range ch {
		if on && s.cfg.state(c) != "ready" {
			f["channels"] = "Channel not set up: " + c
		}
	}
}

func (s *service) createIncident(w http.ResponseWriter, r *http.Request) error {
	var in incidentInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	f := map[string]string{}
	in.Title = cleanText(in.Title, maxIncidentTitle, "title", f, true)
	if strings.Contains(in.Title, "\n") {
		f["title"] = "One line."
	}
	in.Text = cleanText(in.Text, maxIncidentText, "text", f, in.Kind == "incident")
	if len(in.Services) == 0 {
		f["services"] = "Pick at least one service."
	}
	for _, sv := range in.Services {
		if !slices.Contains(Services, sv) {
			f["services"] = "Unknown service."
		}
	}
	now := s.now().UTC()
	start, state := now, "investigating"
	switch in.Kind {
	case "incident":
		if in.Severity != "outage" {
			in.Severity = "degraded"
		}
	case "maintenance":
		in.Severity, state = "maintenance", "scheduled"
		if in.StartsAt == nil || in.EndsAt == nil || !in.EndsAt.After(*in.StartsAt) {
			f["endsAt"] = "The end must be after the start."
		} else {
			start = in.StartsAt.UTC()
		}
	default:
		f["kind"] = "incident or maintenance"
	}
	s.checkChannels(in.Channels, f)
	if len(f) > 0 {
		return httpapi.Invalid(f)
	}
	slices.Sort(in.Services)
	in.Services = slices.Compact(in.Services)
	ctx := r.Context()
	svc, _ := json.Marshal(in.Services)
	var end any
	if in.EndsAt != nil && in.Kind == "maintenance" {
		end = in.EndsAt.UTC().UnixMilli()
	}
	var id int64
	err := s.a.Store.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO news_incidents (kind, title, services, severity, starts_at, ends_at, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, in.Kind, in.Title, string(svc), in.Severity, start.UnixMilli(), end, tx.Now())
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		return nil
	})
	if err != nil {
		return err
	}
	inc := &incident{IncidentDTO: IncidentDTO{ID: id, Kind: in.Kind, Title: in.Title, Services: in.Services, StartsAt: start, EndsAt: in.EndsAt, Public: true}}
	post := s.announce(ctx, inc, state, in.Text, selected(in.Channels), userID(r))
	if err := s.addUpdate(ctx, id, state, in.Text, post); err != nil {
		return err
	}
	s.auditStatus(r, "status."+in.Kind, id)
	return s.answerIncident(w, r, id, http.StatusCreated)
}

type updateInput struct {
	Text     string          `json:"text"`
	Resolve  bool            `json:"resolve"`
	Channels map[string]bool `json:"channels"`
}

func (s *service) postUpdate(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var in updateInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	f := map[string]string{}
	in.Text = cleanText(in.Text, maxIncidentText, "text", f, !in.Resolve)
	s.checkChannels(in.Channels, f)
	if len(f) > 0 {
		return httpapi.Invalid(f)
	}
	ctx := r.Context()
	list, err := s.incidents(ctx, `WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		return httpapi.ErrNotFound
	}
	inc := list[0]
	if inc.ResolvedAt != nil {
		return httpapi.Conflict("resolved", "Already resolved")
	}
	if !inc.Public && len(selected(in.Channels)) > 0 {
		return httpapi.Invalid(map[string]string{"channels": "Publish the incident first."})
	}
	state := "update"
	if in.Resolve {
		state = "resolved"
		if err := s.resolve(ctx, id); err != nil {
			return err
		}
	}
	post := s.announce(ctx, inc, state, in.Text, selected(in.Channels), userID(r))
	if err := s.addUpdate(ctx, id, state, in.Text, post); err != nil {
		return err
	}
	action := "status.update"
	if in.Resolve {
		action = "status.resolve"
	}
	s.auditStatus(r, action, id)
	return s.answerIncident(w, r, id, http.StatusOK)
}

func (s *service) resolve(ctx context.Context, id int64) error {
	return s.a.Store.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE news_incidents SET resolved_at = ? WHERE id = ? AND resolved_at IS NULL`, tx.Now(), id)
		return err
	})
}

func (s *service) addUpdate(ctx context.Context, id int64, state, text string, post int64) error {
	var p any
	if post != 0 {
		p = post
	}
	err := s.a.Store.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO news_incident_updates (incident_id, state, text, post_id, created_at) VALUES (?, ?, ?, ?, ?)`,
			id, state, text, p, tx.Now())
		return err
	})
	s.invalidate()
	return err
}

func (s *service) answerIncident(w http.ResponseWriter, r *http.Request, id int64, code int) error {
	list, err := s.incidents(r.Context(), `WHERE id = ?`, id)
	if err != nil || len(list) == 0 {
		return err
	}
	httpapi.JSON(w, code, list[0].IncidentDTO)
	return nil
}

func (s *service) auditStatus(r *http.Request, action string, id int64) {
	e := store.AuditEntry{Actor: "web", Action: action, Target: "incident:" + strconv.FormatInt(id, 10), UserID: userID(r)}
	if err := s.a.Store.Audit(r.Context(), e); err != nil {
		s.log.Warn("news: audit", "err", err)
	}
}

// announce publishes a news post about the incident to channels (none = no post).
func (s *service) announce(ctx context.Context, inc *incident, state, text string, channels []string, author int64) int64 {
	if len(channels) == 0 {
		return 0
	}
	in := Input{Title: announceTitle(inc, state), Body: announceBody(inc, state, text, s.adminURL("/status"))}
	if f := in.normalize(false, s.cfg); f != nil {
		s.log.Warn("news: status post does not validate", "incident", inc.ID)
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	id, err := s.insertPost(ctx, in, author, channels)
	if err != nil {
		s.log.Warn("news: status post", "err", err)
		return 0
	}
	p, err := s.getPost(ctx, id)
	if err != nil {
		return id
	}
	s.reconcile(ctx, p, opPublish)
	if err := s.saveDeliveries(ctx, p); err != nil {
		s.log.Warn("news: status post", "err", err)
	}
	s.invalidate()
	s.ext.fanOut(ctx, p)
	return id
}

var berlin = func() *time.Location {
	if l, err := time.LoadLocation("Europe/Berlin"); err == nil {
		return l
	}
	return time.UTC
}()

func serviceList(svc []string, lang string) string {
	names := make([]string, 0, len(svc))
	for _, x := range svc {
		names = append(names, serviceNames[lang][x])
	}
	return strings.Join(names, ", ")
}

// announceTitle and announceBody build the public post, always in English.
func announceTitle(inc *incident, state string) string {
	prefix := map[string]string{"investigating": "Outage: ", "update": "Update: ", "resolved": "Resolved: ", "scheduled": "Scheduled maintenance: "}[state]
	if inc.Kind == "maintenance" && state == "resolved" {
		prefix = "Maintenance finished: "
	}
	return clipUTF16(prefix+inc.Title, MaxTitle)
}

func announceBody(inc *incident, state, text, statusURL string) string {
	var b strings.Builder
	switch {
	case inc.Kind == "maintenance" && state == "scheduled":
		fmt.Fprintf(&b, "%s\nAffected: %s", maintenanceWindow(inc), serviceList(inc.Services, publicLang))
	case state == "resolved" && text == "":
		b.WriteString("Everything is working again. Thanks for your patience!")
	default:
		fmt.Fprintf(&b, "Affected: %s", serviceList(inc.Services, publicLang))
	}
	if text != "" {
		b.WriteString("\n\n" + text)
	}
	if strings.HasPrefix(statusURL, "http") {
		b.WriteString("\n\nStatus: " + statusURL)
	}
	return b.String()
}

// maintenanceWindow is "Nov 27, 2026, 22:00 – 23:30 CET" (Berlin time).
func maintenanceWindow(inc *incident) string {
	start := inc.StartsAt.In(berlin)
	out := start.Format("Jan 2, 2006, 15:04")
	if inc.EndsAt == nil {
		return out + " " + start.Format("MST")
	}
	e := inc.EndsAt.In(berlin)
	if e.Format("2006-01-02") == start.Format("2006-01-02") {
		return out + " – " + e.Format("15:04 MST")
	}
	return out + " " + start.Format("MST") + " – " + e.Format("Jan 2, 2006, 15:04 MST")
}

func clipUTF16(s string, n int) string {
	for utf16Len(s) > n {
		r := []rune(s)
		s = string(r[:len(r)-1])
	}
	return s
}

// ---------------------------------------------------------------- state

// ServiceState is one row of the status page.
type ServiceState struct {
	ID    string `json:"id"`
	State string `json:"state"` // ok | degraded | outage | maintenance
}

type publicStatus struct {
	Services  []ServiceState `json:"services"`
	Active    []IncidentDTO  `json:"active"`
	Upcoming  []IncidentDTO  `json:"upcoming"`
	History   []IncidentDTO  `json:"history"`
	Uptime    *UptimeDTO     `json:"uptime"` // the external monitor (uptime.go), null = none
	UpdatedAt time.Time      `json:"updatedAt"`
}

var stateRank = map[string]int{"ok": 0, "maintenance": 1, "degraded": 2, "outage": 3}

func (s *service) currentStatus(ctx context.Context) (publicStatus, error) {
	now := s.now().UTC()
	since := now.Add(-historyDays * 24 * time.Hour).UnixMilli()
	list, err := s.incidents(ctx, `WHERE public = 1 AND (resolved_at IS NULL OR resolved_at >= ? OR (ends_at IS NOT NULL AND ends_at >= ?))`, since, since)
	if err != nil {
		return publicStatus{}, err
	}
	st := publicStatus{Active: []IncidentDTO{}, Upcoming: []IncidentDTO{}, History: []IncidentDTO{}, Uptime: s.publicUptime(now), UpdatedAt: now}
	state := map[string]string{}
	for _, sv := range Services {
		state[sv] = "ok"
	}
	for _, in := range list {
		d := in.IncidentDTO
		d.Auto = false
		switch {
		case in.ResolvedAt != nil, in.Kind == "maintenance" && in.EndsAt != nil && !now.Before(*in.EndsAt):
			if !d.StartsAt.After(now) || in.ResolvedAt != nil {
				st.History = append(st.History, d)
			}
		case in.Kind == "maintenance" && now.Before(in.StartsAt):
			st.Upcoming = append(st.Upcoming, d)
		default:
			st.Active = append(st.Active, d)
			for _, sv := range in.Services {
				if stateRank[in.Severity] > stateRank[state[sv]] {
					state[sv] = in.Severity
				}
			}
		}
	}
	slices.Reverse(st.Upcoming)
	for _, sv := range Services {
		st.Services = append(st.Services, ServiceState{ID: sv, State: state[sv]})
	}
	return st, nil
}

func (s *service) getPublicStatus(w http.ResponseWriter, r *http.Request) error {
	return s.serveCached(w, r, "status", "application/json; charset=utf-8", func(ctx context.Context) ([]byte, error) {
		st, err := s.currentStatus(ctx)
		if err != nil {
			return nil, err
		}
		return json.Marshal(st)
	})
}

// statusText is /status for the bot.
func (s *service) statusText(ctx context.Context, lang string) string {
	st, err := s.currentStatus(ctx)
	if err != nil {
		return tr(lang, "error")
	}
	words := map[string]map[string]string{
		"de": {"ok": "in Betrieb", "degraded": "eingeschränkt", "outage": "gestört", "maintenance": "Wartung"},
		"en": {"ok": "operational", "degraded": "degraded", "outage": "outage", "maintenance": "maintenance"},
	}
	icon := map[string]string{"ok": "🟢", "degraded": "🟡", "outage": "🔴", "maintenance": "🔧"}
	var b strings.Builder
	b.WriteString(tr(lang, "statusHead"))
	for _, sv := range st.Services {
		fmt.Fprintf(&b, "\n%s %s: %s", icon[sv.State], serviceNames[lang][sv.ID], words[lang][sv.State])
	}
	for _, in := range st.Active {
		b.WriteString("\n\n• " + htmlEscaper.Replace(in.Title))
	}
	if s.a.Cfg.PublicURL != "" {
		b.WriteString("\n\n" + tr(lang, "statusMore") + htmlEscaper.Replace(s.adminURL("/status")))
	}
	return b.String()
}

// ---------------------------------------------------------------- admin

type statusAdminDTO struct {
	AutoPublish    string         `json:"autoPublish"`
	FailMinutes    int            `json:"failMinutes"`
	RecoverMinutes int            `json:"recoverMinutes"`
	Checks         []checkDTO     `json:"checks"`
	Services       []ServiceState `json:"services"`
	Incidents      []IncidentDTO  `json:"incidents"`
	Bot            BotDTO         `json:"bot"`
	Uptime         uptimeAdmin    `json:"uptime"`
}

type checkDTO struct {
	Name     string   `json:"name"`
	Services []string `json:"services"`
	Checked  bool     `json:"checked"`
	OK       bool     `json:"ok"`
	Since    *string  `json:"since"`
	Detail   string   `json:"detail"`
}

func (s *service) settingInt(ctx context.Context, key string, def int) int {
	v, ok, _ := s.a.Store.GetSetting(ctx, key)
	if n, err := strconv.Atoi(v); ok && err == nil && n >= 1 && n <= 1440 {
		return n
	}
	return def
}

func (s *service) autoPublish(ctx context.Context) string {
	v, _, _ := s.a.Store.GetSetting(ctx, SettingAutoPublish)
	if v == "owner" || v == "off" {
		return v
	}
	return "auto"
}

func (s *service) getStatusAdmin(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	list, err := s.incidents(ctx, ``)
	if err != nil {
		return err
	}
	st, err := s.currentStatus(ctx)
	if err != nil {
		return err
	}
	d := statusAdminDTO{AutoPublish: s.autoPublish(ctx), FailMinutes: s.settingInt(ctx, SettingFailMinutes, 10),
		RecoverMinutes: s.settingInt(ctx, SettingRecoverMins, 5), Incidents: dtos(list), Services: st.Services, Checks: []checkDTO{}, Bot: s.botDTO(ctx), Uptime: s.uptimeAdmin()}
	s.st.mu.Lock()
	for _, p := range s.st.probes {
		c := checkDTO{Name: p.name, Services: p.services}
		if ps := s.st.state[p.name]; ps != nil {
			c.Checked, c.OK, c.Detail = ps.checked, ps.ok, ps.lastErr
			since := ps.passSince
			if !ps.ok {
				since = ps.failSince
			}
			if !since.IsZero() {
				t := since.UTC().Format(time.RFC3339)
				c.Since = &t
			}
		}
		d.Checks = append(d.Checks, c)
	}
	s.st.mu.Unlock()
	httpapi.JSON(w, http.StatusOK, d)
	return nil
}

func (s *service) putStatusSettings(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		AutoPublish    string `json:"autoPublish"`
		FailMinutes    int    `json:"failMinutes"`
		RecoverMinutes int    `json:"recoverMinutes"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	f := map[string]string{}
	if in.AutoPublish != "auto" && in.AutoPublish != "owner" && in.AutoPublish != "off" {
		f["autoPublish"] = "auto, owner or off"
	}
	if in.FailMinutes < 1 || in.FailMinutes > 1440 {
		f["failMinutes"] = "1 to 1440"
	}
	if in.RecoverMinutes < 1 || in.RecoverMinutes > 1440 {
		f["recoverMinutes"] = "1 to 1440"
	}
	if len(f) > 0 {
		return httpapi.Invalid(f)
	}
	ctx := r.Context()
	for k, v := range map[string]string{SettingAutoPublish: in.AutoPublish, SettingFailMinutes: strconv.Itoa(in.FailMinutes), SettingRecoverMins: strconv.Itoa(in.RecoverMinutes)} {
		if err := s.a.Store.SetSetting(ctx, k, v); err != nil {
			return err
		}
	}
	e := store.AuditEntry{Actor: "web", Action: "status.settings", Target: "status", UserID: userID(r),
		Detail: map[string]any{"autoPublish": in.AutoPublish, "failMinutes": in.FailMinutes, "recoverMinutes": in.RecoverMinutes}}
	if err := s.a.Store.Audit(ctx, e); err != nil {
		s.log.Warn("news: audit", "err", err)
	}
	return s.getStatusAdmin(w, r)
}

// ---------------------------------------------------------------- automatic checks

func (s *service) defaultProbes() []probe {
	a := s.a
	return []probe{
		{"smtp", []string{"inbound"}, func(ctx context.Context) error { return greet(ctx, a.Addr(app.ListenSMTP), "220") }, false},
		{"imap", []string{"imap"}, func(ctx context.Context) error { return greet(ctx, a.Addr(app.ListenIMAP), "* OK") }, false},
		{"web", []string{"web"}, s.webCheck, false},
		{"queue", []string{"outbound"}, s.queueCheck, true},
		{"disk", []string{"inbound"}, func(ctx context.Context) error { return diskCheck(a.Cfg.DataDir) }, true},
		{"tls", []string{"web", "imap"}, func(ctx context.Context) error { return s.tlsCheck() }, false},
	}
}

// loopback turns a listener address into one we can dial (":25" → 127.0.0.1:25).
func loopback(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
		if ip != nil && ip.To4() == nil {
			host = "::1"
		}
	}
	return net.JoinHostPort(host, port)
}

func greet(ctx context.Context, addr, want string) error {
	if addr == "" {
		return nil // listener not enabled
	}
	d := net.Dialer{Timeout: probeTimeout}
	c, err := d.DialContext(ctx, "tcp", loopback(addr))
	if err != nil {
		return errors.New("no connection")
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(probeTimeout))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || !strings.HasPrefix(line, want) {
		return errors.New("no greeting")
	}
	return nil
}

// webCheck: the web listener answers /api/health. With native HTTPS that is
// the HTTPS listener, asked directly on loopback (the plain listener only
// redirects to the public host, and following that would test DNS and
// whatever answers there); the plain listener, when on, must answer too.
func (s *service) webCheck(ctx context.Context) error {
	a := s.a
	if a.ServesHTTPS() {
		if addr := a.HTTPSAddr(); addr != "" {
			if err := webProbe(ctx, "https://"+loopback(addr)+"/api/health", a.Cfg.Hostname, false); err != nil {
				return fmt.Errorf("https: %w", err)
			}
		}
	}
	if addr := a.Addr(app.ListenHTTP); addr != "" {
		return webProbe(ctx, "http://"+loopback(addr)+"/api/health", "", a.ServesHTTPS())
	}
	return nil
}

// webProbe GETs target without following redirects: 200 is up, and a
// redirect too when redirectOK (the plain listener in front of HTTPS).
// For https, host is the SNI name and the Host header.
func webProbe(ctx context.Context, target, host string, redirectOK bool) error {
	// The probe dials loopback, so the certificate cannot be checked against
	// the address, and a first-start or test certificate is self-signed.
	// Whether the certificate is valid, and for how long, is the "tls"
	// check's job; this one asks whether the listener completes a TLS
	// handshake for our name and answers. Only this loopback probe skips
	// verification.
	tr := &http.Transport{DisableKeepAlives: true, Proxy: nil,
		TLSClientConfig: &tls.Config{ServerName: host, InsecureSkipVerify: true}} //nolint:gosec // see above
	cl := &http.Client{Timeout: probeTimeout, Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	if host != "" {
		req.Host = host
	}
	resp, err := cl.Do(req)
	if err != nil {
		return errors.New("no answer")
	}
	resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusOK:
		return nil
	case redirectOK && resp.StatusCode >= 300 && resp.StatusCode < 400:
		return nil
	}
	return fmt.Errorf("HTTP %d", resp.StatusCode)
}

func diskCheck(dir string) error {
	free, total, err := diskspace.Free(dir)
	if err != nil || total <= 0 {
		return nil // unknown on this platform: not an outage
	}
	if free < 1<<30 || free*100/total < 3 {
		return fmt.Errorf("low disk space: %d MiB free", free>>20)
	}
	return nil
}

// queueCheck: queued recipients long overdue (the queue does not move), or
// the last attempts failing across many domains, from several senders, with
// nothing delivered. "Overdue" counts only what the scheduler would attempt
// (internal/outbound Queue.scan: queued, due, the message not held), so a
// message held by the spam filter is never overdue. Users can still push
// both, so this check never posts publicly by itself (probe.confirm).
func (s *service) queueCheck(ctx context.Context) error {
	now := s.now().UnixMilli()
	db := s.a.Store.Reader()
	var overdue int
	err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbound_rcpts WHERE status = 'queued' AND next_attempt_at <= ?
		AND message_id NOT IN (SELECT id FROM outbound_messages WHERE hold <> '')`,
		now-int64(30*time.Minute/time.Millisecond)).Scan(&overdue)
	if err != nil {
		return nil // no outbound module in this binary
	}
	if overdue > 0 {
		return fmt.Errorf("%d recipients overdue", overdue)
	}
	since := now - int64(time.Hour/time.Millisecond)
	var failingDomains, senders, delivered int
	_ = db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT r.domain), COUNT(DISTINCT CASE WHEN m.user_id <> 0 THEN m.user_id END)
		FROM outbound_rcpts r JOIN outbound_messages m ON m.id = r.message_id
		WHERE r.status = 'queued' AND r.attempts >= 3 AND r.last_attempt_at >= ? AND r.last_error != '' AND m.hold = ''`,
		since).Scan(&failingDomains, &senders)
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbound_rcpts WHERE status = 'delivered' AND done_at >= ?`, since).Scan(&delivered)
	// One user mailing their own domains that answer 451 is not an outage:
	// it takes failing mail from minSenders different accounts.
	if failingDomains >= 5 && senders >= minSenders && delivered == 0 {
		return fmt.Errorf("deliveries failing for %d domains", failingDomains)
	}
	return nil
}

func (s *service) tlsCheck() error {
	if s.a.TLS == nil {
		return nil
	}
	cfg := s.a.TLS.TLSConfig()
	if cfg == nil {
		return nil
	}
	var cert *tls.Certificate
	if cfg.GetCertificate != nil {
		cert, _ = cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: s.a.Cfg.Hostname})
	}
	if cert == nil && len(cfg.Certificates) > 0 {
		cert = &cfg.Certificates[0]
	}
	if cert == nil || len(cert.Certificate) == 0 {
		return nil
	}
	leaf := cert.Leaf
	if leaf == nil {
		var err error
		if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return nil
		}
	}
	if left := leaf.NotAfter.Sub(s.now()); left < 7*24*time.Hour {
		return fmt.Errorf("certificate expires in %d h", int(left.Hours()))
	}
	return nil
}

func (s *service) runChecks(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.tick(ctx, s.now())
		}
	}
}

// tick runs every probe once and applies the hysteresis.
func (s *service) tick(ctx context.Context, now time.Time) {
	failFor := time.Duration(s.settingInt(ctx, SettingFailMinutes, 10)) * time.Minute
	recoverFor := time.Duration(s.settingInt(ctx, SettingRecoverMins, 5)) * time.Minute
	s.st.mu.Lock()
	probes := slices.Clone(s.st.probes)
	s.st.mu.Unlock()
	for _, p := range probes {
		pctx, cancel := context.WithTimeout(ctx, probeTimeout)
		err := p.run(pctx)
		cancel()
		s.st.mu.Lock()
		ps := s.st.state[p.name]
		if ps == nil {
			ps = &probeState{}
			s.st.state[p.name] = ps
		}
		ps.checked, ps.ok = true, err == nil
		if err != nil {
			ps.passSince = time.Time{}
			ps.lastErr = logip.Scrub(err.Error())
			if ps.failSince.IsZero() {
				ps.failSince = now
			}
		} else {
			ps.failSince, ps.lastErr = time.Time{}, ""
			if ps.passSince.IsZero() {
				ps.passSince = now
			}
		}
		failing := err != nil && now.Sub(ps.failSince) >= failFor
		recovered := err == nil && now.Sub(ps.passSince) >= recoverFor
		detail := ps.lastErr
		s.st.mu.Unlock()
		open, err2 := s.incidents(ctx, `WHERE auto_check = ? AND resolved_at IS NULL`, p.name)
		if err2 != nil {
			s.log.Warn("news: status", "err", err2)
			continue
		}
		switch {
		case failing && len(open) == 0:
			s.openAuto(ctx, p, detail)
		case recovered && len(open) > 0:
			s.resolveAuto(ctx, p, open[0])
		}
	}
}

func (s *service) readyChannels() []string {
	var out []string
	for _, ch := range allChannels {
		if s.cfg.state(ch) == "ready" {
			out = append(out, ch)
		}
	}
	return out
}

func (s *service) openAuto(ctx context.Context, p probe, detail string) {
	title := serviceList(p.services, publicLang)
	svc, _ := json.Marshal(p.services)
	var id int64
	err := s.a.Store.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO news_incidents (kind, title, services, severity, starts_at, auto_check, public, created_at)
			VALUES ('incident', ?, ?, 'degraded', ?, ?, ?, ?)`, title, string(svc), tx.Now(), p.name, !p.confirm, tx.Now())
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		return nil
	})
	if err != nil {
		s.log.Warn("news: auto incident", "check", p.name, "err", err)
		return
	}
	inc := &incident{IncidentDTO: IncidentDTO{ID: id, Kind: "incident", Title: title, Services: p.services, StartsAt: s.now().UTC(), Public: !p.confirm}}
	var post int64
	link := s.adminURL("/admin/news/status")
	note := ""
	switch {
	case p.confirm:
		link = s.adminURL("/admin/news/status?publish=" + strconv.FormatInt(id, 10))
		note = "Nicht öffentlich: diese Prüfung kann ein Nutzer auslösen. Auf /status erscheint sie erst, wenn du sie veröffentlichst.\nVeröffentlichen: "
	case s.autoPublish(ctx) != "auto":
	case !s.autoPostAllowed(ctx, p.name):
		note = "Nicht gepostet: Tageslimit für automatische Beiträge erreicht (auf /status steht sie).\n"
	default:
		if post = s.announce(ctx, inc, "investigating", autoText, s.readyChannels(), 0); post != 0 {
			s.markAutoPosted(ctx, id)
		}
	}
	if err := s.addUpdate(ctx, id, "investigating", autoText, post); err != nil {
		s.log.Warn("news: auto incident", "err", err)
	}
	s.auditSystem(ctx, "status.auto_open", id, p.name)
	s.log.Warn("news: incident opened", "check", p.name, "incident", id, "public", !p.confirm)
	s.notifyOwner(fmt.Sprintf("Störung erkannt: %s (Prüfung %q: %s)\n%s%s", title, p.name, detail, note, link))
}

// autoText is the public first update of an automatic incident.
const autoText = "We are looking into it and will post an update once it is resolved."

// autoPostAllowed applies the caps on automatic channel posts (24 h).
func (s *service) autoPostAllowed(ctx context.Context, check string) bool {
	since := s.now().Add(-24 * time.Hour).UnixMilli()
	var mine, all int
	err := s.a.Store.Reader().QueryRowContext(ctx, `SELECT COUNT(CASE WHEN auto_check = ? THEN 1 END), COUNT(*)
		FROM news_incidents WHERE auto_posted_at >= ?`, check, since).Scan(&mine, &all)
	return err == nil && mine < autoPostsPerCheck && all < autoPostsPerDay
}

func (s *service) markAutoPosted(ctx context.Context, id int64) {
	err := s.a.Store.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE news_incidents SET auto_posted_at = ? WHERE id = ?`, s.now().UnixMilli(), id)
		return err
	})
	if err != nil {
		s.log.Warn("news: auto incident", "err", err)
	}
}

// publishIncident puts an incident that waits for the owner (public = 0) on
// /status and, while it is open, announces it to the chosen channels.
func (s *service) publishIncident(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Channels map[string]bool `json:"channels"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	f := map[string]string{}
	s.checkChannels(in.Channels, f)
	if len(f) > 0 {
		return httpapi.Invalid(f)
	}
	ctx := r.Context()
	list, err := s.incidents(ctx, `WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		return httpapi.ErrNotFound
	}
	inc := list[0]
	if inc.Public {
		return httpapi.Conflict("public", "Already public")
	}
	err = s.a.Store.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE news_incidents SET public = 1 WHERE id = ?`, id)
		return err
	})
	if err != nil {
		return err
	}
	inc.Public = true
	if inc.ResolvedAt == nil && len(inc.Updates) > 0 {
		first := inc.Updates[0]
		if post := s.announce(ctx, inc, first.State, first.Text, selected(in.Channels), userID(r)); post != 0 {
			err := s.a.Store.Write(ctx, func(tx *store.Tx) error {
				_, err := tx.ExecContext(ctx, `UPDATE news_incident_updates SET post_id = ?
					WHERE id = (SELECT MIN(id) FROM news_incident_updates WHERE incident_id = ?)`, post, id)
				return err
			})
			if err != nil {
				return err
			}
		}
	}
	s.invalidate()
	s.auditStatus(r, "status.publish", id)
	return s.answerIncident(w, r, id, http.StatusOK)
}

func (s *service) resolveAuto(ctx context.Context, p probe, inc *incident) {
	if err := s.resolve(ctx, inc.ID); err != nil {
		s.log.Warn("news: auto resolve", "err", err)
		return
	}
	var post int64
	if s.autoPublish(ctx) == "auto" && s.announced(inc) {
		post = s.announce(ctx, inc, "resolved", "", s.readyChannels(), 0)
	}
	if err := s.addUpdate(ctx, inc.ID, "resolved", "", post); err != nil {
		s.log.Warn("news: auto resolve", "err", err)
	}
	s.auditSystem(ctx, "status.auto_resolve", inc.ID, p.name)
	s.log.Info("news: incident resolved", "check", p.name, "incident", inc.ID)
	s.notifyOwner(fmt.Sprintf("Behoben: %s (Prüfung %q)\n%s", inc.Title, p.name, s.adminURL("/admin/news/status")))
}

// announced: the incident's opening went out as a post (so "behoben" follows it).
func (s *service) announced(inc *incident) bool {
	for _, u := range inc.Updates {
		if u.PostID != nil {
			return true
		}
	}
	return false
}

func (s *service) auditSystem(ctx context.Context, action string, id int64, check string) {
	e := store.AuditEntry{Actor: "system", Action: action, Target: "incident:" + strconv.FormatInt(id, 10), Detail: map[string]any{"check": check}}
	if err := s.a.Store.Audit(ctx, e); err != nil {
		s.log.Warn("news: audit", "err", err)
	}
}
