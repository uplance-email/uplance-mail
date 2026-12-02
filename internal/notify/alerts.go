package notify

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/events"
	"uplancemail/internal/store"
)

// Severities.
const (
	Info     = "info"
	Warning  = "warning"
	Critical = "critical"
)

// Kinds raised by this module's own checks.
const (
	KindQueueBacklog = "notify.queue_backlog"
	KindDiskLow      = "notify.disk_low"
	KindCertExpiring = "notify.cert_expiring"
	KindClamavDown   = "notify.clamav_down"
	KindTest         = "notify.test"
)

// Kind describes one alert type an admin can configure.
type Kind struct {
	Kind        string    `json:"kind"`
	Label       string    `json:"label"`
	Description string    `json:"description"`
	Severity    string    `json:"severity"`
	Defaults    EventPref `json:"defaults"`
}

// EventPref is where one kind of alert goes.
type EventPref struct {
	InApp bool `json:"inApp"`
	Email bool `json:"email"`
	Push  bool `json:"push"`
}

var (
	allOn  = EventPref{InApp: true, Email: true, Push: true}
	inPush = EventPref{InApp: true, Push: true}
	inOnly = EventPref{InApp: true}
)

// Kinds is every configurable alert, in display order.
var Kinds = []Kind{
	{"diagnostics.blocklisted", "Blocklisted", "A server IP or domain appeared on a DNS blocklist.", Critical, allOn},
	{"outbound.suspended", "Sending suspended", "A user's sending was suspended after repeated spam blocks.", Critical, allOn},
	{"outbound.alias_blocked", "Alias blocked for sending", "A hide-my-email alias was blocked for sending after repeated spam blocks or bounces. Its owner is not shown.", Info, inOnly},
	{"outbound.held", "Outgoing mail held", "An outgoing message waits for review by the spam block.", Warning, inPush},
	{"outbound.flagged", "Bounce threshold", "A user crossed the bounce threshold.", Warning, allOn},
	{KindQueueBacklog, "Queue backlog", "Too many messages wait in the outbound queue, or they wait too long.", Warning, allOn},
	{KindDiskLow, "Disk space low", "The data directory's file system is running out of space.", Critical, allOn},
	{KindCertExpiring, "Certificate expiring", "The TLS certificate expires soon.", Critical, allOn},
	{KindClamavDown, "Virus scanner unreachable", "clamd does not answer, so mail is accepted unscanned.", Critical, allOn},
	{"backup.failed", "Backup failed", "A backup run failed.", Critical, allOn},
	{"backup.succeeded", "Backup succeeded", "A backup run finished.", Info, inOnly},
	{"auth.2fa_changed", "Two-factor changed", "A user turned two-factor authentication on or off.", Info, inOnly},
	{"domains.dkim_rotation_due", "DKIM key due for rotation", "A domain's DKIM signing key is older than the configured rotation age.", Warning, allOn},
	{"dav.over_limit", "Contacts storage far over the limit", "Sealing made a user's contacts and calendars larger than 1.5 times the storage limit.", Warning, allOn},
	{"billing.risk", "Payment risk", "Stripe reported a dispute, a refund or an early fraud warning for a subscription or support payment. Nothing is done automatically.", Critical, allOn},
	{"billing.attention", "Billing needs a look", "A subscription and a hand-set plan disagree, a plan's tier is missing, a checkout came in twice, or a deleted account's subscription was cancelled.", Warning, allOn},
	{"jobs.application", "New job application", "Someone applied for a job posting on /jobs. The alert names only the posting.", Info, inPush},
	{"booking.paused", "Booking pages paused", "A user's booking request mails bounced too often (setting booking.bounce_pause), so their booking pages take no requests for now. The user's own mail is not affected.", Warning, allOn},
	{"jobs.apply_limit", "Job applications limited", "The hourly limit of the application form on /jobs refused an application (setting jobs.apply.per_hour). At most one alert an hour.", Warning, allOn},
	{KindTest, "Test", "A test alert sent from the settings page.", Info, allOn},
}

func kindByType(t string) *Kind {
	for i := range Kinds {
		if Kinds[i].Kind == t {
			return &Kinds[i]
		}
	}
	return nil
}

// AdminSettings is "notify.admin".
type AdminSettings struct {
	Events           map[string]EventPref `json:"events"`
	EmailTo          []string             `json:"emailTo"`          // empty = every admin's address
	MaxEmailsPerHour int                  `json:"maxEmailsPerHour"` // immediate mails; the rest wait for the next slot as one summary
	Digest           string               `json:"digest"`           // "off" = mail right away, "daily" = one mail a day
	DigestHour       int                  `json:"digestHour"`       // UTC hour of the daily digest
	DedupeMinutes    int                  `json:"dedupeMinutes"`    // a repeat within this window only bumps the count

	QueueMaxMessages   int `json:"queueMaxMessages"`
	QueueMaxAgeMinutes int `json:"queueMaxAgeMinutes"`
	DiskMinFreePercent int `json:"diskMinFreePercent"`
	CertMinDays        int `json:"certMinDays"`
}

const adminSettingsKey = "notify.admin"

func defaultSettings() AdminSettings {
	s := AdminSettings{Events: map[string]EventPref{}, EmailTo: []string{}, MaxEmailsPerHour: 6, Digest: "off", DigestHour: 7,
		DedupeMinutes: 360, QueueMaxMessages: 200, QueueMaxAgeMinutes: 120, DiskMinFreePercent: 10, CertMinDays: 14}
	for _, k := range Kinds {
		s.Events[k.Kind] = k.Defaults
	}
	return s
}

// normalize fills missing kinds with defaults and validates the rest.
func (s *AdminSettings) normalize() map[string]string {
	bad := map[string]string{}
	d := defaultSettings()
	if s.Events == nil {
		s.Events = map[string]EventPref{}
	}
	for k := range s.Events {
		if kindByType(k) == nil {
			delete(s.Events, k)
		}
	}
	for k, v := range d.Events {
		if _, ok := s.Events[k]; !ok {
			s.Events[k] = v
		}
	}
	if s.EmailTo == nil {
		s.EmailTo = []string{}
	}
	var to []string
	for _, a := range s.EmailTo {
		a = strings.ToLower(strings.TrimSpace(a))
		if a == "" {
			continue
		}
		if _, _, err := store.SplitAddress(a); err != nil || strings.ContainsAny(a, " <>,\r\n") {
			bad["emailTo"] = fmt.Sprintf("%q is not an e-mail address.", a)
		}
		to = append(to, a)
	}
	if len(to) > 10 {
		bad["emailTo"] = "At most 10 addresses."
	}
	s.EmailTo = append([]string{}, to...)
	if s.Digest == "" {
		s.Digest = "off"
	}
	if s.Digest != "off" && s.Digest != "daily" {
		bad["digest"] = `Use "off" or "daily".`
	}
	check := func(field string, v *int, lo, hi int) {
		if *v < lo || *v > hi {
			bad[field] = fmt.Sprintf("Between %d and %d.", lo, hi)
		}
	}
	check("maxEmailsPerHour", &s.MaxEmailsPerHour, 1, 100)
	check("digestHour", &s.DigestHour, 0, 23)
	check("dedupeMinutes", &s.DedupeMinutes, 0, 7*24*60)
	check("queueMaxMessages", &s.QueueMaxMessages, 1, 1_000_000)
	check("queueMaxAgeMinutes", &s.QueueMaxAgeMinutes, 5, 7*24*60)
	check("diskMinFreePercent", &s.DiskMinFreePercent, 1, 90)
	check("certMinDays", &s.CertMinDays, 1, 60)
	return bad
}

func (s *service) settings(ctx context.Context) AdminSettings {
	set := defaultSettings()
	if v, ok, err := s.st.GetSetting(ctx, adminSettingsKey); err == nil && ok {
		var x AdminSettings
		if json.Unmarshal([]byte(v), &x) == nil {
			// Zero values from older/partial JSON fall back to defaults.
			d := set
			set = x
			if set.MaxEmailsPerHour == 0 {
				set.MaxEmailsPerHour = d.MaxEmailsPerHour
			}
			if set.QueueMaxMessages == 0 {
				set.QueueMaxMessages = d.QueueMaxMessages
			}
			if set.QueueMaxAgeMinutes == 0 {
				set.QueueMaxAgeMinutes = d.QueueMaxAgeMinutes
			}
			if set.DiskMinFreePercent == 0 {
				set.DiskMinFreePercent = d.DiskMinFreePercent
			}
			if set.CertMinDays == 0 {
				set.CertMinDays = d.CertMinDays
			}
			set.normalize()
		}
	}
	return set
}

// Alert is what a source hands to raise.
type Alert struct {
	Kind     string
	Title    string
	Body     string
	Link     string
	DedupeOn string // identity of "the same alert"; "" = title+body
	// TitleDE and BodyDE are the German texts for the alert mail to
	// German-speaking recipients (mail.go); "" = English only.
	TitleDE string
	BodyDE  string
}

// onAdminEvent turns a bus event published to admins into an alert.
func (s *service) onAdminEvent(ctx context.Context, ev events.Event) error {
	raw, _ := json.Marshal(ev.Data)
	key := string(ev.Type) + "|" + string(raw)
	if ev.Data == nil {
		key += fmt.Sprintf("|u%d", ev.UserID)
	}
	// The same event is published once per admin: keep the first copy.
	s.alertMu.Lock()
	now := s.now()
	for k, t := range s.recent {
		if now.Sub(t) > time.Minute {
			delete(s.recent, k)
		}
	}
	_, dup := s.recent[key]
	s.recent[key] = now
	s.alertMu.Unlock()
	if dup {
		return nil
	}
	var data map[string]any
	_ = json.Unmarshal(raw, &data)
	al := s.describe(ctx, string(ev.Type), ev.UserID, data)
	al.DedupeOn = key
	_, err := s.raise(ctx, al)
	return err
}

// describe builds the title, body and link of an event-born alert.
func (s *service) describe(ctx context.Context, typ string, evUser int64, d map[string]any) Alert {
	str := func(k string) string {
		if v, ok := d[k]; ok && v != nil {
			switch x := v.(type) {
			case string:
				return x
			case float64:
				return fmt.Sprint(int64(x))
			default:
				return fmt.Sprint(x)
			}
		}
		return ""
	}
	userLabel := func() (string, int64) {
		var id int64
		if v, ok := d["userId"].(float64); ok {
			id = int64(v)
		} else if typ == "auth.2fa_changed" {
			id = evUser
		}
		if id == 0 {
			return "", 0
		}
		if u, err := s.st.UserByID(ctx, id); err == nil {
			return u.Email, id
		}
		return fmt.Sprintf("user #%d", id), id
	}
	k := kindByType(typ)
	al := Alert{Kind: typ, Title: k.Label}
	switch typ {
	case "diagnostics.blocklisted":
		al.Link = "/admin/diagnostics"
		var lines []string
		if ls, ok := d["listings"].([]any); ok {
			for _, l := range ls {
				m, _ := l.(map[string]any)
				line := fmt.Sprintf("%v is listed on %v", m["target"], m["zone"])
				if r, _ := m["reason"].(string); r != "" {
					line += ": " + r
				}
				if u, _ := m["delistUrl"].(string); u != "" {
					line += " (delist: " + u + ")"
				}
				lines = append(lines, line)
			}
		}
		al.Title = "New blocklist listing"
		if len(lines) > 1 {
			al.Title = fmt.Sprintf("%d new blocklist listings", len(lines))
		}
		al.Body = strings.Join(lines, "\n")
	case "outbound.held":
		who, _ := userLabel()
		al.Link = "/admin/outbound-spam"
		al.Title = "Outgoing message held for review"
		// No subject: the alert is stored, and a keyed sender's subject must
		// not outlive the queue (docs/E2EE.md).
		al.Body = fmt.Sprintf("From %s to %s recipient(s), spam score %s.", or(who, "a user"), or(str("rcpts"), "?"), or(str("score"), "?"))
	case "outbound.alias_blocked":
		// No user, no address (docs/ARCHITECTURE.md 5b): the owner is told
		// directly, and nothing here may tie the alias to an account.
		al.Link = "/admin/outbound-spam"
		al.Title = "A hide-my-email alias was blocked for sending"
		why := "repeated spam blocks"
		if str("cause") == "bounces" {
			why = "too many bounces"
		}
		al.Body = fmt.Sprintf("After %s. Aliases blocked for sending so far: %s. The owner was notified.", why, or(str("blocked"), "?"))
	case "outbound.suspended", "outbound.flagged":
		who, id := userLabel()
		al.Link = "/admin/outbound-spam"
		if id > 0 {
			al.Link = fmt.Sprintf("/admin/users/%d", id)
		}
		if typ == "outbound.suspended" {
			al.Title = "Sending suspended for " + or(who, "a user")
		} else {
			al.Title = or(who, "A user") + " crossed the bounce threshold"
		}
		al.Body = str("reason")
	case "backup.failed", "backup.succeeded":
		al.Link = "/admin/backup"
		al.Body = or(str("error"), or(str("message"), str("reason")))
		if h := str("archiveSha256"); al.Body == "" && h != "" {
			// What "backup restore -sha256" checks a downloaded archive against.
			al.Body = "Archive SHA-256: " + h
		}
		if n := str("name"); n != "" {
			al.Title += ": " + n
		}
	case "auth.2fa_changed":
		who, id := userLabel()
		if id > 0 {
			al.Link = fmt.Sprintf("/admin/users/%d", id)
		}
		state := ""
		if v, ok := d["enabled"].(bool); ok {
			state = map[bool]string{true: " turned on", false: " turned off"}[v]
		}
		al.Title = "Two-factor authentication" + or(state, " changed")
		if who != "" {
			al.Title += " for " + who
		}
		al.Body = or(str("method"), str("reason"))
	case "domains.dkim_rotation_due":
		al.Link = "/domains"
		var lines []string
		if ls, ok := d["domains"].([]any); ok {
			for _, l := range ls {
				m, _ := l.(map[string]any)
				lines = append(lines, fmt.Sprintf("%v (selector %v, signing since %.10v)", m["domain"], m["selector"], m["since"]))
				if id, ok := m["domainId"].(float64); ok && len(ls) == 1 {
					al.Link = fmt.Sprintf("/domains/%d", int64(id))
				}
			}
		}
		if n, _ := d["userDomains"].(float64); n > 0 {
			lines = append(lines, fmt.Sprintf("%d customer domain(s) too; their owners see a reminder on the DNS page.", int64(n)))
		}
		al.Title = fmt.Sprintf("DKIM keys older than %s days", or(str("maxAgeDays"), "?"))
		al.Body = "Rotate them on each domain's DNS page (new key, publish, verify, switch).\n" + strings.Join(lines, "\n")
	case "dav.over_limit":
		// Sizes only: nothing of the contacts themselves.
		who, id := userLabel()
		if id > 0 {
			al.Link = fmt.Sprintf("/admin/users/%d", id)
		}
		al.Title = "Contacts and calendars of " + or(who, "a user") + " far over the storage limit"
		al.Body = fmt.Sprintf("After sealing they take %s bytes; the limit (UPLANCEMAIL_DAV_MAX_USER_BYTES) is %s bytes. "+
			"New entries fail until there is room; reading, editing and deleting still work.", or(str("bytes"), "?"), or(str("limit"), "?"))
	case "billing.risk":
		// Stripe's ids and amounts only (internal/billing); the customer's
		// details stay in the Stripe Dashboard.
		who, id := userLabel()
		al.Link = "/admin/tiers"
		if id > 0 {
			al.Link = fmt.Sprintf("/admin/users/%d", id)
		}
		what := map[string]string{"dispute": "Dispute opened", "refund": "Refund", "fraud_warning": "Early fraud warning"}[str("kind")]
		al.Title = or(what, "Payment risk") + " for " + or(who, "a payment without an account")
		al.Body = fmt.Sprintf("%s: %s %s. Reason: %s. Nothing was changed automatically: decide in the Stripe Dashboard (refund, cancel, respond).",
			or(str("object"), "?"), amountText(d["amount"]), strings.ToUpper(str("currency")), or(str("reason"), "none given"))
	case "billing.attention":
		who, id := userLabel()
		al.Link = "/admin/tiers"
		if id > 0 {
			al.Link = fmt.Sprintf("/admin/users/%d", id)
			al.Title = "Billing needs a look: " + who
		}
		al.Body = str("message")
	case "jobs.application":
		// The posting only: what the applicant wrote stays in /admin/jobs.
		al.Link = "/admin/jobs"
		if id, err := strconv.ParseInt(str("postingId"), 10, 64); err == nil && id > 0 {
			al.Link = fmt.Sprintf("/admin/jobs/%d#applications", id)
		}
		al.Title = "New job application"
		if t := str("title"); t != "" {
			al.Title += ": " + t
		}
	case "booking.paused":
		// Ids and counts only: never a visitor's address.
		al.Link = "/admin/users"
		if id, err := strconv.ParseInt(str("userId"), 10, 64); err == nil && id > 0 {
			al.Link = fmt.Sprintf("/admin/users/%d", id)
		}
		al.Title = "Booking pages paused after bounces"
		al.Body = fmt.Sprintf("Booking request mails of this account bounced %s times in 24 hours (made-up addresses?). Its booking pages "+
			"take no requests until the count drops; its own mail is not affected. The owner got a notice.", or(str("bounces"), "?"))
		al.TitleDE = "Buchungsseiten nach Rückläufern pausiert"
		al.BodyDE = fmt.Sprintf("Bestätigungsanfragen dieses Kontos sind in 24 Stunden %s-mal unzustellbar zurückgekommen (Fantasieadressen?). "+
			"Seine Buchungsseiten nehmen keine Anfragen an, bis die Zahl sinkt; sein eigener Mailversand ist nicht betroffen. "+
			"Der Inhaber hat eine Mitteilung bekommen.", or(str("bounces"), "?"))
	case "jobs.apply_limit":
		// The limit only: nothing about the clients.
		al.Link = "/admin/jobs"
		al.Title = "Job applications refused by the hourly limit"
		al.Body = fmt.Sprintf("The application form took %s applications this hour in all and refuses more until the hour is over. "+
			"Many clients at once may be flooding it; if they are real applicants, raise the instance setting jobs.apply.per_hour.", or(str("limit"), "?"))
	default:
		al.Body = string(must(json.Marshal(d)))
	}
	if len(al.Body) > 2000 {
		al.Body = al.Body[:2000] + "…"
	}
	return al
}

func must(b []byte, _ error) []byte { return b }

// amountText writes minor units (cents) as 12.34.
func amountText(v any) string {
	f, ok := v.(float64)
	if !ok {
		return "?"
	}
	n := int64(f)
	return fmt.Sprintf("%d.%02d", n/100, n%100)
}

func or(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// raise records an alert (or bumps a recent identical one) and delivers it
// through the configured channels. It reports whether a new alert was made.
func (s *service) raise(ctx context.Context, al Alert) (bool, error) {
	k := kindByType(al.Kind)
	if k == nil {
		return false, fmt.Errorf("notify: unknown alert kind %q", al.Kind)
	}
	set := s.settings(ctx)
	pref := set.Events[al.Kind]
	if !pref.InApp && !pref.Email && !pref.Push {
		return false, nil
	}
	if al.DedupeOn == "" {
		al.DedupeOn = al.Kind + "|" + al.Title + "|" + al.Body
	}
	sum := sha256.Sum256([]byte(al.DedupeOn))
	key := hex.EncodeToString(sum[:16])
	now := s.now()
	window := time.Duration(set.DedupeMinutes) * time.Minute
	created := false
	var id int64
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		created = false
		var prev int64
		err := tx.QueryRowContext(ctx, `SELECT id FROM notify_alerts WHERE dedupe_key = ? AND last_at >= ? ORDER BY id DESC LIMIT 1`,
			key, now.Add(-window).UnixMilli()).Scan(&prev)
		if err == nil && window > 0 {
			id = prev
			_, err = tx.ExecContext(ctx, `UPDATE notify_alerts SET count = count + 1, last_at = ? WHERE id = ?`, now.UnixMilli(), prev)
			return err
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		mail := "none"
		if pref.Email {
			mail = "pending"
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO notify_alerts (kind, severity, title, body, link, dedupe_key, created_at, last_at, mail_state,
			title_de, body_de) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, al.Kind, k.Severity, al.Title, al.Body, al.Link, key, now.UnixMilli(),
			now.UnixMilli(), mail, al.TitleDE, al.BodyDE)
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		if !pref.InApp {
			// Not for the notification center: born read for every admin.
			if _, err := tx.ExecContext(ctx, `INSERT INTO notify_reads (user_id, alert_id) SELECT id, ? FROM users WHERE is_admin = 1`, id); err != nil {
				return err
			}
		}
		created = true
		return nil
	})
	if err != nil || !created {
		return false, err
	}
	s.log.Info("alert", "kind", al.Kind, "title", al.Title, "id", id)
	if pref.InApp {
		s.publishAdmins(ctx)
	}
	if pref.Push {
		s.pushAdmins(ctx, al, k.Severity)
	}
	if pref.Email {
		if err := s.flushMail(ctx); err != nil {
			s.log.Warn("alert mail failed", "err", err)
		}
	}
	return true, nil
}

func (s *service) adminIDs(ctx context.Context) ([]int64, error) {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT id FROM users WHERE is_admin = 1 AND status = 'active'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// publishAdmins tells every admin's open tabs that alerts changed.
func (s *service) publishAdmins(ctx context.Context) {
	ids, err := s.adminIDs(ctx)
	if err != nil {
		return
	}
	evs := make([]events.Event, 0, len(ids))
	for _, id := range ids {
		evs = append(evs, events.Event{Type: EventAlert, UserID: id})
	}
	s.bus.Publish(evs...)
}

func eventFor(userID int64) events.Event { return events.Event{Type: EventAlert, UserID: userID} }
