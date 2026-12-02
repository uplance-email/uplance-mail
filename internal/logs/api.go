package logs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

func (m *module) routes() {
	api := m.a.API
	api.User("GET /api/logs/activity", m.ownActivity)
	api.User("GET /api/logs/stats", m.ownStats)

	// The delivery log is moderation work; a user's activity and counters
	// belong to looking the account up (store/staff.go).
	api.Staff(store.PermModerate, "GET /api/admin/logs/delivery", m.listDelivery)
	api.Staff(store.PermModerate, "GET /api/admin/logs/delivery/{id}", m.getDelivery)
	api.Staff(store.PermUsers, "GET /api/admin/logs/users/{id}/activity", m.userActivity)
	api.Staff(store.PermUsers, "GET /api/admin/logs/users/{id}/stats", m.userStats)
	api.Admin("GET /api/admin/logs/settings", m.getSettings)
	api.Admin("PUT /api/admin/logs/settings", m.putSettings)
}

// ---------------------------------------------------------------- delivery log

// DeliveryDTO is one delivery log row. Detail is only sent by the detail
// endpoint.
type DeliveryDTO struct {
	ID        int64           `json:"id"`
	At        time.Time       `json:"at"`
	Direction string          `json:"direction"`
	Event     string          `json:"event"`
	Status    string          `json:"status"`
	Kind      string          `json:"kind"`
	Stage     string          `json:"stage"`
	Check     string          `json:"check"`
	Code      int             `json:"code"`
	Enhanced  string          `json:"enhanced"`
	Reason    string          `json:"reason"`
	SessionID string          `json:"sessionId"`
	HELO      string          `json:"helo"`
	TLS       string          `json:"tls"`
	MailFrom  string          `json:"mailFrom"`
	Rcpts     []string        `json:"rcpts"`
	MessageID string          `json:"messageId"`
	Size      int64           `json:"size"`
	RemoteMTA string          `json:"remoteMta"`
	QueueID   int64           `json:"queueId"`
	Attempt   int             `json:"attempt"`
	UserID    int64           `json:"userId"`
	Detail    json.RawMessage `json:"detail,omitempty"`
}

const deliveryCols = `id, at, direction, event, status, kind, stage, check_name, code, enhanced, reason, session_id, helo, tls,
	mail_from, rcpts, msg_id, size, remote_mta, queue_id, attempt, user_id, detail`

func scanDelivery(sc interface{ Scan(...any) error }) (*DeliveryDTO, error) {
	var d DeliveryDTO
	var at int64
	var rcpts, detail string
	if err := sc.Scan(&d.ID, &at, &d.Direction, &d.Event, &d.Status, &d.Kind, &d.Stage, &d.Check, &d.Code, &d.Enhanced, &d.Reason,
		&d.SessionID, &d.HELO, &d.TLS, &d.MailFrom, &rcpts, &d.MessageID, &d.Size, &d.RemoteMTA, &d.QueueID,
		&d.Attempt, &d.UserID, &detail); err != nil {
		return nil, err
	}
	d.At = time.UnixMilli(at).UTC()
	if json.Unmarshal([]byte(rcpts), &d.Rcpts) != nil || d.Rcpts == nil {
		d.Rcpts = []string{}
	}
	if json.Valid([]byte(detail)) {
		d.Detail = json.RawMessage(detail)
	}
	return &d, nil
}

var deliveryStatuses = map[string]bool{"delivered": true, "junk": true, "forwarded": true, "discarded": true, "rejected": true,
	"deferred": true, "queued": true, "local": true, "failed": true}

// parseDate accepts RFC 3339 or YYYY-MM-DD (UTC); endOfDay moves a bare
// date to the start of the next day, for exclusive upper bounds.
func parseDate(s string, endOfDay bool) (time.Time, error) {
	s = strings.TrimSpace(s)
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		return time.Time{}, err
	}
	if endOfDay {
		t = t.AddDate(0, 0, 1)
	}
	return t, nil
}

func (m *module) listDelivery(w http.ResponseWriter, r *http.Request) error {
	limit, cursor, err := httpapi.PageParams(r, 50, 200)
	if err != nil {
		return err
	}
	q := r.URL.Query()
	where := []string{"1 = 1"}
	var args []any
	bad := map[string]string{}

	if a := strings.ToLower(strings.TrimSpace(q.Get("address"))); a != "" {
		role := ""
		switch q.Get("role") {
		case "from":
			role = " AND role = 'f'"
		case "to":
			role = " AND role = 't'"
		case "", "any":
		default:
			bad["role"] = "Use from, to or any."
		}
		if dom, isDomain := strings.CutPrefix(a, "@"); isDomain || !strings.Contains(a, "@") {
			where = append(where, `id IN (SELECT entry_id FROM logs_delivery_addrs WHERE domain = ?`+role+`)`)
			args = append(args, dom)
		} else {
			where = append(where, `id IN (SELECT entry_id FROM logs_delivery_addrs WHERE addr = ?`+role+`)`)
			args = append(args, a)
		}
	}
	if s := q.Get("status"); s != "" {
		var list []any
		for _, x := range strings.Split(s, ",") {
			if !deliveryStatuses[x] {
				bad["status"] = "Unknown status."
				break
			}
			list = append(list, x)
		}
		if len(list) > 0 {
			where = append(where, "status IN (?"+strings.Repeat(", ?", len(list)-1)+")")
			args = append(args, list...)
		}
	}
	switch d := q.Get("direction"); d {
	case "":
	case "in", "out":
		where = append(where, "direction = ?")
		args = append(args, d)
	default:
		bad["direction"] = "Use in or out."
	}
	if s := q.Get("from"); s != "" {
		if t, err := parseDate(s, false); err != nil {
			bad["from"] = "Use YYYY-MM-DD or an RFC 3339 time."
		} else {
			where = append(where, "at >= ?")
			args = append(args, t.UnixMilli())
		}
	}
	if s := q.Get("to"); s != "" {
		if t, err := parseDate(s, true); err != nil {
			bad["to"] = "Use YYYY-MM-DD or an RFC 3339 time."
		} else {
			where = append(where, "at < ?")
			args = append(args, t.UnixMilli())
		}
	}
	if id := strings.Trim(strings.TrimSpace(q.Get("msgid")), "<>"); id != "" {
		where = append(where, "msg_id = ?")
		args = append(args, id)
	}
	if s := strings.TrimSpace(q.Get("session")); s != "" {
		where = append(where, "session_id = ?")
		args = append(args, s)
	}
	if s := q.Get("queue"); s != "" {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n <= 0 {
			bad["queue"] = "Must be a queue id."
		} else {
			where = append(where, "queue_id = ?")
			args = append(args, n)
		}
	}
	if len(bad) > 0 {
		return httpapi.Invalid(bad)
	}
	if cursor != "" {
		c, err := strconv.ParseInt(cursor, 10, 64)
		if err != nil {
			return httpapi.ErrInvalidCursor
		}
		where = append(where, "id < ?")
		args = append(args, c)
	}
	rows, err := m.st.Reader().QueryContext(r.Context(), `SELECT `+deliveryCols+` FROM logs_delivery WHERE `+
		strings.Join(where, " AND ")+` ORDER BY id DESC LIMIT ?`, append(args, limit+1)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var list []*DeliveryDTO
	for rows.Next() {
		d, err := scanDelivery(rows)
		if err != nil {
			return err
		}
		d.Detail = nil
		list = append(list, d)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, httpapi.NewPage(list, limit, func(d *DeliveryDTO) DeliveryDTO { return *d },
		func(d *DeliveryDTO) string { return strconv.FormatInt(d.ID, 10) }))
	return nil
}

// getDelivery returns one row and the rows of the same SMTP session, queue
// message or Message-ID (oldest first), to follow a message through.
func (m *module) getDelivery(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	d, err := scanDelivery(m.st.Reader().QueryRowContext(ctx, `SELECT `+deliveryCols+` FROM logs_delivery WHERE id = ?`, id))
	if err != nil {
		return notFound(err)
	}
	var conds []string
	var args []any
	if d.SessionID != "" {
		conds = append(conds, "session_id = ?")
		args = append(args, d.SessionID)
	}
	if d.QueueID > 0 {
		conds = append(conds, "queue_id = ?")
		args = append(args, d.QueueID)
	}
	if d.MessageID != "" {
		conds = append(conds, "msg_id = ?")
		args = append(args, d.MessageID)
	}
	related := []DeliveryDTO{}
	if len(conds) > 0 {
		rows, err := m.st.Reader().QueryContext(ctx, `SELECT `+deliveryCols+` FROM logs_delivery WHERE id <> ? AND (`+
			strings.Join(conds, " OR ")+`) ORDER BY at, id LIMIT 100`, append([]any{id}, args...)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			x, err := scanDelivery(rows)
			if err != nil {
				return err
			}
			x.Detail = nil
			related = append(related, *x)
		}
		if err := rows.Err(); err != nil {
			return err
		}
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"entry": d, "related": related})
	return nil
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return httpapi.ErrNotFound
	}
	return err
}

// ---------------------------------------------------------------- activity

// ActivityDTO is one activity log row. ByAdmin marks actions an
// administrator (or the CLI) took on the account; users do not see the
// administrator's client or details. No row carries an IP address.
type ActivityDTO struct {
	ID        int64           `json:"id"`
	At        time.Time       `json:"at"`
	LastAt    time.Time       `json:"lastAt"`
	Count     int             `json:"count"`
	Action    string          `json:"action"`
	Protocol  string          `json:"protocol"`
	UserAgent string          `json:"userAgent"`
	Target    string          `json:"target"`
	Detail    json.RawMessage `json:"detail"`
	ByAdmin   bool            `json:"byAdmin"`
}

func (m *module) ownActivity(w http.ResponseWriter, r *http.Request) error {
	return m.activity(w, r, httpapi.UserFrom(r.Context()).ID, false)
}

func (m *module) userActivity(w http.ResponseWriter, r *http.Request) error {
	id, err := m.pathUser(r)
	if err != nil {
		return err
	}
	return m.activity(w, r, id, true)
}

// pathUser is the {id} account of a staff view: one's own or one below
// one's rank (httpapi.SeeAccount), so looking accounts up never shows a
// colleague's or a superior's sign-ins and counters.
func (m *module) pathUser(r *http.Request) (int64, error) {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return 0, err
	}
	if _, err := m.a.API.SeeAccount(r.Context(), id); err != nil {
		return 0, err
	}
	return id, nil
}

func (m *module) activity(w http.ResponseWriter, r *http.Request, userID int64, admin bool) error {
	limit, cursor, err := httpapi.PageParams(r, 50, 200)
	if err != nil {
		return err
	}
	where := []string{"user_id = ?"}
	args := []any{userID}
	switch r.URL.Query().Get("type") {
	case "":
	case "logins":
		where = append(where, "action IN ('login', 'login_failed')")
	case "security":
		where = append(where, "action NOT IN ('login', 'login_failed')")
	default:
		return httpapi.Invalid(map[string]string{"type": "Use logins or security."})
	}
	if cursor != "" {
		at, id, ok := parseActivityCursor(cursor)
		if !ok {
			return httpapi.ErrInvalidCursor
		}
		where = append(where, "(last_at < ? OR (last_at = ? AND id < ?))")
		args = append(args, at, at, id)
	}
	rows, err := m.st.Reader().QueryContext(r.Context(), `SELECT id, at, last_at, count, action, protocol, user_agent, target, detail, actor_id
		FROM logs_activity WHERE `+strings.Join(where, " AND ")+` ORDER BY last_at DESC, id DESC LIMIT ?`, append(args, limit+1)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var list []*ActivityDTO
	for rows.Next() {
		var a ActivityDTO
		var at, last, actor int64
		var detail string
		if err := rows.Scan(&a.ID, &at, &last, &a.Count, &a.Action, &a.Protocol, &a.UserAgent, &a.Target, &detail, &actor); err != nil {
			return err
		}
		a.At, a.LastAt = time.UnixMilli(at).UTC(), time.UnixMilli(last).UTC()
		a.Detail = json.RawMessage("{}")
		if json.Valid([]byte(detail)) {
			a.Detail = json.RawMessage(detail)
		}
		if actor != 0 {
			a.ByAdmin = true
			if !admin {
				a.UserAgent, a.Detail = "", json.RawMessage("{}")
			}
		}
		list = append(list, &a)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, httpapi.NewPage(list, limit, func(a *ActivityDTO) ActivityDTO { return *a },
		func(a *ActivityDTO) string { return fmt.Sprintf("%d:%d", a.LastAt.UnixMilli(), a.ID) }))
	return nil
}

func parseActivityCursor(s string) (at, id int64, ok bool) {
	a, b, found := strings.Cut(s, ":")
	if !found {
		return 0, 0, false
	}
	at, err1 := strconv.ParseInt(a, 10, 64)
	id, err2 := strconv.ParseInt(b, 10, 64)
	return at, id, err1 == nil && err2 == nil
}

// DayDTO is one day of message counts.
type DayDTO struct {
	Day      string `json:"day"`
	Received int64  `json:"received"`
	Sent     int64  `json:"sent"`
}

func (m *module) ownStats(w http.ResponseWriter, r *http.Request) error {
	return m.stats(w, r, httpapi.UserFrom(r.Context()).ID)
}

func (m *module) userStats(w http.ResponseWriter, r *http.Request) error {
	id, err := m.pathUser(r)
	if err != nil {
		return err
	}
	return m.stats(w, r, id)
}

// stats answers {days: [...]} for the last ?days= (default 30, max 90)
// UTC days, oldest first, zero days included.
func (m *module) stats(w http.ResponseWriter, r *http.Request, userID int64) error {
	n := 30
	if s := r.URL.Query().Get("days"); s != "" {
		v, err := strconv.Atoi(s)
		if err != nil || v < 1 || v > 90 {
			return httpapi.Invalid(map[string]string{"days": "Between 1 and 90."})
		}
		n = v
	}
	first := time.Now().UTC().AddDate(0, 0, -(n - 1))
	days := make([]DayDTO, n)
	idx := map[string]int{}
	for i := range days {
		days[i].Day = day(first.AddDate(0, 0, i))
		idx[days[i].Day] = i
	}
	rows, err := m.st.Reader().QueryContext(r.Context(), `SELECT day, received, sent FROM logs_daily WHERE user_id = ? AND day >= ?`,
		userID, days[0].Day)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var d DayDTO
		if err := rows.Scan(&d.Day, &d.Received, &d.Sent); err != nil {
			return err
		}
		if i, ok := idx[d.Day]; ok {
			days[i] = d
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"days": days})
	return nil
}

// ---------------------------------------------------------------- settings

// SettingsDTO is the retention configuration in days.
type SettingsDTO struct {
	RetentionDays         int `json:"retentionDays"`
	ActivityRetentionDays int `json:"activityRetentionDays"`
}

func (m *module) settings(ctx context.Context) SettingsDTO {
	return SettingsDTO{RetentionDays: m.retention(ctx, settingRetention, defaultRetention),
		ActivityRetentionDays: m.retention(ctx, settingActivityRetention, defaultActivityRetention)}
}

func (m *module) getSettings(w http.ResponseWriter, r *http.Request) error {
	httpapi.JSON(w, http.StatusOK, m.settings(r.Context()))
	return nil
}

func (m *module) putSettings(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		RetentionDays         *int `json:"retentionDays"`
		ActivityRetentionDays *int `json:"activityRetentionDays"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	bad := map[string]string{}
	check := func(field string, v *int, max int) {
		if v != nil && (*v < 1 || *v > max) {
			bad[field] = fmt.Sprintf("Between 1 and %d days.", max)
		}
	}
	check("retentionDays", in.RetentionDays, maxDeliveryRetention)
	check("activityRetentionDays", in.ActivityRetentionDays, maxRetention)
	if len(bad) > 0 {
		return httpapi.Invalid(bad)
	}
	ctx := r.Context()
	detail := map[string]any{}
	if in.RetentionDays != nil {
		if err := m.st.SetSetting(ctx, settingRetention, strconv.Itoa(*in.RetentionDays)); err != nil {
			return err
		}
		detail["retentionDays"] = *in.RetentionDays
	}
	if in.ActivityRetentionDays != nil {
		if err := m.st.SetSetting(ctx, settingActivityRetention, strconv.Itoa(*in.ActivityRetentionDays)); err != nil {
			return err
		}
		detail["activityRetentionDays"] = *in.ActivityRetentionDays
	}
	u := httpapi.UserFrom(ctx)
	if err := m.st.Audit(ctx, store.AuditEntry{UserID: u.ID, Actor: "web", Action: "logs.settings", Detail: detail}); err != nil {
		m.log.Warn("audit write failed", "err", err)
	}
	httpapi.JSON(w, http.StatusOK, m.settings(ctx))
	return nil
}
