package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SherClockHolmes/webpush-go"

	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

func (s *service) routes() {
	api := s.a.API
	api.Admin("GET /api/admin/notifications", s.handleList)
	api.Admin("GET /api/admin/notifications/unread", s.handleUnread)
	api.Admin("POST /api/admin/notifications/{id}/read", s.handleRead)
	api.Admin("POST /api/admin/notifications/read-all", s.handleReadAll)
	api.Admin("GET /api/admin/notifications/settings", s.handleGetSettings)
	api.Admin("PUT /api/admin/notifications/settings", s.handlePutSettings)
	api.Admin("POST /api/admin/notifications/test", s.handleTestAlert)
	api.Admin("POST /api/admin/notifications/checks/run", s.handleRunChecks)

	api.User("GET /api/notifications/push", s.handlePushInfo)
	api.User("GET /api/notifications/push/key", s.handlePushKey)
	api.User("PUT /api/notifications/prefs", s.handlePutPrefs)
	api.User("POST /api/notifications/push/subscriptions", s.handleSubscribe)
	api.User("POST /api/notifications/push/unsubscribe", s.handleUnsubscribe)
	api.User("DELETE /api/notifications/push/subscriptions/{id}", s.handleDeleteDevice)
	api.User("POST /api/notifications/push/test", s.handlePushTest)
}

// ---------------------------------------------------------------- admin alerts

// AlertDTO is one notification-center entry.
type AlertDTO struct {
	ID        int64     `json:"id"`
	Kind      string    `json:"kind"`
	Severity  string    `json:"severity"`
	Title     string    `json:"title"`
	Body      string    `json:"body"`
	Link      string    `json:"link"`
	Count     int       `json:"count"`
	CreatedAt time.Time `json:"createdAt"`
	LastAt    time.Time `json:"lastAt"`
	Read      bool      `json:"read"`
}

func (s *service) handleList(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	limit, cursor, err := httpapi.PageParams(r, 50, 200)
	if err != nil {
		return err
	}
	q := `SELECT a.id, a.kind, a.severity, a.title, a.body, a.link, a.count, a.created_at, a.last_at,
		EXISTS (SELECT 1 FROM notify_reads x WHERE x.user_id = ? AND x.alert_id = a.id)
		FROM notify_alerts a WHERE 1 = 1`
	args := []any{u.ID}
	if cursor != "" {
		c, err := strconv.ParseInt(cursor, 10, 64)
		if err != nil {
			return httpapi.BadRequest("bad_cursor", "Invalid cursor.")
		}
		q += ` AND a.id < ?`
		args = append(args, c)
	}
	if r.URL.Query().Get("unread") == "1" {
		q += ` AND NOT EXISTS (SELECT 1 FROM notify_reads x WHERE x.user_id = ? AND x.alert_id = a.id)`
		args = append(args, u.ID)
	}
	q += ` ORDER BY a.id DESC LIMIT ?`
	args = append(args, limit+1)
	rows, err := s.st.Reader().QueryContext(r.Context(), q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []AlertDTO{}
	for rows.Next() {
		var a AlertDTO
		var c, l int64
		if err := rows.Scan(&a.ID, &a.Kind, &a.Severity, &a.Title, &a.Body, &a.Link, &a.Count, &c, &l, &a.Read); err != nil {
			return err
		}
		a.CreatedAt, a.LastAt = time.UnixMilli(c).UTC(), time.UnixMilli(l).UTC()
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, httpapi.NewPage(out, limit, func(a AlertDTO) AlertDTO { return a },
		func(a AlertDTO) string { return strconv.FormatInt(a.ID, 10) }))
	return nil
}

func (s *service) unreadCount(ctx context.Context, userID int64) (int, error) {
	var n int
	err := s.st.Reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM notify_alerts a
		WHERE NOT EXISTS (SELECT 1 FROM notify_reads x WHERE x.user_id = ? AND x.alert_id = a.id)`, userID).Scan(&n)
	return n, err
}

func (s *service) handleUnread(w http.ResponseWriter, r *http.Request) error {
	n, err := s.unreadCount(r.Context(), httpapi.UserFrom(r.Context()).ID)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]int{"count": n})
	return nil
}

func (s *service) handleRead(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	err = s.st.Write(r.Context(), func(tx *store.Tx) error {
		res, err := tx.ExecContext(r.Context(), `INSERT OR IGNORE INTO notify_reads (user_id, alert_id)
			SELECT ?, id FROM notify_alerts WHERE id = ?`, u.ID, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			var one int
			return tx.QueryRowContext(r.Context(), `SELECT 1 FROM notify_alerts WHERE id = ?`, id).Scan(&one)
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return httpapi.ErrNotFound
		}
		return err
	}
	s.bus.Publish(eventFor(u.ID))
	httpapi.NoContent(w)
	return nil
}

func (s *service) handleReadAll(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	err := s.st.Write(r.Context(), func(tx *store.Tx) error {
		_, err := tx.ExecContext(r.Context(), `INSERT OR IGNORE INTO notify_reads (user_id, alert_id) SELECT ?, id FROM notify_alerts`, u.ID)
		return err
	})
	if err != nil {
		return err
	}
	s.bus.Publish(eventFor(u.ID))
	httpapi.NoContent(w)
	return nil
}

type settingsDTO struct {
	Settings AdminSettings `json:"settings"`
	Kinds    []Kind        `json:"kinds"`
	Admins   []string      `json:"admins"` // default mail recipients
}

func (s *service) settingsResponse(ctx context.Context) (settingsDTO, error) {
	set := s.settings(ctx)
	admins, err := s.mailRecipients(ctx, AdminSettings{})
	if admins == nil {
		admins = []string{}
	}
	return settingsDTO{Settings: set, Kinds: Kinds, Admins: admins}, err
}

func (s *service) handleGetSettings(w http.ResponseWriter, r *http.Request) error {
	out, err := s.settingsResponse(r.Context())
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

func (s *service) handlePutSettings(w http.ResponseWriter, r *http.Request) error {
	var in AdminSettings
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if bad := in.normalize(); len(bad) > 0 {
		return httpapi.Invalid(bad)
	}
	raw, _ := json.Marshal(in)
	if err := s.st.SetSetting(r.Context(), adminSettingsKey, string(raw)); err != nil {
		return err
	}
	u := httpapi.UserFrom(r.Context())
	_ = s.st.Audit(r.Context(), store.AuditEntry{UserID: u.ID, Actor: "web", Action: "notify.settings"})
	out, err := s.settingsResponse(r.Context())
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

func (s *service) handleTestAlert(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	_, err := s.raise(r.Context(), Alert{Kind: KindTest, Title: "Test alert", Link: "/admin/notifications",
		Body:     "Sent by " + u.Email + " from the notification settings. If you read this, the channel works.",
		DedupeOn: KindTest + "|" + strconv.FormatInt(s.now().UnixNano(), 10)})
	if err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}

func (s *service) handleRunChecks(w http.ResponseWriter, r *http.Request) error {
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	s.runChecks(ctx)
	httpapi.NoContent(w)
	return nil
}

// ---------------------------------------------------------------- user push

// DeviceDTO is one subscribed browser.
type DeviceDTO struct {
	ID         int64      `json:"id"`
	Label      string     `json:"label"`
	Service    string     `json:"service"` // push service host
	Endpoint   string     `json:"endpoint"`
	CreatedAt  time.Time  `json:"createdAt"`
	LastUsedAt *time.Time `json:"lastUsedAt"`
}

func deviceDTO(p pushSub) DeviceDTO {
	d := DeviceDTO{ID: p.ID, Label: p.Label, Endpoint: p.Endpoint, CreatedAt: p.CreatedAt.UTC()}
	if h := strings.SplitN(strings.TrimPrefix(strings.TrimPrefix(p.Endpoint, "https://"), "http://"), "/", 2); len(h) > 0 {
		d.Service = h[0]
	}
	if !p.LastUsedAt.IsZero() {
		t := p.LastUsedAt.UTC()
		d.LastUsedAt = &t
	}
	return d
}

type pushInfoDTO struct {
	PublicKey string      `json:"publicKey"`
	Available bool        `json:"available"`
	Prefs     Prefs       `json:"prefs"`
	Devices   []DeviceDTO `json:"devices"`
}

func (s *service) handlePushInfo(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	keys, err := s.vapidPair(r.Context())
	if err != nil {
		return err
	}
	p, err := s.prefs(r.Context(), u.ID)
	if err != nil {
		return err
	}
	subs, err := s.userSubs(r.Context(), u.ID)
	if err != nil {
		return err
	}
	out := pushInfoDTO{PublicKey: keys.PublicKey, Available: s.pushAvailable(), Prefs: p, Devices: []DeviceDTO{}}
	for _, sub := range subs {
		out.Devices = append(out.Devices, deviceDTO(sub))
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

func (s *service) handlePushKey(w http.ResponseWriter, r *http.Request) error {
	keys, err := s.vapidPair(r.Context())
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]string{"publicKey": keys.PublicKey})
	return nil
}

func (s *service) handlePutPrefs(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	var in Prefs
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if in.Privacy != "full" && in.Privacy != "private" {
		return httpapi.Invalid(map[string]string{"privacy": `Use "full" or "private".`})
	}
	err := s.st.Write(r.Context(), func(tx *store.Tx) error {
		_, err := tx.ExecContext(r.Context(), `INSERT INTO notify_prefs (user_id, privacy, mail, alerts) VALUES (?, ?, ?, ?)
			ON CONFLICT (user_id) DO UPDATE SET privacy = excluded.privacy, mail = excluded.mail, alerts = excluded.alerts`,
			u.ID, in.Privacy, in.Mail, in.Alerts)
		return err
	})
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, in)
	return nil
}

type subscribeIn struct {
	Endpoint string `json:"endpoint"`
	Keys     struct {
		P256dh string `json:"p256dh"`
		Auth   string `json:"auth"`
	} `json:"keys"`
	Label string `json:"label"`
}

func (s *service) handleSubscribe(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	sess := httpapi.SessionFrom(r.Context())
	var in subscribeIn
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	in.Endpoint = strings.TrimSpace(in.Endpoint)
	if bad := s.validateSubscription(in.Endpoint, in.Keys.P256dh, in.Keys.Auth); len(bad) > 0 {
		return httpapi.Invalid(bad)
	}
	label := strings.TrimSpace(in.Label)
	for utf8.RuneCountInString(label) > 80 {
		label = string([]rune(label)[:80])
	}
	var id int64
	err := s.st.Write(r.Context(), func(tx *store.Tx) error {
		// The endpoint identifies the browser. Its owner may subscribe it
		// again (new keys); another account cannot take it over (re-audit
		// L8): the update is skipped, no row comes back.
		// The subscription belongs to this session and ends with it
		// (migrations/0002): pushes must not outlive a sign-out, a revoke or
		// a password change on another device.
		err := tx.QueryRowContext(r.Context(), `INSERT INTO notify_push_subs (user_id, endpoint, p256dh, auth, label, created_at, session_id)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (endpoint) DO UPDATE SET p256dh = excluded.p256dh, auth = excluded.auth,
				label = excluded.label, failures = 0, session_id = excluded.session_id
			WHERE notify_push_subs.user_id = excluded.user_id
			RETURNING id`, u.ID, in.Endpoint, in.Keys.P256dh, in.Keys.Auth, label, s.now().UnixMilli(), sess.ID).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return httpapi.Conflict("push_endpoint_taken", "This browser receives notifications for another account.")
		}
		if err != nil {
			return err
		}
		var n int
		if err := tx.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM notify_push_subs WHERE user_id = ?`, u.ID).Scan(&n); err != nil {
			return err
		}
		if n > maxDevices {
			// Forget the device unused for the longest time.
			_, err = tx.ExecContext(r.Context(), `DELETE FROM notify_push_subs WHERE id IN (SELECT id FROM notify_push_subs
				WHERE user_id = ? AND id <> ? ORDER BY MAX(last_used_at, created_at) LIMIT ?)`, u.ID, id, n-maxDevices)
		}
		return err
	})
	if err != nil {
		return err
	}
	rows, err := s.st.Reader().QueryContext(r.Context(), `SELECT `+subCols+` FROM notify_push_subs WHERE id = ?`, id)
	if err != nil {
		return err
	}
	subs, err := scanSubs(rows)
	if err != nil || len(subs) == 0 {
		return err
	}
	httpapi.JSON(w, http.StatusOK, deviceDTO(subs[0]))
	return nil
}

func (s *service) handleUnsubscribe(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	var in struct {
		Endpoint string `json:"endpoint"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	err := s.st.Write(r.Context(), func(tx *store.Tx) error {
		_, err := tx.ExecContext(r.Context(), `DELETE FROM notify_push_subs WHERE user_id = ? AND endpoint = ?`, u.ID, strings.TrimSpace(in.Endpoint))
		return err
	})
	if err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}

func (s *service) handleDeleteDevice(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var n int64
	err = s.st.Write(r.Context(), func(tx *store.Tx) error {
		res, err := tx.ExecContext(r.Context(), `DELETE FROM notify_push_subs WHERE id = ? AND user_id = ?`, id, u.ID)
		if err == nil {
			n, _ = res.RowsAffected()
		}
		return err
	})
	if err != nil {
		return err
	}
	if n == 0 {
		return httpapi.ErrNotFound
	}
	httpapi.NoContent(w)
	return nil
}

func (s *service) handlePushTest(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	if !s.pushAvailable() {
		return httpapi.Conflict("push_unavailable", "Push notifications cannot be sent from this server.")
	}
	if ok, retry := s.allowTest(u.ID); !ok {
		return &httpapi.Error{Status: http.StatusTooManyRequests, Code: "rate_limited", Message: "Wait a moment before sending another test.",
			RetryAfter: retry + time.Second}
	}
	done := make(chan pushResult, 1)
	s.enqueue(pushJob{userID: u.ID, urgency: webpush.UrgencyHigh, done: done,
		payload: pushPayload{Title: "Uplance Mail", Body: "Notifications work on this device.", URL: "/settings/notifications", Tag: "test", Kind: "test"}})
	select {
	case res := <-done:
		httpapi.JSON(w, http.StatusOK, res)
		return nil
	case <-r.Context().Done():
		return r.Context().Err()
	}
}

// allowTest limits test pushes to one per 5 seconds per user.
func (s *service) allowTest(userID int64) (bool, time.Duration) {
	s.alertMu.Lock()
	defer s.alertMu.Unlock()
	key := "test-push|" + strconv.FormatInt(userID, 10)
	now := s.now()
	if t, ok := s.recent[key]; ok && now.Sub(t) < 5*time.Second {
		return false, 5*time.Second - now.Sub(t)
	}
	s.recent[key] = now
	return true, 0
}
