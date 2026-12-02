package notify

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/events"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

const pw = "correct horse battery"

// fakeOutbound records system mail instead of sending it.
type fakeOutbound struct {
	mu   sync.Mutex
	subs []sentMail
}

type sentMail struct {
	From, To, Subject string
	Kind              submit.Kind
}

func (f *fakeOutbound) Submit(_ context.Context, sub submit.Submission) (submit.Receipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range sub.Rcpts {
		f.subs = append(f.subs, sentMail{From: sub.MailFrom, To: r, Subject: sub.Message.Meta.Subject, Kind: sub.Kind})
	}
	return submit.Receipt{ID: int64(len(f.subs))}, nil
}

func (f *fakeOutbound) SubmitTx(ctx context.Context, _ *store.Tx, sub submit.Submission) (submit.Receipt, error) {
	return f.Submit(ctx, sub)
}

func (f *fakeOutbound) sent() []sentMail {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sentMail(nil), f.subs...)
}

// clock is a settable time source.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }
func (c *clock) Set(t time.Time)     { c.mu.Lock(); c.t = t; c.mu.Unlock() }

type pushed struct {
	UserID  int64
	Payload pushPayload
}

type harness struct {
	env   *apptest.Env
	svc   *service
	out   *fakeOutbound
	clock *clock

	mu      sync.Mutex
	pushes  []pushed
	hits    map[string]int // push endpoint path -> requests
	authHdr string
	srv     *httptest.Server
	slow    chan struct{} // "/slow" answers once it is closed (at the end of the test)
}

func start(t *testing.T, hooks testHooks, opts ...apptest.Option) *harness {
	t.Helper()
	h := &harness{out: &fakeOutbound{}, clock: &clock{t: time.Date(2026, 11, 25, 3, 0, 0, 0, time.UTC)}, hits: map[string]int{},
		slow: make(chan struct{})}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.hits[r.URL.Path]++
		h.authHdr = r.Header.Get("Authorization")
		h.mu.Unlock()
		switch r.URL.Path {
		case "/slow":
			select {
			case <-h.slow:
			case <-r.Context().Done():
			}
		case "/gone":
			w.WriteHeader(http.StatusGone)
		case "/broken":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusCreated)
		}
	}))
	t.Cleanup(h.srv.Close)
	t.Cleanup(func() { close(h.slow) })
	hooks.pushClient = h.srv.Client()
	hooks.clock = h.clock.Now
	hooks.observe = func(id int64, p pushPayload) {
		h.mu.Lock()
		h.pushes = append(h.pushes, pushed{id, p})
		h.mu.Unlock()
	}
	testHooksInit = &hooks
	t.Cleanup(func() { testHooksInit = nil })
	h.env = apptest.Start(t, append([]apptest.Option{apptest.WithEnv("UPLANCEMAIL_NOTIFY_CHECK_INTERVAL", "off")}, opts...)...)
	h.svc = current
	h.env.App.Outbound.Set(h.out)
	return h
}

func (h *harness) pushesFor(id int64) []pushPayload {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []pushPayload
	for _, p := range h.pushes {
		if p.UserID == id {
			out = append(out, p.Payload)
		}
	}
	return out
}

func (h *harness) hit(path string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hits[path]
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func alertCount(t *testing.T, h *harness, kind string) (rows, count int) {
	t.Helper()
	err := h.env.App.Store.Reader().QueryRow(`SELECT COUNT(*), COALESCE(SUM(count), 0) FROM notify_alerts WHERE kind = ?`, kind).Scan(&rows, &count)
	if err != nil {
		t.Fatal(err)
	}
	return rows, count
}

func saveSettings(t *testing.T, h *harness, f func(*AdminSettings)) {
	t.Helper()
	set := h.svc.settings(context.Background())
	f(&set)
	raw, _ := json.Marshal(set)
	if err := h.env.App.Store.SetSetting(context.Background(), adminSettingsKey, string(raw)); err != nil {
		t.Fatal(err)
	}
}

type alertPage struct {
	Items      []AlertDTO `json:"items"`
	NextCursor *string    `json:"nextCursor"`
}

func TestAdminEventsBecomeAlerts(t *testing.T) {
	h := start(t, testHooks{})
	h.env.Domain("uplance.test")
	a1 := h.env.Admin("boss@uplance.test", pw)
	a2 := h.env.Admin("ops@uplance.test", pw)
	u := h.env.User("joe@uplance.test", pw)
	c1 := h.env.Login(a1.Email, pw)
	c2 := h.env.Login(a2.Email, pw)
	cu := h.env.Login(u.Email, pw)

	// Published once per admin, like the outbound module does.
	data := map[string]any{"userId": u.ID, "reason": "5 spam blocks in 24h"}
	h.env.App.Bus.Publish(
		events.Event{Type: "outbound.suspended", UserID: a1.ID, Data: data},
		events.Event{Type: "outbound.suspended", UserID: a2.ID, Data: data},
		events.Event{Type: "outbound.held", UserID: a1.ID, Data: map[string]any{"queueId": 7, "userId": u.ID, "score": 9.5, "rcpts": 3, "subject": "Buy now"}},
		events.Event{Type: "outbound.held", UserID: a2.ID, Data: map[string]any{"queueId": 7, "userId": u.ID, "score": 9.5, "rcpts": 3, "subject": "Buy now"}},
		events.Event{Type: "message.updated", UserID: u.ID}, // not an alert
	)
	eventually(t, "two alerts", func() bool {
		n1, _ := alertCount(t, h, "outbound.suspended")
		n2, _ := alertCount(t, h, "outbound.held")
		return n1 == 1 && n2 == 1
	})

	// Suspended mails both admins; held is in-app + push only by default.
	eventually(t, "alert mail", func() bool { return len(h.out.sent()) == 2 })
	for _, m := range h.out.sent() {
		if m.Kind != submit.KindSystem || m.From != "noreply@uplance.test" || !strings.Contains(m.Subject, "Sending suspended for joe@uplance.test") {
			t.Errorf("mail %+v", m)
		}
	}
	eventually(t, "alert pushes", func() bool { return len(h.svc.pushQ) == 0 })

	var page alertPage
	if st := c1.Get("/api/admin/notifications", &page); st != 200 || len(page.Items) != 2 {
		t.Fatalf("list: %d %+v", st, page)
	}
	// The held alert names sender and recipient count, never the subject.
	if page.Items[0].Kind != "outbound.held" || page.Items[0].Read || !strings.Contains(page.Items[0].Body, "to 3 recipient") ||
		strings.Contains(page.Items[0].Body, "Buy now") ||
		page.Items[1].Link != "/admin/users/"+jsonInt(u.ID) {
		t.Errorf("items: %+v", page.Items)
	}
	var cnt struct{ Count int }
	if c1.Get("/api/admin/notifications/unread", &cnt); cnt.Count != 2 {
		t.Fatalf("unread = %d", cnt.Count)
	}
	if st := c1.Post("/api/admin/notifications/"+jsonInt(page.Items[0].ID)+"/read", nil, nil); st != 204 {
		t.Fatalf("read: %d", st)
	}
	if c1.Get("/api/admin/notifications/unread", &cnt); cnt.Count != 1 {
		t.Fatalf("unread after read = %d", cnt.Count)
	}
	if c2.Get("/api/admin/notifications/unread", &cnt); cnt.Count != 2 {
		t.Fatalf("other admin's unread = %d", cnt.Count)
	}
	if st := c2.Post("/api/admin/notifications/read-all", nil, nil); st != 204 {
		t.Fatalf("read-all: %d", st)
	}
	if c2.Get("/api/admin/notifications/unread", &cnt); cnt.Count != 0 {
		t.Fatalf("unread after read-all = %d", cnt.Count)
	}
	if st := c1.Post("/api/admin/notifications/99999/read", nil, nil); st != 404 {
		t.Fatalf("read unknown: %d", st)
	}
	if c1.Get("/api/admin/notifications?unread=1", &page); len(page.Items) != 1 {
		t.Fatalf("unread filter: %+v", page.Items)
	}

	// Access control: users get 403, anonymous 401.
	for _, p := range []string{"/api/admin/notifications", "/api/admin/notifications/unread", "/api/admin/notifications/settings"} {
		if st := cu.Get(p, nil); st != 403 {
			t.Errorf("user GET %s: %d", p, st)
		}
		if st := h.env.Client().Get(p, nil); st != 401 {
			t.Errorf("anonymous GET %s: %d", p, st)
		}
	}
	if st := cu.Put("/api/admin/notifications/settings", defaultSettings(), nil); st != 403 {
		t.Errorf("user PUT settings: %d", st)
	}

	// Settings round trip and validation.
	var sd settingsDTO
	if st := c1.Get("/api/admin/notifications/settings", &sd); st != 200 || len(sd.Kinds) != len(Kinds) || len(sd.Admins) != 2 {
		t.Fatalf("settings: %d %+v", st, sd)
	}
	sd.Settings.Digest = "weekly"
	var apiErr apptest.APIError
	if st := c1.Do("PUT", "/api/admin/notifications/settings", sd.Settings, nil, &apiErr); st != 422 || apiErr.Error.Fields["digest"] == "" {
		t.Fatalf("bad digest: %d %+v", st, apiErr)
	}
	sd.Settings.Digest = "daily"
	sd.Settings.EmailTo = []string{" Alerts@Example.org "}
	sd.Settings.Events["outbound.held"] = EventPref{}
	if st := c1.Put("/api/admin/notifications/settings", sd.Settings, &sd); st != 200 || sd.Settings.EmailTo[0] != "alerts@example.org" || sd.Settings.Digest != "daily" {
		t.Fatalf("save: %d %+v", st, sd.Settings)
	}
	// A disabled kind is dropped entirely.
	h.env.App.Bus.Publish(events.Event{Type: "outbound.held", UserID: a1.ID, Data: map[string]any{"queueId": 8}})
	if st := c1.Post("/api/admin/notifications/test", nil, nil); st != 204 {
		t.Fatalf("test alert: %d", st)
	}
	if n, _ := alertCount(t, h, KindTest); n != 1 {
		t.Fatalf("test alerts = %d", n)
	}
	if n, _ := alertCount(t, h, "outbound.held"); n != 1 {
		t.Fatalf("disabled kind recorded: %d", n)
	}
}

func jsonInt(v int64) string { b, _ := json.Marshal(v); return string(b) }

func TestMailThrottleDedupeAndDigest(t *testing.T) {
	h := start(t, testHooks{})
	h.env.Domain("uplance.test")
	h.env.Admin("boss@uplance.test", pw)
	ctx := context.Background()
	saveSettings(t, h, func(s *AdminSettings) { s.MaxEmailsPerHour = 2; s.DedupeMinutes = 60 })

	raise := func(title string) bool {
		t.Helper()
		ok, err := h.svc.raise(ctx, Alert{Kind: KindDiskLow, Title: title})
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	for _, title := range []string{"a", "b", "c", "d", "e"} {
		if !raise(title) {
			t.Fatalf("alert %s not created", title)
		}
	}
	if got := h.out.sent(); len(got) != 2 || !strings.Contains(got[0].Subject, "CRITICAL: a") || !strings.Contains(got[1].Subject, "CRITICAL: b") {
		t.Fatalf("immediate mails: %+v", got)
	}
	// An identical alert within the window only bumps the count.
	if raise("c") {
		t.Fatal("duplicate created a new alert")
	}
	if rows, count := alertCount(t, h, KindDiskLow); rows != 5 || count != 6 {
		t.Fatalf("rows=%d count=%d", rows, count)
	}
	if err := h.svc.flushMail(ctx); err != nil || len(h.out.sent()) != 2 {
		t.Fatalf("flush within the hour sent mail: %v %d", err, len(h.out.sent()))
	}
	// An hour later the held-back alerts go out as one summary.
	h.clock.Add(61 * time.Minute)
	if err := h.svc.flushMail(ctx); err != nil {
		t.Fatal(err)
	}
	if got := h.out.sent(); len(got) != 3 || got[2].Subject != "[Uplance Mail] 3 alerts" {
		t.Fatalf("summary: %+v", got)
	}
	// After the dedupe window the same alert is new again.
	if !raise("c") {
		t.Fatal("repeat after the window was deduplicated")
	}

	// Daily digest: nothing until the digest hour, then one mail, once.
	saveSettings(t, h, func(s *AdminSettings) { s.Digest = "daily"; s.DigestHour = 7 })
	before := len(h.out.sent())
	raise("f")
	raise("g")
	if len(h.out.sent()) != before {
		t.Fatal("digest mode mailed right away")
	}
	h.clock.Set(time.Date(2026, 11, 25, 7, 5, 0, 0, time.UTC))
	if err := h.svc.flushMail(ctx); err != nil {
		t.Fatal(err)
	}
	got := h.out.sent()
	if len(got) != before+1 || !strings.Contains(got[before].Subject, "Daily digest: 2 alerts") {
		t.Fatalf("digest: %+v", got[before:])
	}
	raise("h")
	h.clock.Add(time.Hour)
	_ = h.svc.flushMail(ctx)
	if len(h.out.sent()) != before+1 {
		t.Fatal("second digest on the same day")
	}
	h.clock.Add(24 * time.Hour)
	_ = h.svc.flushMail(ctx)
	if len(h.out.sent()) != before+2 {
		t.Fatal("no digest the next day")
	}

	// Configured recipients replace the admins.
	saveSettings(t, h, func(s *AdminSettings) { s.Digest = "off"; s.EmailTo = []string{"ops@example.org", "pager@example.org"} })
	h.clock.Add(2 * time.Hour)
	raise("i")
	got = h.out.sent()
	if len(got) != before+4 || got[before+2].To != "ops@example.org" || got[before+3].To != "pager@example.org" {
		t.Fatalf("configured recipients: %+v", got[before+2:])
	}
}

func TestPeriodicChecks(t *testing.T) {
	expiry := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	clamdErr := errors.New("connection refused")
	h := start(t, testHooks{
		diskFree:  func(string) (int64, int64, error) { return 5 << 30, 100 << 30, nil },
		certNotAf: func() (time.Time, error) { return expiry, nil },
		clamd:     func(context.Context, string) error { return clamdErr },
	})
	h.env.Domain("uplance.test")
	h.env.Admin("boss@uplance.test", pw)
	ctx := context.Background()
	h.svc.runChecks(ctx)
	// clamd is not configured: no alert.
	for kind, want := range map[string]int{KindDiskLow: 1, KindCertExpiring: 1, KindClamavDown: 0, KindQueueBacklog: 0} {
		if n, _ := alertCount(t, h, kind); n != want {
			t.Errorf("%s: %d alerts, want %d", kind, n, want)
		}
	}
	if err := h.env.App.Store.SetSetting(ctx, "inbound.settings", `{"clamdAddr":"clamav:3310"}`); err != nil {
		t.Fatal(err)
	}
	h.svc.runChecks(ctx)
	for kind, want := range map[string][2]int{KindDiskLow: {1, 2}, KindCertExpiring: {1, 2}, KindClamavDown: {1, 1}} {
		if n, c := alertCount(t, h, kind); n != want[0] || c != want[1] {
			t.Errorf("%s: rows=%d count=%d, want %v", kind, n, c, want)
		}
	}
	var title string
	_ = h.env.App.Store.Reader().QueryRow(`SELECT title FROM notify_alerts WHERE kind = ?`, KindCertExpiring).Scan(&title)
	if title != "TLS certificate expires in 2 days" {
		t.Errorf("cert title %q", title)
	}
	// Healthy again: nothing new.
	clamdErr = nil
	h.clock.Add(7 * time.Hour)
	h.svc.hooks.diskFree = func(string) (int64, int64, error) { return 50 << 30, 100 << 30, nil }
	h.svc.hooks.certNotAf = func() (time.Time, error) { return expiry.Add(90 * 24 * time.Hour), nil }
	h.svc.runChecks(ctx)
	if n, _ := alertCount(t, h, KindClamavDown); n != 1 {
		t.Errorf("clamd alert after recovery: %d", n)
	}
	if n, _ := alertCount(t, h, KindDiskLow); n != 1 {
		t.Errorf("disk alert after recovery: %d", n)
	}
}

// newSub makes a browser-like subscription for endpoint.
func newSub(t *testing.T, endpoint string) map[string]any {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	auth := make([]byte, 16)
	_, _ = rand.Read(auth)
	return map[string]any{"endpoint": endpoint, "label": "Firefox on Linux", "keys": map[string]string{
		"p256dh": base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()), "auth": base64.RawURLEncoding.EncodeToString(auth)}}
}

func TestWebPush(t *testing.T) {
	h := start(t, testHooks{})
	h.env.Domain("uplance.test")
	u := h.env.User("joe@uplance.test", pw)
	other := h.env.User("ann@uplance.test", pw)
	c := h.env.Login(u.Email, pw)
	co := h.env.Login(other.Email, pw)
	ctx := context.Background()

	// VAPID keys are generated once and persisted.
	var info pushInfoDTO
	if st := c.Get("/api/notifications/push", &info); st != 200 || info.PublicKey == "" || !info.Available || len(info.Devices) != 0 ||
		info.Prefs != (Prefs{Privacy: "full", Mail: true, Alerts: true}) {
		t.Fatalf("info: %d %+v", st, info)
	}
	raw, ok, _ := h.env.App.Store.GetSetting(ctx, vapidKey)
	var stored vapidKeys
	if !ok || json.Unmarshal([]byte(raw), &stored) != nil || stored.PublicKey != info.PublicKey || stored.PrivateKey == "" {
		t.Fatalf("stored VAPID: %s", raw)
	}
	fresh := newService(h.env.App)
	if k, err := fresh.vapidPair(ctx); err != nil || k != stored {
		t.Fatalf("reloaded VAPID differs: %v", err)
	}
	var key struct{ PublicKey string }
	if c.Get("/api/notifications/push/key", &key); key.PublicKey != info.PublicKey {
		t.Fatal("key endpoint differs")
	}

	// Subscribing: validation, then two devices (one of them expired).
	var apiErr apptest.APIError
	bad := newSub(t, h.srv.URL+"/ok")
	bad["keys"] = map[string]string{"p256dh": "AAAA", "auth": "x"}
	if st := c.Do("POST", "/api/notifications/push/subscriptions", bad, nil, &apiErr); st != 422 || apiErr.Error.Fields["keys.p256dh"] == "" {
		t.Fatalf("bad keys: %d %+v", st, apiErr)
	}
	if st := c.Do("POST", "/api/notifications/push/subscriptions", newSub(t, "ftp://push.example/x"), nil, &apiErr); st != 422 {
		t.Fatalf("bad endpoint: %d", st)
	}
	if st := h.env.Client().Post("/api/notifications/push/subscriptions", newSub(t, h.srv.URL+"/ok"), nil); st != 401 {
		t.Fatalf("anonymous subscribe: %d", st)
	}
	var dOK, dGone DeviceDTO
	if st := c.Post("/api/notifications/push/subscriptions", newSub(t, h.srv.URL+"/ok"), &dOK); st != 200 || dOK.Label != "Firefox on Linux" {
		t.Fatalf("subscribe: %d %+v", st, dOK)
	}
	if st := c.Post("/api/notifications/push/subscriptions", newSub(t, h.srv.URL+"/gone"), &dGone); st != 200 {
		t.Fatalf("subscribe 2: %d", st)
	}
	// Another user cannot remove them.
	if st := co.Delete("/api/notifications/push/subscriptions/" + jsonInt(dOK.ID)); st != 404 {
		t.Fatalf("foreign delete: %d", st)
	}

	// New INBOX mail is pushed with sender and subject; 410 removes the device.
	msg := "From: Ann Example <ann@example.org>\r\nTo: joe@uplance.test\r\nSubject: Lunch?\r\nMessage-ID: <1@example.org>\r\n\r\nAt noon.\r\n"
	if err := h.env.SMTPSend("ann@example.org", []string{u.Email}, msg); err != nil {
		t.Fatal(err)
	}
	eventually(t, "push delivered", func() bool { return h.hit("/ok") == 1 && h.hit("/gone") == 1 })
	ps := h.pushesFor(u.ID)
	if len(ps) != 1 || ps[0].Title != "Ann Example" || ps[0].Body != "Lunch?" || !strings.HasPrefix(ps[0].URL, "/mail/inbox/") || ps[0].Kind != "mail" {
		t.Fatalf("payload: %+v", ps)
	}
	// The account tag: opaque, and what the account list gives this browser's slot.
	var accts struct {
		Accounts []struct {
			ID      int64  `json:"id"`
			PushTag string `json:"pushTag"`
		} `json:"accounts"`
	}
	if st := c.Get("/api/auth/accounts", &accts); st != 200 || len(accts.Accounts) != 1 || ps[0].Acct == "" ||
		accts.Accounts[0].PushTag != ps[0].Acct || len(ps[0].Acct) != 16 {
		t.Fatalf("account tag: payload %q, accounts %+v", ps[0].Acct, accts)
	}
	h.mu.Lock()
	auth := h.authHdr
	h.mu.Unlock()
	if !strings.HasPrefix(auth, "vapid t=") || !strings.Contains(auth, ", k="+strings.TrimRight(info.PublicKey, "=")) {
		t.Errorf("Authorization: %q", auth)
	}
	eventually(t, "expired device removed", func() bool {
		c.Get("/api/notifications/push", &info)
		return len(info.Devices) == 1 && info.Devices[0].ID == dOK.ID && info.Devices[0].LastUsedAt != nil
	})

	// Privacy: only "New message".
	if st := c.Put("/api/notifications/prefs", Prefs{Privacy: "private", Mail: true, Alerts: true}, nil); st != 200 {
		t.Fatalf("prefs: %d", st)
	}
	if st := c.Do("PUT", "/api/notifications/prefs", Prefs{Privacy: "loud"}, nil, &apiErr); st != 422 {
		t.Fatalf("bad prefs: %d", st)
	}
	if err := h.env.SMTPSend("ann@example.org", []string{u.Email}, strings.Replace(msg, "<1@", "<2@", 1)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "second push", func() bool { return len(h.pushesFor(u.ID)) == 2 })
	if p := h.pushesFor(u.ID)[1]; p.Title != "New message" || p.Body != "" {
		t.Fatalf("private payload: %+v", p)
	}

	// Junk and already seen mail are not pushed; neither is mail for a user without devices.
	junk, err := h.env.App.Store.MailboxBySpecialUse(ctx, u.ID, "junk")
	if err != nil {
		t.Fatal(err)
	}
	p, err := h.env.App.Store.PrepareMessage(ctx, strings.NewReader(strings.Replace(msg, "<1@", "<3@", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.env.App.Store.AppendMessage(ctx, store.AppendParams{MailboxID: junk.ID, Message: p}); err != nil {
		t.Fatal(err)
	}
	p.Close()
	if err := h.env.SMTPSend("joe@example.org", []string{other.Email}, strings.Replace(msg, "<1@", "<4@", 1)); err != nil {
		t.Fatal(err)
	}
	// A marker push through the same queue proves the earlier events were processed.
	var res pushResult
	if st := c.Post("/api/notifications/push/test", nil, &res); st != 200 || res.Sent != 1 {
		t.Fatalf("test push: %d %+v", st, res)
	}
	if st := c.Post("/api/notifications/push/test", nil, nil); st != 429 {
		t.Fatalf("second test push: %d", st)
	}
	if got := h.pushesFor(u.ID); len(got) != 3 || got[2].Kind != "test" {
		t.Fatalf("pushes: %+v", got)
	}
	if len(h.pushesFor(other.ID)) != 0 {
		t.Fatal("pushed to a user without devices")
	}

	// Mail push off.
	c.Put("/api/notifications/prefs", Prefs{Privacy: "full", Mail: false, Alerts: true}, nil)
	_ = h.env.SMTPSend("ann@example.org", []string{u.Email}, strings.Replace(msg, "<1@", "<5@", 1))
	h.clock.Add(time.Minute)
	if st := c.Post("/api/notifications/push/test", nil, &res); st != 200 {
		t.Fatalf("test push 2: %d", st)
	}
	if got := h.pushesFor(u.ID); len(got) != 4 || got[3].Kind != "test" {
		t.Fatalf("mail push while off: %+v", got)
	}

	// Unsubscribe this device.
	if st := c.Post("/api/notifications/push/unsubscribe", map[string]string{"endpoint": h.srv.URL + "/ok"}, nil); st != 204 {
		t.Fatalf("unsubscribe: %d", st)
	}
	if c.Get("/api/notifications/push", &info); len(info.Devices) != 0 {
		t.Fatalf("devices after unsubscribe: %+v", info.Devices)
	}
}

// Push endpoints are chosen by the user. Twenty devices that answer slowly
// used to hold the only push worker for 20 s each, in turn, and the jobs of
// one user could fill the queue: nobody else got a push meanwhile.
func TestSlowEndpointsDoNotStallOthers(t *testing.T) {
	h := start(t, testHooks{})
	h.env.Domain("uplance.test")
	evil := h.env.User("evil@uplance.test", pw)
	u := h.env.User("joe@uplance.test", pw)
	ce := h.env.Login(evil.Email, pw)
	cu := h.env.Login(u.Email, pw)
	for i := range maxDevices {
		if st := ce.Post("/api/notifications/push/subscriptions", newSub(t, h.srv.URL+"/slow?"+jsonInt(int64(i))), nil); st != 200 {
			t.Fatalf("subscribe %d: %d", i, st)
		}
	}
	if st := cu.Post("/api/notifications/push/subscriptions", newSub(t, h.srv.URL+"/ok"), nil); st != 200 {
		t.Fatalf("subscribe: %d", st)
	}
	dropped := 0
	for range 2 * pushWorkers {
		done := make(chan pushResult, 1)
		h.svc.enqueue(pushJob{userID: evil.ID, payload: pushPayload{Title: "x", Kind: "test"}, done: done})
		select {
		case <-done:
			dropped++
		default:
		}
	}
	if dropped != 2*pushWorkers-maxUserJobs {
		t.Fatalf("%d of %d jobs of one user dropped, want all but %d", dropped, 2*pushWorkers, maxUserJobs)
	}
	eventually(t, "the slow devices to be pushed to in parallel", func() bool { return h.hit("/slow") == maxUserJobs*maxDevices })

	var res pushResult
	start := time.Now()
	if st := cu.Post("/api/notifications/push/test", nil, &res); st != 200 || res.Sent != 1 || time.Since(start) > 2*time.Second {
		t.Fatalf("another user's push: %d %+v after %v", st, res, time.Since(start))
	}
}

func TestAlertPushToAdmins(t *testing.T) {
	h := start(t, testHooks{})
	h.env.Domain("uplance.test")
	a := h.env.Admin("boss@uplance.test", pw)
	u := h.env.User("joe@uplance.test", pw)
	ca := h.env.Login(a.Email, pw)
	cu := h.env.Login(u.Email, pw)
	ca.Post("/api/notifications/push/subscriptions", newSub(t, h.srv.URL+"/ok"), nil)
	cu.Post("/api/notifications/push/subscriptions", newSub(t, h.srv.URL+"/user"), nil)
	if _, err := h.svc.raise(context.Background(), Alert{Kind: KindCertExpiring, Title: "TLS certificate expires in 3 days", Link: "/admin/diagnostics"}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "alert push", func() bool { return h.hit("/ok") == 1 })
	if ps := h.pushesFor(a.ID); len(ps) != 1 || ps[0].Kind != "alert" || ps[0].URL != "/admin/diagnostics" {
		t.Fatalf("admin pushes: %+v", ps)
	}
	if len(h.pushesFor(u.ID)) != 0 {
		t.Fatal("user got an admin alert")
	}
}

func TestNonGlobalAddressesRefused(t *testing.T) {
	for addr, want := range map[string]bool{"127.0.0.1": false, "10.1.2.3": false, "192.168.1.1": false, "::1": false,
		"fd00::1": false, "169.254.169.254": false, "::ffff:127.0.0.1": false, "142.250.74.10": true, "2a00:1450:4001::1": true} {
		if got := isGlobal(netip.MustParseAddr(addr)); got != want {
			t.Errorf("isGlobal(%s) = %v", addr, got)
		}
	}
	if err := refuseNonGlobal("tcp", "127.0.0.1:443", nil); err == nil {
		t.Error("loopback dial allowed")
	}
	// Without test hooks only https endpoints are accepted.
	s := &service{}
	k, _ := ecdh.P256().GenerateKey(rand.Reader)
	p := base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes())
	a := base64.RawURLEncoding.EncodeToString(make([]byte, 16))
	if bad := s.validateSubscription("http://push.example/x", p, a); bad["endpoint"] == "" {
		t.Error("http endpoint accepted")
	}
	for _, e := range []string{"https://127.0.0.1/x", "https://[::1]/x", "https://93.184.215.14/x", "https://push.example:25/x"} {
		if bad := s.validateSubscription(e, p, a); bad["endpoint"] == "" {
			t.Errorf("%s accepted", e)
		}
	}
	if bad := s.validateSubscription("https://fcm.googleapis.com:443/fcm/send/abc", p, a); len(bad) != 0 {
		t.Errorf("valid subscription refused: %v", bad)
	}
	if bad := s.validateSubscription("https://fcm.googleapis.com/fcm/send/abc", p, a); len(bad) != 0 {
		t.Errorf("valid subscription refused: %v", bad)
	}
}

// A push endpoint registered by one user cannot be taken over by another
// (re-audit L8): the subscription keeps its owner and keys, the second
// registration is refused. The owner can register it again (new keys).
func TestPushSubscriptionNotTakenOver(t *testing.T) {
	h := start(t, testHooks{})
	h.env.Domain("uplance.test")
	u := h.env.User("joe@uplance.test", pw)
	other := h.env.User("ann@uplance.test", pw)
	c := h.env.Login(u.Email, pw)
	co := h.env.Login(other.Email, pw)
	ctx := context.Background()
	endpoint := h.srv.URL + "/ok"
	owned := func() (uid int64, p256dh string) {
		t.Helper()
		if err := h.env.App.Store.Reader().QueryRowContext(ctx, `SELECT user_id, p256dh FROM notify_push_subs WHERE endpoint = ?`,
			endpoint).Scan(&uid, &p256dh); err != nil {
			t.Fatal(err)
		}
		return uid, p256dh
	}

	var d DeviceDTO
	sub := newSub(t, endpoint)
	if st := c.Post("/api/notifications/push/subscriptions", sub, &d); st != 200 {
		t.Fatalf("subscribe: %d", st)
	}
	_, keyA := owned()

	var apiErr apptest.APIError
	if st := co.Do("POST", "/api/notifications/push/subscriptions", newSub(t, endpoint), nil, &apiErr); st != 409 {
		t.Fatalf("foreign subscribe of a taken endpoint: %d %+v", st, apiErr)
	}
	if uid, key := owned(); uid != u.ID || key != keyA {
		t.Fatalf("endpoint taken over: owner %d (want %d), keys changed %v", uid, u.ID, key != keyA)
	}

	again := newSub(t, endpoint)
	var d2 DeviceDTO
	if st := c.Post("/api/notifications/push/subscriptions", again, &d2); st != 200 || d2.ID != d.ID {
		t.Fatalf("owner re-subscribe: %d %+v (first %+v)", st, d2, d)
	}
	if uid, key := owned(); uid != u.ID || key != again["keys"].(map[string]string)["p256dh"] {
		t.Fatalf("owner re-subscribe not stored: owner %d", uid)
	}
}

// Sealing that takes a user far over the contacts storage limit becomes an
// alert with sizes only (internal/dav sealjob.go publishes it).
func TestDAVOverLimitAlert(t *testing.T) {
	h := start(t, testHooks{})
	h.env.Domain("uplance.test")
	boss := h.env.Admin("boss@uplance.test", pw)
	u := h.env.User("joe@uplance.test", pw)
	h.env.App.Bus.Publish(events.Event{Type: "dav.over_limit", UserID: boss.ID,
		Data: map[string]any{"userId": u.ID, "bytes": int64(320 << 20), "limit": int64(200 << 20)}})
	eventually(t, "alert", func() bool { n, _ := alertCount(t, h, "dav.over_limit"); return n == 1 })
	var page alertPage
	if st := h.env.Login(boss.Email, pw).Get("/api/admin/notifications", &page); st != 200 || len(page.Items) != 1 {
		t.Fatalf("list: %d %+v", st, page)
	}
	al := page.Items[0]
	if !strings.Contains(al.Title, "joe@uplance.test") || !strings.Contains(al.Body, "335544320 bytes") ||
		!strings.Contains(al.Body, "209715200 bytes") || al.Link != "/admin/users/"+jsonInt(u.ID) {
		t.Fatalf("alert: %+v", al)
	}
}

// The booking pause alert is mailed in each recipient's language (German
// unless the account chose English); a mail with an English-only alert in
// it stays English.
func TestBookingPausedAlertInRecipientsLanguage(t *testing.T) {
	h := start(t, testHooks{})
	h.env.Domain("uplance.test")
	boss := h.env.Admin("boss@uplance.test", pw)
	ann := h.env.Admin("ann@uplance.test", pw)
	joe := h.env.User("joe@uplance.test", pw)
	ctx := context.Background()
	if err := h.env.App.Store.SetUserSetting(ctx, ann.ID, "web.language", "en"); err != nil {
		t.Fatal(err)
	}
	h.env.App.Bus.Publish(events.Event{Type: "booking.paused", UserID: boss.ID, Data: map[string]any{"userId": joe.ID, "bounces": 6}})
	eventually(t, "alert mails", func() bool { return len(h.out.sent()) == 2 })
	subjects := map[string]string{}
	for _, m := range h.out.sent() {
		subjects[m.To] = m.Subject
	}
	if s := subjects["boss@uplance.test"]; s != "[Uplance Mail] Warnung: Buchungsseiten nach Rückläufern pausiert" {
		t.Errorf("German subject: %q", s)
	}
	if s := subjects["ann@uplance.test"]; s != "[Uplance Mail] Warning: Booking pages paused after bounces" {
		t.Errorf("English subject: %q", s)
	}

	ps := []pendingAlert{{Severity: Warning, Title: "Booking pages paused after bounces", Body: "6 times", TitleDE: "Buchungsseiten pausiert", BodyDE: "6-mal"},
		{Severity: Critical, Title: "Disk space low"}}
	if subj, body := h.svc.renderMail(ps[:1], false, "de"); !strings.Contains(subj, "Buchungsseiten pausiert") || !strings.Contains(body, "6-mal") {
		t.Errorf("German mail: %q %q", subj, body)
	}
	if subj, body := h.svc.renderMail(ps, false, "de"); subj != "[Uplance Mail] 2 alerts" || !strings.Contains(body, "Booking pages paused") {
		t.Errorf("mixed mail: %q %q", subj, body)
	}
	if subj, _ := h.svc.renderMail(ps[:1], true, "de"); subj != "[Uplance Mail] Tägliche Zusammenfassung: 1 Meldung" {
		t.Errorf("German digest: %q", subj)
	}
}
