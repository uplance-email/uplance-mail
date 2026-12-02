package logs_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-smtp"

	_ "uplancemail/internal/logs"
	_ "uplancemail/internal/outbound"

	"uplancemail/internal/apptest"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

const pw = "correct horse battery"

type delivery struct {
	ID        int64           `json:"id"`
	Direction string          `json:"direction"`
	Status    string          `json:"status"`
	Stage     string          `json:"stage"`
	Check     string          `json:"check"`
	Code      int             `json:"code"`
	HELO      string          `json:"helo"`
	MailFrom  string          `json:"mailFrom"`
	Rcpts     []string        `json:"rcpts"`
	MessageID string          `json:"messageId"`
	Size      int64           `json:"size"`
	SessionID string          `json:"sessionId"`
	Detail    json.RawMessage `json:"detail"`
}

type activity struct {
	ID        int64           `json:"id"`
	Count     int             `json:"count"`
	Action    string          `json:"action"`
	Protocol  string          `json:"protocol"`
	UserAgent string          `json:"userAgent"`
	Detail    json.RawMessage `json:"detail"`
	ByAdmin   bool            `json:"byAdmin"`
}

type page[T any] struct {
	Items      []T     `json:"items"`
	NextCursor *string `json:"nextCursor"`
}

// eventually polls until ok returns true (the logger flushes once a second).
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(12 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func start(t *testing.T) (*apptest.Env, *apptest.Client) {
	t.Helper()
	env := apptest.Start(t)
	env.Domain("uplance.test")
	env.Admin("root@uplance.test", pw)
	return env, env.Login("root@uplance.test", pw)
}

func TestInboundTransactionsLogged(t *testing.T) {
	env, root := start(t)
	ann := env.User("ann@uplance.test", pw)
	msg := "From: x@remote.test\r\nTo: ann@uplance.test\r\nSubject: hi\r\nMessage-ID: <abc123@remote.test>\r\n\r\nHello\r\n"
	if err := env.SMTPSend("x@remote.test", []string{"ann@uplance.test"}, msg); err != nil {
		t.Fatal(err)
	}
	var se *smtp.SMTPError
	if err := env.SMTPSend("x@remote.test", []string{"nobody@uplance.test"}, msg); !errors.As(err, &se) || se.Code != 550 {
		t.Fatalf("unknown recipient: %v", err)
	}

	var p page[delivery]
	eventually(t, "delivered row", func() bool {
		root.Get("/api/admin/logs/delivery?address=ann@uplance.test&role=to&status=delivered", &p)
		return len(p.Items) == 1
	})
	d := p.Items[0]
	if d.Direction != "in" || d.Stage != "delivery" || d.MessageID != "abc123@remote.test" || d.MailFrom != "x@remote.test" ||
		d.Size == 0 || d.SessionID == "" || d.Detail != nil {
		t.Fatalf("row = %+v", d)
	}
	// The connecting server's address is not logged.
	var rawList json.RawMessage
	root.Get("/api/admin/logs/delivery", &rawList)
	if strings.Contains(string(rawList), "127.0.0.1") || strings.Contains(string(rawList), "remoteIp") {
		t.Fatalf("delivery log keeps the remote address: %s", rawList)
	}
	var det struct {
		Entry   delivery   `json:"entry"`
		Related []delivery `json:"related"`
	}
	root.Get("/api/admin/logs/delivery/"+strconv.FormatInt(d.ID, 10), &det)
	var dd struct {
		Deliveries []struct {
			UserID  int64  `json:"userId"`
			Mailbox string `json:"mailbox"`
		} `json:"deliveries"`
	}
	if err := json.Unmarshal(det.Entry.Detail, &dd); err != nil || len(dd.Deliveries) != 1 || dd.Deliveries[0].UserID != ann.ID ||
		dd.Deliveries[0].Mailbox != "INBOX" || det.Entry.HELO != "remote.test" {
		t.Fatalf("detail = %s (%v), %+v", det.Entry.Detail, err, det.Entry)
	}

	eventually(t, "rejected row", func() bool {
		root.Get("/api/admin/logs/delivery?direction=in&status=rejected", &p)
		return len(p.Items) == 1
	})
	if r := p.Items[0]; r.Stage != "rcpt" || r.Check != "recipient" || r.Code != 550 || len(r.Rcpts) != 1 || r.Rcpts[0] != "nobody@uplance.test" {
		t.Fatalf("rejected = %+v", r)
	}
	// Other filters.
	for q, want := range map[string]int{
		"?msgid=<abc123@remote.test>": 1, "?address=@remote.test&role=from": 2, "?address=uplance.test": 2,
		"?from=2000-01-01&to=2000-01-02": 0, "?direction=out": 0,
	} {
		root.Get("/api/admin/logs/delivery"+q, &p)
		if len(p.Items) != want {
			t.Errorf("%s: %d rows, want %d", q, len(p.Items), want)
		}
	}
	var e apptest.APIError
	if code := root.Do(http.MethodGet, "/api/admin/logs/delivery?status=bogus", nil, nil, &e); code != http.StatusUnprocessableEntity {
		t.Errorf("bad status filter: HTTP %d", code)
	}
	// Paging.
	root.Get("/api/admin/logs/delivery?limit=1", &p)
	if len(p.Items) != 1 || p.NextCursor == nil {
		t.Fatalf("page 1 = %+v", p)
	}
	first := p.Items[0].ID
	root.Get("/api/admin/logs/delivery?limit=1&cursor="+*p.NextCursor, &p)
	if len(p.Items) != 1 || p.Items[0].ID >= first {
		t.Fatalf("page 2 = %+v", p)
	}

	// Received counter for the user.
	annC := env.Login("ann@uplance.test", pw)
	var st struct {
		Days []struct {
			Day      string `json:"day"`
			Received int    `json:"received"`
		} `json:"days"`
	}
	annC.Get("/api/logs/stats?days=7", &st)
	if len(st.Days) != 7 || st.Days[6].Received != 1 || st.Days[6].Day != time.Now().UTC().Format(time.DateOnly) {
		t.Fatalf("stats = %+v", st)
	}
}

func TestLoginActivity(t *testing.T) {
	env, root := start(t)
	ann := env.User("ann@uplance.test", pw)
	env.User("bob@uplance.test", pw)

	annC := env.Login("ann@uplance.test", pw)
	anon := env.Client()
	var e apptest.APIError
	if code := anon.Do(http.MethodPost, "/api/auth/login", map[string]string{"email": "ann@uplance.test", "password": "wrong password!"}, nil, &e); code != http.StatusUnauthorized {
		t.Fatalf("bad login: HTTP %d", code)
	}
	// The first half of a switch to sign-in v2 (auth key alone for a v1
	// account, 409) is not shown as a failed sign-in.
	if code := anon.Do(http.MethodPost, "/api/auth/login", map[string]any{"email": "ann@uplance.test", "authKey": make([]byte, 32)}, nil, &e); code != http.StatusConflict || e.Error.Code != "password_required" {
		t.Fatalf("auth key alone for a v1 account: HTTP %d %+v", code, e)
	}
	ctx := context.Background()
	for range 2 {
		if _, err := env.App.Auth.AuthenticateProtocol(ctx, "imap", "ann@uplance.test", pw, "198.51.100.7"); err != nil {
			t.Fatal(err)
		}
	}

	var p page[activity]
	eventually(t, "login rows", func() bool {
		annC.Get("/api/logs/activity?type=logins", &p)
		return len(p.Items) == 3
	})
	got := map[string]activity{}
	for _, a := range p.Items {
		got[a.Action+"/"+a.Protocol] = a
	}
	if a := got["login/web"]; a.UserAgent == "" {
		t.Errorf("web login = %+v", a)
	}
	if a := got["login/imap"]; a.Count != 2 {
		t.Errorf("imap login = %+v", a)
	}
	var rawAct json.RawMessage
	annC.Get("/api/logs/activity", &rawAct)
	if strings.Contains(string(rawAct), "198.51.100.7") || strings.Contains(string(rawAct), "127.0.0.1") || strings.Contains(string(rawAct), `"ip"`) {
		t.Errorf("activity shows client addresses: %s", rawAct)
	}
	if a := got["login_failed/web"]; a.Count != 1 || string(a.Detail) != `{"reason":"invalid_credentials"}` {
		t.Errorf("failed login = %+v %s", a, a.Detail)
	}

	// Another user sees only their own activity and cannot use admin routes.
	bobC := env.Login("bob@uplance.test", pw)
	eventually(t, "bob's login", func() bool {
		bobC.Get("/api/logs/activity", &p)
		return len(p.Items) == 1
	})
	if p.Items[0].Action != "login" {
		t.Fatalf("bob sees %+v", p.Items)
	}
	annPath := "/api/admin/logs/users/" + strconv.FormatInt(ann.ID, 10)
	for _, path := range []string{annPath + "/activity", annPath + "/stats", "/api/admin/logs/delivery", "/api/admin/logs/delivery/1", "/api/admin/logs/settings"} {
		if code := bobC.Get(path, nil); code != http.StatusForbidden {
			t.Errorf("user GET %s: HTTP %d", path, code)
		}
		if code := anon.Get(path, nil); code != http.StatusUnauthorized {
			t.Errorf("anonymous GET %s: HTTP %d", path, code)
		}
	}
	if code := anon.Get("/api/logs/activity", nil); code != http.StatusUnauthorized {
		t.Errorf("anonymous own activity: HTTP %d", code)
	}

	// The admin view of ann, paged.
	root.Get(annPath+"/activity?type=logins&limit=2", &p)
	if len(p.Items) != 2 || p.NextCursor == nil {
		t.Fatalf("admin page 1 = %+v", p)
	}
	root.Get(annPath+"/activity?type=logins&limit=2&cursor="+*p.NextCursor, &p)
	if len(p.Items) != 1 || p.NextCursor != nil {
		t.Fatalf("admin page 2 = %+v", p)
	}
	if code := root.Get("/api/admin/logs/users/99999/activity", nil); code != http.StatusNotFound {
		t.Errorf("unknown user: HTTP %d", code)
	}

	// Audit entries become activity: an admin action on ann shows up for her.
	admin, err := env.App.Store.UserByEmail(ctx, "root@uplance.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := env.App.Store.Audit(ctx, store.AuditEntry{UserID: admin.ID, Actor: "web", Action: "user.password",
		Target: "ann@uplance.test"}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "audit row", func() bool {
		annC.Get("/api/logs/activity?type=security", &p)
		return len(p.Items) == 1
	})
	if a := p.Items[0]; a.Action != "user.password" || !a.ByAdmin {
		t.Fatalf("audit row for ann = %+v", a)
	}
}

func TestSettings(t *testing.T) {
	_, root := start(t)
	var s struct {
		RetentionDays         int `json:"retentionDays"`
		ActivityRetentionDays int `json:"activityRetentionDays"`
	}
	root.Get("/api/admin/logs/settings", &s)
	if s.RetentionDays != 7 || s.ActivityRetentionDays != 90 {
		t.Fatalf("defaults = %+v", s)
	}
	if code := root.Put("/api/admin/logs/settings", map[string]int{"retentionDays": 0}, nil); code != http.StatusUnprocessableEntity {
		t.Fatalf("retention 0: HTTP %d", code)
	}
	if code := root.Put("/api/admin/logs/settings", map[string]int{"retentionDays": 31}, nil); code != http.StatusUnprocessableEntity {
		t.Fatalf("retention 31 (cap 30): HTTP %d", code)
	}
	if code := root.Put("/api/admin/logs/settings", map[string]int{"retentionDays": 7}, &s); code != http.StatusOK || s.RetentionDays != 7 {
		t.Fatalf("set retention: HTTP %d %+v", code, s)
	}
}

func TestOutboundMirrored(t *testing.T) {
	env, root := start(t)
	ann := env.User("ann@uplance.test", pw)
	env.User("bob@uplance.test", pw)
	ctx := context.Background()
	raw := "From: ann@uplance.test\r\nTo: bob@uplance.test\r\nSubject: out\r\nMessage-ID: <out1@uplance.test>\r\n\r\nHi\r\n"
	prep, err := env.App.Store.PrepareMessage(ctx, strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer prep.Close()
	rec, err := env.App.Outbound.Submit(ctx, submit.Submission{Kind: submit.KindUser, UserID: ann.ID, MailFrom: "ann@uplance.test",
		Rcpts: []string{"bob@uplance.test"}, Message: prep, Source: "test", ClientIP: "192.0.2.44"})
	if err != nil {
		t.Fatal(err)
	}

	var p page[delivery]
	q := "/api/admin/logs/delivery?direction=out&queue=" + strconv.FormatInt(rec.ID, 10)
	eventually(t, "queued and local rows", func() bool {
		root.Get(q, &p)
		return len(p.Items) == 2
	})
	if p.Items[0].Status != "local" || p.Items[1].Status != "queued" || p.Items[1].MessageID != "out1@uplance.test" {
		t.Fatalf("rows = %+v", p.Items)
	}
	// The submitting client's address is neither logged nor queued.
	var rawEntry json.RawMessage
	root.Get("/api/admin/logs/delivery/"+strconv.FormatInt(p.Items[1].ID, 10), &rawEntry)
	if strings.Contains(string(rawEntry), "192.0.2.44") || strings.Contains(string(rawEntry), "remoteIp") {
		t.Fatalf("delivery log keeps the client address: %s", rawEntry)
	}
	var cols int
	if err := env.App.Store.Reader().QueryRow(`SELECT count(*) FROM pragma_table_info('outbound_messages') WHERE name = 'client_ip'`).Scan(&cols); err != nil || cols != 0 {
		t.Fatalf("outbound_messages.client_ip still exists (%v)", err)
	}
	var st struct {
		Days []struct {
			Received int `json:"received"`
			Sent     int `json:"sent"`
		} `json:"days"`
	}
	eventually(t, "counters", func() bool {
		root.Get("/api/admin/logs/users/"+strconv.FormatInt(ann.ID, 10)+"/stats?days=1", &st)
		return len(st.Days) == 1 && st.Days[0].Sent == 1
	})
	env.Login("bob@uplance.test", pw).Get("/api/logs/stats?days=1", &st)
	if st.Days[0].Received != 1 || st.Days[0].Sent != 0 {
		t.Fatalf("bob stats = %+v", st)
	}
}
