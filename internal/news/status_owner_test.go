package news_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/apptest"
	"uplancemail/internal/news"
	"uplancemail/internal/store"
)

// Re-audit H1, M2, L2-L5: checks a user can drive, the caps on automatic
// posts, the HTTPS web check and the channel safeguards.

func execSQL(t *testing.T, f *fixture, q string, args ...any) {
	t.Helper()
	err := f.env.App.Store.Write(context.Background(), func(tx *store.Tx) error {
		_, err := tx.ExecContext(context.Background(), q, args...)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// outboundTables creates the columns of internal/outbound's queue that the
// queue check reads (the outbound module is not linked into this test: its
// neighbours do not stop cleanly when one test starts two servers).
func outboundTables(t *testing.T, f *fixture) {
	execSQL(t, f, `CREATE TABLE outbound_messages (id INTEGER PRIMARY KEY, kind TEXT NOT NULL, user_id INTEGER NOT NULL DEFAULT 0,
		mail_from TEXT NOT NULL, size INTEGER NOT NULL, pending INTEGER NOT NULL, created_at INTEGER NOT NULL, hold TEXT NOT NULL DEFAULT '')`)
	execSQL(t, f, `CREATE TABLE outbound_rcpts (id INTEGER PRIMARY KEY, message_id INTEGER NOT NULL, rcpt TEXT NOT NULL, domain TEXT NOT NULL,
		status TEXT NOT NULL DEFAULT 'queued', attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at INTEGER NOT NULL,
		last_attempt_at INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '', done_at INTEGER NOT NULL DEFAULT 0)`)
}

func incidentCount(f *fixture) int {
	var n int
	_ = f.env.App.Store.Reader().QueryRow(`SELECT COUNT(*) FROM news_incidents`).Scan(&n)
	return n
}

// ticks runs the checks long enough to open an incident (fail_minutes = 10).
func ticks() {
	t0 := time.Now()
	news.Tick(t0)
	news.Tick(t0.Add(10 * time.Minute))
	news.WaitBackground()
}

// A message held by the outbound spam filter is never attempted by the
// scheduler, so it is not "overdue" and opens nothing.
func TestQueueCheckIgnoresHeldMessage(t *testing.T) {
	f := setup(t, botEnv(), httpsURL())
	outboundTables(t, f)
	news.UseRealProbe("queue")
	sub := time.Now().Add(-31 * time.Minute).UnixMilli()
	execSQL(t, f, `INSERT INTO outbound_messages (kind, user_id, mail_from, size, pending, created_at, hold) VALUES ('user', 2, 'user@uplance.test', 10, 1, ?, 'held')`, sub)
	execSQL(t, f, `INSERT INTO outbound_rcpts (message_id, rcpt, domain, next_attempt_at) VALUES (1, 'x@example.org', 'example.org', ?)`, sub)
	if err := news.RunRealProbe("queue"); err != nil {
		t.Fatalf("queue check fails on a held message: %v", err)
	}
	ticks()
	if n, posts := incidentCount(f), groupPosts(f.fake.take()); n != 0 || len(posts) != 0 {
		t.Fatalf("held message: %d incidents, posts %q", n, posts)
	}
}

// failing inserts one message from user with a recipient at each domain that
// failed three times in the last hour (451) and is due again soon.
func failing(t *testing.T, f *fixture, user int, domains ...string) {
	t.Helper()
	now := time.Now().UnixMilli()
	var id int64
	err := f.env.App.Store.Write(context.Background(), func(tx *store.Tx) error {
		res, err := tx.ExecContext(context.Background(), `INSERT INTO outbound_messages (kind, user_id, mail_from, size, pending, created_at)
			VALUES ('user', ?, 'user@uplance.test', 10, ?, ?)`, user, len(domains), now)
		if err == nil {
			id, err = res.LastInsertId()
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range domains {
		execSQL(t, f, `INSERT INTO outbound_rcpts (message_id, rcpt, domain, attempts, next_attempt_at, last_attempt_at, last_error)
			VALUES (?, ?, ?, 3, ?, ?, '451 4.7.1 try again later')`, id, "x@"+d, d, now+int64(20*time.Minute/time.Millisecond), now)
	}
}

// One user mailing five domains of their own that answer 451 is not an outage.
func TestQueueCheckOneSenderIsNoOutage(t *testing.T) {
	f := setup(t, botEnv(), httpsURL())
	outboundTables(t, f)
	news.UseRealProbe("queue")
	var ds []string
	for i := range 5 {
		ds = append(ds, fmt.Sprintf("attacker%d.example", i))
	}
	failing(t, f, 2, ds...)
	ticks()
	if n, posts := incidentCount(f), groupPosts(f.fake.take()); n != 0 || len(posts) != 0 {
		t.Fatalf("one sender: %d incidents, posts %q", n, posts)
	}
}

// When the queue really fails (several senders), the incident waits for the
// owner: not on /status, not posted, a DM with a publish link. Publishing
// puts it on /status and posts it.
func TestQueueIncidentWaitsForOwner(t *testing.T) {
	f := setup(t, botEnv(), httpsURL())
	if !news.NeedsOwner("queue") || !news.NeedsOwner("disk") {
		t.Fatal("queue and disk must wait for the owner")
	}
	for _, c := range []string{"smtp", "imap", "web", "tls"} {
		if news.NeedsOwner(c) {
			t.Fatalf("%s waits for the owner", c)
		}
	}
	outboundTables(t, f)
	news.UseRealProbe("queue")
	failing(t, f, 2, "a.example", "b.example")
	failing(t, f, 3, "c.example", "d.example")
	failing(t, f, 4, "e.example")
	ticks()
	cs := f.fake.take()
	if n := incidentCount(f); n != 1 {
		t.Fatalf("incidents: %d", n)
	}
	if posts := groupPosts(cs); len(posts) != 0 {
		t.Fatalf("posted publicly: %q", posts)
	}
	dms := ownerDMs(cs)
	if len(dms) != 1 || !strings.Contains(dms[0], "/admin/news/status?publish=") || !strings.Contains(dms[0], "Veröffentlichen") {
		t.Fatalf("owner DMs %q", dms)
	}
	var st statusDTO
	f.anon.Get("/api/public/status", &st)
	if st.state("outbound") != "ok" || len(st.Active) != 0 {
		t.Fatalf("unconfirmed incident on /status: %+v", st)
	}
	var id int64
	_ = f.env.App.Store.Reader().QueryRow(`SELECT id FROM news_incidents`).Scan(&id)
	var got struct {
		Public bool `json:"public"`
	}
	if code := f.user.Post(fmt.Sprintf("/api/admin/status/incidents/%d/publish", id), map[string]any{}, nil); code != http.StatusForbidden {
		t.Fatalf("user publish: %d", code)
	}
	if code := f.admin.Post(fmt.Sprintf("/api/admin/status/incidents/%d/publish", id), map[string]any{"channels": map[string]bool{"telegram": true}}, &got); code != 200 || !got.Public {
		t.Fatalf("publish: %d %+v", code, got)
	}
	news.WaitBackground()
	if posts := groupPosts(f.fake.take()); len(posts) != 1 || !strings.Contains(posts[0], "Outage: Sending mail") || germanText(posts[0]) {
		t.Fatalf("posts after publish %q", posts)
	}
	f.anon.Get("/api/public/status", &st)
	if st.state("outbound") != "degraded" || len(st.Active) != 1 {
		t.Fatalf("published incident not on /status: %+v", st)
	}
	if code := f.admin.Post(fmt.Sprintf("/api/admin/status/incidents/%d/publish", id), map[string]any{}, nil); code != http.StatusConflict {
		t.Fatalf("publish twice: %d", code)
	}
}

// Any check marked as user-driven never posts, whatever status.auto_publish says.
func TestOwnerCheckNeverPostsPublicly(t *testing.T) {
	f := setup(t, botEnv(), httpsURL())
	news.SetOwnerProbe("disk", []string{"inbound"}, func(context.Context) error { return errors.New("low disk space") })
	ticks()
	cs := f.fake.take()
	if n := incidentCount(f); n != 1 || len(groupPosts(cs)) != 0 || len(ownerDMs(cs)) != 1 {
		t.Fatalf("disk: %d incidents, posts %q, DMs %q", n, groupPosts(cs), ownerDMs(cs))
	}
	var st statusDTO
	f.anon.Get("/api/public/status", &st)
	if st.state("inbound") != "ok" {
		t.Fatalf("unconfirmed incident on /status: %+v", st)
	}
}

// At most one automatic post per check in 24 h and three in all; past the
// cap the incident is on /status and the owner is told.
func TestAutoPostCap(t *testing.T) {
	f := setup(t, botEnv(), httpsURL())
	base := 0
	cycle := func(name string) (posts, dms []string) {
		failing := true
		news.SetProbe(name, []string{"inbound"}, func(context.Context) error {
			if failing {
				return errors.New("down")
			}
			return nil
		})
		t0 := time.Now().Add(time.Duration(base) * time.Minute)
		base += 100
		news.Tick(t0)
		news.Tick(t0.Add(10 * time.Minute))
		failing = false
		news.Tick(t0.Add(11 * time.Minute))
		news.Tick(t0.Add(16 * time.Minute))
		news.WaitBackground()
		cs := f.fake.take()
		for _, p := range groupPosts(cs) {
			if strings.HasPrefix(p, "<b>Outage") {
				posts = append(posts, p)
			}
		}
		return posts, ownerDMs(cs)
	}
	for i, c := range []struct {
		check string
		post  bool
	}{{"smtp", true}, {"smtp", false}, {"imap", true}, {"web", true}, {"tls", false}} {
		posts, dms := cycle(c.check)
		if (len(posts) == 1) != c.post || len(posts) > 1 {
			t.Fatalf("step %d (%s): posts %q", i, c.check, posts)
		}
		// The owner DMs run in the background: "behoben" may come first.
		if !c.post && !slices.ContainsFunc(dms, func(d string) bool { return strings.Contains(d, "Tageslimit") }) {
			t.Fatalf("step %d (%s): owner DMs %q", i, c.check, dms)
		}
	}
	if n := incidentCount(f); n != 5 {
		t.Fatalf("incidents: %d", n)
	}
}

// The web check asks the listener that serves the app: with native HTTPS
// the HTTPS listener on loopback, without following the redirect.
func TestWebCheckBothModes(t *testing.T) {
	_ = setup(t, botEnv(), httpsURL())
	if err := news.RunRealProbe("web"); err != nil {
		t.Fatalf("plain mode: %v", err)
	}
	t.Cleanup(news.SetTestHooks(newFake(t), nil))
	_ = apptest.Start(t, apptest.WithEnv(app.EnvHTTPSAddr, "127.0.0.1:0"), httpsURL())
	if err := news.RunRealProbe("web"); err != nil {
		t.Fatalf("native HTTPS mode: %v", err)
	}
}

func TestWebProbeRedirects(t *testing.T) {
	redirect := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.invalid/api/health", http.StatusMovedPermanently)
	})
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	tlsRedirect := httptest.NewTLSServer(redirect)
	defer tlsRedirect.Close()
	tlsOK := httptest.NewTLSServer(ok)
	defer tlsOK.Close()
	plainRedirect := httptest.NewServer(redirect)
	defer plainRedirect.Close()
	if err := news.WebProbe(tlsOK.URL+"/api/health", "mail.test", false); err != nil {
		t.Fatalf("https 200: %v", err)
	}
	if err := news.WebProbe(tlsRedirect.URL+"/api/health", "mail.test", false); err == nil {
		t.Fatal("https redirect counted as up")
	}
	if err := news.WebProbe(plainRedirect.URL+"/api/health", "", true); err != nil {
		t.Fatalf("plain redirect in front of HTTPS: %v", err)
	}
	if err := news.WebProbe(plainRedirect.URL+"/api/health", "", false); err == nil {
		t.Fatal("plain redirect counted as up without HTTPS")
	}
}
