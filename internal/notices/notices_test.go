package notices_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/notices"
	_ "uplancemail/internal/outbound" // delivers the mailbox copies
	"uplancemail/internal/store"
)

const pw = "correct horse battery staple 42"

func add(t *testing.T, env *apptest.Env, n notices.Notice) int64 {
	t.Helper()
	var id int64
	if err := env.App.Store.Write(context.Background(), func(tx *store.Tx) error {
		var err error
		id, err = notices.Add(context.Background(), tx, n)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func count(t *testing.T, env *apptest.Env, q string, args ...any) int {
	t.Helper()
	var n int
	if err := env.App.Store.Reader().QueryRowContext(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	// Generous: under a full parallel test run the outbound queue can take
	// well over 10 s to deliver the mailbox copies (it did, flakily).
	deadline := time.Now().Add(45 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Every statement of reasons names the decision, its scope and duration,
// the facts, the use of automated means, the clause and the redress (DSA
// Art. 17(3)), in German and English, and never a message's content.
func TestStatementsHaveEveryPart(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	u := env.User("alice@example.test", pw)
	en := env.User("bob@example.test", pw)
	if err := env.App.Store.SetUserSetting(context.Background(), en.ID, "web.language", "en"); err != nil {
		t.Fatal(err)
	}
	facts := notices.Facts{At: time.Now(), Rcpts: 2, Domains: []string{"remote.test"}, Reasons: []string{notices.ReasonPhishing},
		Blocks: 3, WindowHours: 24, Alias: "quiet.fox@example.test", Cause: notices.CauseSpam, Email: "alice@example.test", Note: "Wiederholt Phishing."}
	for _, kind := range []string{notices.KindHeldRejected, notices.KindSendingSuspended, notices.KindAliasBlocked, notices.KindAccountSuspended} {
		for _, who := range []*store.User{u, en} {
			id := add(t, env, notices.Notice{UserID: who.ID, Kind: kind, Facts: facts})
			var lang, body string
			env.App.Store.Reader().QueryRowContext(context.Background(), `SELECT lang, body FROM notices_items WHERE id = ?`, id).Scan(&lang, &body)
			want := []string{"Umfang:", "Dauer:", "Sachverhalt:", "Automatisierte Mittel:", "/nutzungsbedingungen#", "Einspruch:",
				"außergerichtliche Streitbeilegung", "Art. 17", fmt.Sprintf("M-%d", id), "{base}/notices"}
			if who == en {
				want = []string{"Scope:", "Duration:", "Facts:", "Automated means:", "/terms#", "Complaint:", "out-of-court", "Article 17",
					fmt.Sprintf("M-%d", id)}
				if lang != "en" {
					t.Errorf("%s: language %q for an English account", kind, lang)
				}
			}
			for _, w := range want {
				if !strings.Contains(body, w) {
					t.Errorf("%s/%s lacks %q:\n%s", kind, lang, w, body)
				}
			}
		}
	}
	if _, err := notices.Add(context.Background(), nil, notices.Notice{Kind: "nope"}); err == nil {
		t.Error("a notice without an account was added")
	}
}

// The app lists one's own notices only, with links filled in; read marks
// work; the mailbox copy arrives, and an account suspension also goes to
// the confirmed recovery address.
func TestNoticesAPIAndMailbox(t *testing.T) {
	// A delivery attempt that fails under a loaded full test run is retried
	// after RETRY_MIN (5 minutes by default): retry within a second here, so
	// the test waits for the copies, not for the backoff.
	env := apptest.Start(t, apptest.WithEnv("UPLANCEMAIL_OUTBOUND_RETRY_MIN", "1s"),
		apptest.WithEnv("UPLANCEMAIL_OUTBOUND_POLL", "1s"))
	env.Domain("example.test")
	alice := env.User("alice@example.test", pw)
	env.User("bob@example.test", pw)
	rescue := env.User("rescue@example.test", pw)
	addr := rescue.Email
	if err := env.App.Store.UpdateUser(context.Background(), alice.ID, store.UserUpdate{RecoveryEmail: &addr}); err != nil {
		t.Fatal(err)
	}
	id := add(t, env, notices.Notice{UserID: alice.ID, Kind: notices.KindAccountSuspended, MailRecovery: true,
		Facts: notices.Facts{Email: alice.Email, Note: "Spam-Versand"}})

	c := env.Login("alice@example.test", pw)
	var page struct {
		Items  []notices.NoticeDTO
		Unread int
	}
	if s := c.Get("/api/notices", &page); s != 200 || len(page.Items) != 1 || page.Unread != 1 || page.Items[0].ID != id {
		t.Fatalf("list: %d %+v", s, page)
	}
	if b := page.Items[0].Body; strings.Contains(b, "{base}") || !strings.Contains(b, env.Cfg.PublicURL) || !strings.Contains(b, "Spam-Versand") {
		t.Errorf("body:\n%s", b)
	}
	var other struct{ Items []notices.NoticeDTO }
	bob := env.Login("bob@example.test", pw)
	if bob.Get("/api/notices", &other); len(other.Items) != 0 {
		t.Errorf("someone else's notices: %+v", other.Items)
	}
	if s := bob.Post(fmt.Sprintf("/api/notices/%d/read", id), nil, nil); s != 404 {
		t.Errorf("marking someone else's notice: %d", s)
	}
	if s := c.Post(fmt.Sprintf("/api/notices/%d/read", id), nil, nil); s != 204 {
		t.Errorf("read: %d", s)
	}
	if c.Get("/api/notices", &page); page.Unread != 0 || !page.Items[0].Read {
		t.Errorf("after read: %+v", page)
	}

	waitFor(t, "mailbox copies", func() bool {
		return count(t, env, `SELECT count(*) FROM notices_items WHERE id = ? AND mail_state = 'sent'`, id) == 1 &&
			count(t, env, `SELECT count(*) FROM outbound_rcpts r JOIN outbound_messages m ON m.id = r.message_id
				WHERE m.source = 'notice' AND r.status = 'delivered'`) == 2
	})
	for _, u := range []*store.User{alice, rescue} {
		if n := count(t, env, `SELECT count(*) FROM messages m JOIN mailboxes b ON b.id = m.mailbox_id
			WHERE b.user_id = ? AND b.special_use = 'inbox'`, u.ID); n != 1 {
			t.Errorf("%s inbox: %d", u.Email, n)
		}
	}
}
