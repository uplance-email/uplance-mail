// Package e2e_test runs the complete server — core plus every feature
// module linked by internal/features — and drives it from the outside only:
// SMTP in, HTTP API out. It must stay green while features are filled in.
package e2e_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-smtp"

	"uplancemail/internal/app"
	"uplancemail/internal/apptest"
	"uplancemail/internal/config"
	_ "uplancemail/internal/features"
)

const password = "correct horse battery staple"

func rawMessage(subject, body string) string {
	return "From: Bob Remote <bob@remote.test>\r\n" +
		"To: Alice <alice@example.test>\r\n" +
		"Subject: " + subject + "\r\n" +
		"Date: Tue, 24 Nov 2026 10:00:00 +0000\r\n" +
		"Message-ID: <" + strings.ReplaceAll(strings.ToLower(subject), " ", "-") + "@remote.test>\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"\r\n" + body + "\r\n"
}

type messageItem struct {
	ID        int64  `json:"id"`
	MailboxID int64  `json:"mailboxId"`
	Subject   string `json:"subject"`
	Preview   string `json:"preview"`
	Seen      bool   `json:"seen"`
	From      []struct {
		Name  string `json:"name"`
		Email string `json:"email"`
	} `json:"from"`
}

type messagePage struct {
	Items      []messageItem `json:"items"`
	NextCursor *string       `json:"nextCursor"`
}

func TestReceiveAndRead(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	env.User("alice@example.test", password)
	env.User("carol@example.test", password)

	// Every planned module is linked and initialized.
	linked := map[string]bool{}
	for _, m := range app.Modules() {
		linked[m.Name] = true
	}
	for _, name := range []string{"accounts", "admin", "domains", "imap", "inbound", "outbound", "rules", "webmail"} {
		if !linked[name] {
			t.Errorf("module %q is not linked", name)
		}
	}

	// --- a remote server delivers over SMTP with STARTTLS
	c, err := smtp.DialStartTLS(env.App.SMTPAddr(), env.TLSClientConfig())
	if err != nil {
		t.Fatalf("dial inbound smtp: %v", err)
	}
	defer c.Close()
	if err := c.Hello("mx.remote.test"); err != nil {
		t.Fatal(err)
	}
	if err := c.SendMail("bob@remote.test", []string{"alice@example.test"}, strings.NewReader(rawMessage("Hello Alice", "First message, with ünïcödé."))); err != nil {
		t.Fatalf("delivery refused: %v", err)
	}
	// Same connection: recipients we must not accept.
	if err := c.Mail("bob@remote.test", nil); err != nil {
		t.Fatal(err)
	}
	for rcpt, want := range map[string]int{"nobody@example.test": 550, "someone@not-ours.test": 550} {
		var se *smtp.SMTPError
		if err := c.Rcpt(rcpt, nil); !errors.As(err, &se) || se.Code != want {
			t.Errorf("RCPT %s: want %d, got %v", rcpt, want, err)
		}
	}
	c.Quit()
	if err := env.SMTPSend("bob@remote.test", []string{"alice@example.test", "carol@example.test"}, rawMessage("Second one", "For both of you.")); err != nil {
		t.Fatalf("second delivery: %v", err)
	}

	// --- the web client
	anon := env.Client()
	var health struct{ Status string }
	if s := anon.Get("/api/health", &health); s != 200 || health.Status != "ok" {
		t.Fatalf("health: %d %+v", s, health)
	}
	var apiErr apptest.APIError
	if s := anon.Do("GET", "/api/messages", nil, nil, &apiErr); s != 401 || apiErr.Error.Code != "unauthorized" {
		t.Fatalf("anonymous list: %d %+v", s, apiErr)
	}

	alice := env.Login("alice@example.test", password)
	var me struct {
		User struct {
			Email     string `json:"email"`
			UsedBytes int64  `json:"usedBytes"`
		} `json:"user"`
		CSRFToken string `json:"csrfToken"`
	}
	if s := alice.Get("/api/me", &me); s != 200 || me.User.Email != "alice@example.test" || me.CSRFToken == "" || me.User.UsedBytes == 0 {
		t.Fatalf("me: %d %+v", s, me)
	}

	var boxes struct {
		Items []struct {
			ID         int64  `json:"id"`
			Name       string `json:"name"`
			SpecialUse string `json:"specialUse"`
			Total      int    `json:"total"`
			Unseen     int    `json:"unseen"`
		} `json:"items"`
	}
	if s := alice.Get("/api/mailboxes", &boxes); s != 200 || len(boxes.Items) < 6 {
		t.Fatalf("mailboxes: %d %+v", s, boxes)
	}
	if in := boxes.Items[0]; in.Name != "INBOX" || in.SpecialUse != "inbox" || in.Total != 2 || in.Unseen != 2 {
		t.Fatalf("inbox counters: %+v", in)
	}

	var page messagePage
	if s := alice.Get("/api/messages?mailbox=inbox&limit=1", &page); s != 200 || len(page.Items) != 1 || page.NextCursor == nil {
		t.Fatalf("first page: %d %+v", s, page)
	}
	newest := page.Items[0]
	if newest.Subject != "Second one" || newest.Seen || len(newest.From) != 1 || newest.From[0].Email != "bob@remote.test" {
		t.Fatalf("newest message: %+v", newest)
	}
	var page2 messagePage
	if s := alice.Get("/api/messages?mailbox=inbox&limit=1&cursor="+*page.NextCursor, &page2); s != 200 || len(page2.Items) != 1 ||
		page2.Items[0].Subject != "Hello Alice" || page2.NextCursor != nil {
		t.Fatalf("second page: %d %+v", s, page2)
	}
	if !strings.Contains(page2.Items[0].Preview, "ünïcödé") {
		t.Errorf("preview: %q", page2.Items[0].Preview)
	}

	var detail struct {
		messageItem
		Text      string `json:"text"`
		MessageID string `json:"messageId"`
	}
	if s := alice.Get("/api/messages/"+itoa(page2.Items[0].ID), &detail); s != 200 || !strings.Contains(detail.Text, "First message") ||
		detail.MessageID != "hello-alice@remote.test" {
		t.Fatalf("detail: %d %+v", s, detail)
	}

	// Mail is private: carol has her copy of the second message only, and
	// cannot read alice's messages by id.
	carol := env.Login("carol@example.test", password)
	var carolPage messagePage
	if s := carol.Get("/api/messages", &carolPage); s != 200 || len(carolPage.Items) != 1 || carolPage.Items[0].Subject != "Second one" {
		t.Fatalf("carol's inbox: %d %+v", s, carolPage)
	}
	if s := carol.Get("/api/messages/"+itoa(newest.ID), nil); s != 404 {
		t.Fatalf("carol read alice's message: HTTP %d", s)
	}

	// --- the web UI itself is served (embedded build or placeholder)
	resp, err := http.Get(env.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	html, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(html), "Uplance Mail") {
		t.Fatalf("GET /: %d %.200s", resp.StatusCode, html)
	}
}

// A restart keeps everything: same data directory, new process state.
func TestRestartKeepsData(t *testing.T) {
	dir := t.TempDir()
	start := func() *apptest.Env {
		return apptest.Start(t, apptest.WithConfig(func(cfg *config.Config) { cfg.DataDir = dir }))
	}
	env := start()
	env.Domain("example.test")
	env.User("alice@example.test", password)
	if err := env.SMTPSend("bob@remote.test", []string{"alice@example.test"}, rawMessage("Persistent", "still here")); err != nil {
		t.Fatal(err)
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := env.App.Shutdown(sctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}

	env = start()
	var page messagePage
	if s := env.Login("alice@example.test", password).Get("/api/messages", &page); s != 200 || len(page.Items) != 1 || page.Items[0].Subject != "Persistent" {
		t.Fatalf("after restart: %d %+v", s, page)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
