package app_test

// This test exercises every seam a feature package plugs into, with fake
// implementations registered the same way real modules register: an inbound
// check, the rules stage, the submitter, HTTP routes at all three auth
// levels, a migration set and the event stream. If it breaks, the contract
// in docs/ARCHITECTURE.md broke.
//
// Only the core is linked here (no internal/features), so the fakes never
// collide with real implementations.

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/emersion/go-smtp"

	"uplancemail/internal/app"
	"uplancemail/internal/apptest"
	"uplancemail/internal/config"
	"uplancemail/internal/delivery"
	"uplancemail/internal/events"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/smtpin"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// ---- fake inbound check: connect + data stages

type connKey struct{}

type fakeCheck struct{}

func (fakeCheck) Name() string { return "fake" }

func (fakeCheck) CheckConnect(_ context.Context, s *smtpin.Session) smtpin.Decision {
	s.SetConn(connKey{}, "seen-at-connect") // must survive MAIL FROM
	return smtpin.Continue()
}

func (fakeCheck) CheckRcpt(_ context.Context, _ *smtpin.Session, rcpt smtpin.Recipient) smtpin.Decision {
	if strings.HasPrefix(rcpt.Address, "grey") {
		return smtpin.TempFail(451, smtp.EnhancedCode{4, 7, 1}, "Greylisted, try again")
	}
	return smtpin.Continue()
}

func (fakeCheck) CheckData(_ context.Context, m *smtpin.Message) smtpin.Decision {
	subject := m.Header.Get("Subject")
	conn, _ := m.Session.Get(connKey{}).(string)
	m.AddHeader("X-Fake-Check", "conn="+conn)
	m.RemoveHeader("Authentication-Results", func(v string) bool { return strings.HasPrefix(v, "mail.test;") })
	switch {
	case strings.Contains(subject, "REJECT"):
		return smtpin.Reject(550, smtp.EnhancedCode{5, 7, 1}, "Not wanted")
	case strings.Contains(subject, "SPAM"):
		m.MarkSpam(10, "fake=spam")
	case strings.Contains(subject, "PANIC"):
		panic("boom")
	}
	return smtpin.Continue()
}

// ---- fake rules stage

type fakeRules struct{ out submit.Submitter }

func (r fakeRules) Plan(_ context.Context, in delivery.RuleInput) (*delivery.Plan, error) {
	switch subject := in.Message.Meta.Subject; {
	case strings.Contains(subject, "to-folder"):
		return &delivery.Plan{Mailbox: "Filtered/Deep", Flags: store.FlagSeen, Keywords: []string{"filtered"}}, nil
	case strings.Contains(subject, "discard"):
		return &delivery.Plan{Discard: true}, nil
	case strings.Contains(subject, "autoreply"):
		return &delivery.Plan{After: func(ctx context.Context, tx *store.Tx, m *store.Message) error {
			_, err := r.out.SubmitTx(ctx, tx, submit.Submission{Kind: submit.KindSystem, UserID: in.User.ID,
				Rcpts: []string{in.MailFrom}, Message: in.Message, Source: "rules"})
			return err
		}}, nil
	case strings.Contains(subject, "rules-fail"):
		return &delivery.Plan{After: func(context.Context, *store.Tx, *store.Message) error { return errors.New("nope") }}, nil
	}
	return nil, nil
}

// ---- fake submitter

type fakeSubmitter struct {
	st *store.Store
	mu sync.Mutex
	// accepted submissions, recorded only when the transaction commits
	got []submit.Submission
}

func (f *fakeSubmitter) Submit(ctx context.Context, sub submit.Submission) (r submit.Receipt, err error) {
	err = f.st.Write(ctx, func(tx *store.Tx) error {
		r, err = f.SubmitTx(ctx, tx, sub)
		return err
	})
	return r, err
}

func (f *fakeSubmitter) SubmitTx(ctx context.Context, tx *store.Tx, sub submit.Submission) (submit.Receipt, error) {
	if len(sub.Rcpts) == 0 {
		return submit.Receipt{}, submit.ErrNoRecipients
	}
	blobID, err := tx.RetainBlob(ctx, sub.Message)
	if err != nil {
		return submit.Receipt{}, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO seamtest_queue (blob_id, rcpts) VALUES (?, ?)`, blobID, strings.Join(sub.Rcpts, ","))
	if err != nil {
		return submit.Receipt{}, err
	}
	id, _ := res.LastInsertId()
	sub.Message = nil
	f.mu.Lock()
	f.got = append(f.got, sub)
	f.mu.Unlock()
	return submit.Receipt{ID: id}, nil
}

// fakes maps each running *app.App to its fake submitter (a test may start
// more than one server).
var fakes sync.Map

func submitterOf(a *app.App) *fakeSubmitter {
	v, _ := fakes.Load(a)
	return v.(*fakeSubmitter)
}

func (f *fakeSubmitter) reset() {
	f.mu.Lock()
	f.got = nil
	f.mu.Unlock()
}

func (f *fakeSubmitter) submissions() []submit.Submission {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]submit.Submission(nil), f.got...)
}

func TestMain(m *testing.M) {
	app.Register(app.Module{
		Name: "seamtest",
		Migrations: fstest.MapFS{"0001_init.sql": {Data: []byte(
			`CREATE TABLE seamtest_queue (id INTEGER PRIMARY KEY, blob_id INTEGER NOT NULL REFERENCES blobs (id), rcpts TEXT NOT NULL);`)}},
		Init: func(a *app.App) error {
			sub := &fakeSubmitter{st: a.Store}
			fakes.Store(a, sub)
			a.Outbound.Set(sub)
			a.Delivery.SetRules(fakeRules{out: a.Outbound})
			a.Inbound.Add(smtpin.OrderSpam, fakeCheck{})
			a.API.Public("GET /api/seamtest/public", func(w http.ResponseWriter, r *http.Request) error {
				httpapi.JSON(w, http.StatusOK, map[string]bool{"signedIn": httpapi.UserFrom(r.Context()) != nil})
				return nil
			})
			a.API.User("POST /api/seamtest/echo", func(w http.ResponseWriter, r *http.Request) error {
				var in struct {
					Text string `json:"text"`
				}
				if err := httpapi.Decode(w, r, &in); err != nil {
					return err
				}
				if in.Text == "" {
					return httpapi.Invalid(map[string]string{"text": "required"})
				}
				a.Bus.Publish(events.Event{Type: "seamtest.echo", UserID: httpapi.UserFrom(r.Context()).ID, Data: in.Text})
				httpapi.JSON(w, http.StatusOK, map[string]string{"text": in.Text})
				return nil
			})
			a.API.User("GET /api/seamtest/missing", func(http.ResponseWriter, *http.Request) error {
				return store.ErrNotFound
			})
			a.API.User("GET /api/seamtest/broken", func(http.ResponseWriter, *http.Request) error {
				return errors.New("secret internal detail")
			})
			a.API.Admin("GET /api/admin/seamtest", func(w http.ResponseWriter, _ *http.Request) error {
				httpapi.NoContent(w)
				return nil
			})
			return nil
		},
	})
	m.Run()
}

func msg(subject string) string {
	return "From: Bob <bob@remote.test>\r\nTo: alice@example.test\r\nSubject: " + subject + "\r\n" +
		"Authentication-Results: mail.test; spf=pass\r\nAuthentication-Results: other.test; spf=pass\r\n" +
		"Message-ID: <" + strings.ReplaceAll(subject, " ", "-") + "@remote.test>\r\n\r\nHello Alice.\r\n"
}

const crlf = "\r\n"

func smtpCode(err error) int {
	var se *smtp.SMTPError
	if errors.As(err, &se) {
		return se.Code
	}
	if err != nil {
		return -1
	}
	return 250
}

func TestSeams(t *testing.T) {
	env := apptest.Start(t)
	ctx := context.Background()
	st := env.App.Store
	out := submitterOf(env.App)
	env.Domain("example.test")
	alice := env.User("alice@example.test", "correct horse battery")
	env.Admin("root@example.test", "correct horse battery")
	const from = "bob@remote.test"
	to := []string{"alice@example.test"}

	list := func(role string) []*store.Message {
		t.Helper()
		mb, err := st.MailboxBySpecialUse(ctx, alice.ID, role)
		if err != nil {
			t.Fatal(err)
		}
		msgs, err := st.ListMessages(ctx, store.ListParams{MailboxID: mb.ID})
		if err != nil {
			t.Fatal(err)
		}
		return msgs
	}

	t.Run("inbound checks", func(t *testing.T) {
		if err := env.SMTPSend(from, to, msg("plain")); err != nil {
			t.Fatalf("plain delivery: %v", err)
		}
		inbox := list(store.SpecialInbox)
		if len(inbox) != 1 || inbox[0].Subject != "plain" {
			t.Fatalf("inbox: %+v", inbox)
		}
		f, err := st.OpenMessage(ctx, inbox[0])
		if err != nil {
			t.Fatal(err)
		}
		raw := make([]byte, 4096)
		n, _ := f.Read(raw)
		f.Close()
		head := string(raw[:n])
		for _, want := range []string{"Return-Path: <bob@remote.test>\r\n", "Received: from remote.test", "X-Fake-Check: conn=seen-at-connect\r\n",
			"Authentication-Results: other.test; spf=pass\r\n"} {
			if !strings.Contains(head, want) {
				t.Errorf("stored message lacks %q:\n%s", want, head)
			}
		}
		if strings.Contains(head, "Authentication-Results: mail.test;") {
			t.Errorf("forged header was not removed:\n%s", head)
		}
		if i, j := strings.Index(head, "Received:"), strings.Index(head, "X-Fake-Check:"); i < 0 || j < i {
			t.Errorf("trace fields out of order:\n%s", head)
		}

		if err := env.SMTPSend(from, to, msg("SPAM offer")); err != nil {
			t.Fatalf("spam delivery: %v", err)
		}
		junk := list(store.SpecialJunk)
		if len(junk) != 1 || len(junk[0].Keywords) != 1 || junk[0].Keywords[0] != "$Junk" {
			t.Fatalf("junk: %+v", junk)
		}
		if code := smtpCode(env.SMTPSend(from, to, msg("REJECT me"))); code != 550 {
			t.Errorf("reject: code %d", code)
		}
		if code := smtpCode(env.SMTPSend(from, to, msg("PANIC now"))); code != 451 {
			t.Errorf("a panicking check must defer, got %d", code)
		}
		if code := smtpCode(env.SMTPSend(from, []string{"grey@example.test"}, msg("x"))); code != 550 {
			t.Errorf("unknown user is refused before checks run, got %d", code)
		}
		if code := smtpCode(env.SMTPSend(from, []string{"someone@elsewhere.test"}, msg("x"))); code != 550 {
			t.Errorf("relay must be denied, got %d", code)
		}
		if n := len(list(store.SpecialInbox)); n != 1 {
			t.Errorf("rejected mail was stored: inbox has %d", n)
		}
	})

	t.Run("large message", func(t *testing.T) {
		// Above the in-memory spool limit: checks and delivery read it from a
		// temporary file, and header rewriting still applies.
		body := strings.Repeat(strings.Repeat("0123456789", 7)+crlf, 30000) // ~2.2 MB
		raw := msg("big one") + body
		if err := env.SMTPSend(from, to, raw); err != nil {
			t.Fatalf("large delivery: %v", err)
		}
		inbox := list(store.SpecialInbox)
		m := inbox[0]
		if m.Subject != "big one" || m.Size < int64(len(raw)) || m.Size > int64(len(raw))+600 {
			t.Fatalf("large message: subject %q size %d (sent %d)", m.Subject, m.Size, len(raw))
		}
		f, err := st.OpenMessage(ctx, m)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(f)
		f.Close()
		if int64(len(data)) != m.Size || !strings.HasSuffix(string(data), body) || strings.Contains(string(data[:2000]), "Authentication-Results: mail.test;") ||
			!strings.Contains(string(data[:2000]), "X-Fake-Check:") {
			t.Fatalf("large message stored incorrectly (%d bytes)", len(data))
		}
		if _, _, err := st.Expunge(ctx, store.ExpungeParams{MailboxID: m.MailboxID, Sel: store.UIDSel{UIDs: []uint32{m.UID}}}); err != nil {
			t.Fatal(err)
		}

		small := apptest.Start(t, apptest.WithConfig(func(cfg *config.Config) { cfg.MaxMessageBytes = 100 << 10 }))
		small.Domain("example.test")
		small.User("alice@example.test", "correct horse battery")
		if code := smtpCode(small.SMTPSend(from, to, raw)); code != 552 {
			t.Errorf("message above the size limit: code %d, want 552", code)
		}
		if err := small.SMTPSend(from, to, msg("fits")); err != nil {
			t.Errorf("small message on the limited server: %v", err)
		}
	})

	t.Run("rules stage", func(t *testing.T) {
		if err := env.SMTPSend(from, to, msg("to-folder please")); err != nil {
			t.Fatal(err)
		}
		mb, err := st.MailboxByName(ctx, alice.ID, "Filtered/Deep")
		if err != nil {
			t.Fatalf("rule mailbox not created: %v", err)
		}
		msgs, _ := st.ListMessages(ctx, store.ListParams{MailboxID: mb.ID})
		if len(msgs) != 1 || !msgs[0].Flags.Has(store.FlagSeen) || len(msgs[0].Keywords) != 1 {
			t.Fatalf("filtered message: %+v", msgs)
		}
		before := len(list(store.SpecialInbox))
		if err := env.SMTPSend(from, to, msg("discard this")); err != nil {
			t.Fatalf("a discarded message is still accepted: %v", err)
		}
		if code := smtpCode(env.SMTPSend(from, to, msg("rules-fail"))); code != 451 {
			t.Errorf("failing rule must defer the message, got %d", code)
		}
		if n := len(list(store.SpecialInbox)); n != before {
			t.Errorf("discard / failed rule left messages behind: %d -> %d", before, n)
		}
		out.reset()
		if err := env.SMTPSend(from, to, msg("autoreply")); err != nil {
			t.Fatal(err)
		}
		if got := out.submissions(); len(got) != 1 || got[0].Kind != submit.KindSystem || got[0].Rcpts[0] != from {
			t.Fatalf("auto-reply not submitted: %+v", got)
		}
		if n := len(list(store.SpecialInbox)); n != before+1 {
			t.Errorf("message with auto-reply not filed")
		}
	})

	t.Run("aliases and outbound", func(t *testing.T) {
		d, _ := st.DomainByName(ctx, "example.test")
		if _, err := st.CreateAddress(ctx, store.CreateAddressParams{DomainID: d.ID, LocalPart: "team", Kind: store.AddressAlias,
			UserID: alice.ID, Forwards: []string{"carol@elsewhere.test"}}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.CreateAddress(ctx, store.CreateAddressParams{DomainID: d.ID, LocalPart: "fwd", Kind: store.AddressAlias,
			Forwards: []string{"dave@elsewhere.test"}}); err != nil {
			t.Fatal(err)
		}
		out.reset()
		before := len(list(store.SpecialInbox))
		// alice directly + via the alias: one copy; plus two external forwards.
		if err := env.SMTPSend(from, []string{"alice@example.test", "team@example.test", "fwd@example.test"}, msg("to the team")); err != nil {
			t.Fatal(err)
		}
		if n := len(list(store.SpecialInbox)); n != before+1 {
			t.Errorf("want exactly one copy for alice, inbox grew by %d", n-before)
		}
		got := out.submissions()
		if len(got) != 2 || got[0].Kind != submit.KindForward || got[0].ForwardedFor != "team@example.test" ||
			got[1].Rcpts[0] != "dave@elsewhere.test" || got[0].MailFrom != from {
			t.Fatalf("forwards: %+v", got)
		}
		var queued int
		if err := st.Reader().QueryRow(`SELECT count(*) FROM seamtest_queue`).Scan(&queued); err != nil || queued < 2 {
			t.Fatalf("module table: %d rows (%v)", queued, err)
		}
		if ok, _ := st.CanSendAs(ctx, alice.ID, "team@example.test"); !ok {
			t.Error("alias delivering to alice must be a send-as address")
		}
		if ok, _ := st.CanSendAs(ctx, alice.ID, "fwd@example.test"); ok {
			t.Error("forward-only alias must not be a send-as address")
		}
	})

	t.Run("http conventions", func(t *testing.T) {
		anon := env.Client()
		var e apptest.APIError
		var pub struct{ SignedIn bool }
		if s := anon.Get("/api/seamtest/public", &pub); s != 200 || pub.SignedIn {
			t.Errorf("public route: %d %+v", s, pub)
		}
		if s := anon.Do("POST", "/api/seamtest/echo", map[string]string{"text": "x"}, nil, &e); s != 401 || e.Error.Code != "unauthorized" {
			t.Errorf("anonymous user route: %d %+v", s, e)
		}
		if s := anon.Do("GET", "/api/nope", nil, nil, &e); s != 404 || e.Error.Code != "not_found" {
			t.Errorf("unknown api route: %d %+v", s, e)
		}
		if s := anon.Do("POST", "/api/auth/login", map[string]string{"email": "alice@example.test", "password": "wrong"}, nil, &e); s != 401 || e.Error.Code != "invalid_credentials" {
			t.Errorf("bad login: %d %+v", s, e)
		}

		c := env.Login("alice@example.test", "correct horse battery")
		if s := c.Get("/api/seamtest/public", &pub); s != 200 || !pub.SignedIn {
			t.Errorf("public route with session: %d %+v", s, pub)
		}
		var echo struct{ Text string }
		if s := c.Post("/api/seamtest/echo", map[string]string{"text": "hi"}, &echo); s != 200 || echo.Text != "hi" {
			t.Errorf("echo: %d %+v", s, echo)
		}
		if s := c.Do("POST", "/api/seamtest/echo", map[string]string{}, nil, &e); s != 422 || e.Error.Code != "validation_failed" || e.Error.Fields["text"] == "" {
			t.Errorf("validation error: %d %+v", s, e)
		}
		if s := c.Do("GET", "/api/seamtest/missing", nil, nil, &e); s != 404 || e.Error.Code != "not_found" {
			t.Errorf("store.ErrNotFound must map to 404: %d %+v", s, e)
		}
		if s := c.Do("GET", "/api/seamtest/broken", nil, nil, &e); s != 500 || e.Error.Code != "internal" || strings.Contains(e.Error.Message, "secret") {
			t.Errorf("unknown errors must be opaque: %d %+v", s, e)
		}
		if s := c.Do("GET", "/api/admin/seamtest", nil, nil, &e); s != 403 || e.Error.Code != "forbidden" {
			t.Errorf("admin route as user: %d %+v", s, e)
		}
		// CSRF: a session without the header is refused, and so is a
		// cross-site request even with it.
		noCSRF := *c
		noCSRF.CSRF = ""
		if s := noCSRF.Do("POST", "/api/seamtest/echo", map[string]string{"text": "x"}, nil, &e); s != 403 || e.Error.Code != "csrf" {
			t.Errorf("missing csrf header: %d %+v", s, e)
		}
		req, _ := http.NewRequest("POST", env.URL+"/api/seamtest/echo", strings.NewReader(`{"text":"x"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(httpapi.CSRFHeader, c.CSRF)
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		resp, err := c.HTTP.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Errorf("cross-site request: %d", resp.StatusCode)
		}

		admin := env.Login("root@example.test", "correct horse battery")
		if s := admin.Get("/api/admin/seamtest", nil); s != 204 {
			t.Errorf("admin route as admin: %d", s)
		}

		// Logout ends the session.
		if s := c.Post("/api/auth/logout", nil, nil); s != 204 {
			t.Errorf("logout: %d", s)
		}
		if s := c.Get("/api/me", nil); s != 401 {
			t.Errorf("session survived logout: %d", s)
		}
	})

	t.Run("event stream", func(t *testing.T) {
		c := env.Login("alice@example.test", "correct horse battery")
		ev := c.Events()
		expect := func(want string) {
			t.Helper()
			deadline := time.After(10 * time.Second)
			for {
				select {
				case got, ok := <-ev:
					if !ok {
						t.Fatalf("stream ended while waiting for %q", want)
					}
					if got == want {
						return
					}
				case <-deadline:
					t.Fatalf("no %q event", want)
				}
			}
		}
		expect("ready")
		if err := env.SMTPSend(from, to, msg("push me")); err != nil {
			t.Fatal(err)
		}
		expect(string(events.MessageAdded))
		c.Post("/api/seamtest/echo", map[string]string{"text": "custom"}, nil)
		expect("seamtest.echo")

		// Shutdown must not wait for open streams: the server ends them.
		start := time.Now()
		sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := env.App.Shutdown(sctx); err != nil {
			t.Fatalf("shutdown with an open event stream: %v", err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("shutdown took %s", d)
		}
		for range ev { // drains until the server closes the stream
		}
	})
}
