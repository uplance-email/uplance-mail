// Package apptest starts a real server for tests: temporary data directory,
// every listener on a random loopback port, offline mode, self-signed TLS.
// It runs whatever modules are linked into the test binary — a feature
// package's own tests get the core plus that feature; internal/e2e imports
// internal/features and gets everything.
//
//	func TestSomething(t *testing.T) {
//		env := apptest.Start(t)
//		env.Domain("example.test")
//		env.User("alice@example.test", "correct horse battery")
//		c := env.Login("alice@example.test", "correct horse battery")
//		var page struct{ Items []map[string]any }
//		c.Get("/api/messages?mailbox=inbox", &page)
//	}
package apptest

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"os"
	"runtime/pprof"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-smtp"

	"uplancemail/internal/app"
	"uplancemail/internal/auth"
	"uplancemail/internal/config"
	"uplancemail/internal/crypt"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// TestKDF is the cheap password KDF the test servers use for key slots.
var TestKDF = crypt.KDF{Alg: "argon2id", Time: 1, MemoryKiB: 8 * 1024, Threads: 1}

// The test servers' slots are made with TestKDF, below the production floor.
func init() { crypt.SetArgonFloorForTests(TestKDF) }

// TestHashCost is the cheap password-hash cost of the test servers (the
// production one, 64 MiB / 3 passes, would make every test login slow).
var TestHashCost = auth.HashCost{MemoryKiB: 8 * 1024, Time: 1}

// Env is a running server.
type Env struct {
	T   testing.TB
	App *app.App
	Cfg *config.Config
	URL string // base URL of the HTTP listener, no trailing slash
}

// Option adjusts the configuration before the server starts.
type Option func(cfg *config.Config, env map[string]string)

// WithEnv sets an environment variable as seen through Cfg.Getenv.
func WithEnv(key, value string) Option {
	return func(_ *config.Config, env map[string]string) { env[key] = value }
}

// WithConfig edits the configuration directly.
func WithConfig(f func(cfg *config.Config)) Option {
	return func(cfg *config.Config, _ map[string]string) { f(cfg) }
}

// Start builds, starts and (at test cleanup) shuts down a server. Set
// UPLANCEMAIL_TEST_LOG=1 to see the server log on stderr.
func Start(t testing.TB, opts ...Option) *Env {
	t.Helper()
	envVars := map[string]string{}
	cfg := config.ForTest(t.TempDir(), envVars)
	for _, o := range opts {
		o(cfg, envVars)
	}
	log := slog.New(slog.DiscardHandler)
	if os.Getenv("UPLANCEMAIL_TEST_LOG") == "1" {
		log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	ctx := context.Background()
	auth.SetHashCost(TestHashCost) // process-wide; every test server sets the same
	a, err := app.New(ctx, cfg, log)
	if err != nil {
		t.Fatalf("apptest: app.New: %v", err)
	}
	// Account keys (docs/E2EE.md) are made at the first sign-in; the real
	// password KDF (Argon2id, 64 MiB) would make every test login slow.
	a.Keys.SetKDF(TestKDF)
	stop := func() {
		sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := a.Shutdown(sctx); err != nil {
			// Name the goroutine that did not stop (a rare CI-only hang):
			// every stack that is still running, in the test log.
			var buf strings.Builder
			_ = pprof.Lookup("goroutine").WriteTo(&buf, 1)
			t.Errorf("apptest: shutdown: %v\n--- goroutines still running ---\n%s", err, buf.String())
		}
	}
	if err := a.Start(ctx); err != nil {
		stop()
		t.Fatalf("apptest: start: %v", err)
	}
	t.Cleanup(stop)
	// Staff need two-factor sign-in by default (auth.SettingRequireAdminMFA).
	// Most tests act as staff without it, so the test server starts with the
	// rule off; WithStaff2FADefault keeps the production default.
	if envVars[envKeepStaff2FA] != "1" {
		if err := a.Store.SetSetting(ctx, auth.SettingRequireAdminMFA, "0"); err != nil {
			t.Fatalf("apptest: %v", err)
		}
	}
	return &Env{T: t, App: a, Cfg: cfg, URL: "http://" + a.HTTPAddr()}
}

const envKeepStaff2FA = "UPLANCEMAIL_APPTEST_KEEP_STAFF_2FA"

// WithStaff2FADefault starts the server with the production default for
// staff two-factor sign-in (required) instead of switching it off.
func WithStaff2FADefault() Option {
	return func(_ *config.Config, env map[string]string) { env[envKeepStaff2FA] = "1" }
}

// Domain creates a verified platform domain that is open for signup.
func (e *Env) Domain(name string) *store.Domain {
	e.T.Helper()
	d, err := e.App.Store.CreateDomain(context.Background(), store.CreateDomainParams{Name: name, Kind: store.DomainPlatform,
		SignupOpen: true, Verified: true})
	if err != nil {
		e.T.Fatalf("apptest: create domain %s: %v", name, err)
	}
	return d
}

// User creates an active user with the given password. The domain must exist.
func (e *Env) User(email, password string) *store.User { return e.user(email, password, false) }

// Admin creates an administrator.
func (e *Env) Admin(email, password string) *store.User { return e.user(email, password, true) }

func (e *Env) user(email, password string, admin bool) *store.User {
	e.T.Helper()
	hash, err := auth.HashPassword(password)
	if err != nil {
		e.T.Fatal(err)
	}
	u, err := e.App.Store.CreateUser(context.Background(), store.CreateUserParams{Email: email, PasswordHash: hash, AllowV1: true, IsAdmin: admin})
	if err != nil {
		e.T.Fatalf("apptest: create user %s: %v", email, err)
	}
	return u
}

// SMTPSend delivers one message through the inbound SMTP listener, like a
// remote mail server would (plain connection, HELO remote.test). It returns
// the server's refusal, if any, as an error (*smtp.SMTPError).
func (e *Env) SMTPSend(from string, to []string, message string) error {
	c, err := smtp.Dial(e.App.SMTPAddr())
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Hello("remote.test"); err != nil {
		return err
	}
	if err := c.SendMail(from, to, strings.NewReader(message)); err != nil {
		return err
	}
	return c.Quit()
}

// SMTPSendUTF8 is SMTPSend as an SMTPUTF8 transaction (RFC 6531): MAIL FROM
// carries the SMTPUTF8 parameter, so from, to and the header fields may be
// internationalized. Every recipient must be accepted.
func (e *Env) SMTPSendUTF8(from string, to []string, message string) error {
	c, err := smtp.Dial(e.App.SMTPAddr())
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Hello("remote.test"); err != nil {
		return err
	}
	if err := c.Mail(from, &smtp.MailOptions{UTF8: true}); err != nil {
		return err
	}
	for _, r := range to {
		if err := c.Rcpt(r, nil); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := io.WriteString(w, message); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// TLSClientConfig trusts the server's self-signed certificate (for STARTTLS,
// IMAPS and submission clients in tests).
func (e *Env) TLSClientConfig() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true, ServerName: e.Cfg.Hostname} //nolint:gosec // test server
}

// ---------------------------------------------------------------- HTTP client

// Client is an HTTP API client with its own cookie jar. It behaves like the
// web app: JSON bodies, the session cookie, and the X-CSRF-Token header once
// signed in.
type Client struct {
	t    testing.TB
	base string
	HTTP *http.Client
	CSRF string // sent on unsafe requests when non-empty
	Host string // Host header when non-empty (e.g. an .onion name)
	// Header is sent with every request (e.g. httpapi.AccountHeader to act
	// as another account slot of the same cookie jar).
	Header http.Header
}

// Client returns a client that is not signed in.
func (e *Env) Client() *Client {
	jar, _ := cookiejar.New(nil)
	return &Client{t: e.T, base: e.URL, HTTP: &http.Client{Jar: jar, Timeout: 30 * time.Second}}
}

// Login returns a client signed in as the user; the test fails if the login
// is refused.
func (e *Env) Login(email, password string) *Client {
	e.T.Helper()
	c := e.Client()
	var sess httpapi.SessionDTO
	if status := c.Post("/api/auth/login", map[string]string{"email": email, "password": password}, &sess); status != http.StatusOK {
		e.T.Fatalf("apptest: login as %s: HTTP %d", email, status)
	}
	c.CSRF = sess.CSRFToken
	return c
}

// SetupToken is the token of a setup link (store.SetupPath: the fragment
// of the URL an account's creation answered).
func SetupToken(setupURL string) string {
	_, token, _ := strings.Cut(setupURL, "/setup#")
	return token
}

// Setup uses a setup link like the browser (web: features/auth/SetupPage):
// the check, the password's v2 keys under a new salt, POST /api/auth/setup.
// It returns the client signed in by it (needs internal/accounts linked in).
func (e *Env) Setup(setupURL, password string) *Client {
	e.T.Helper()
	c := e.Client()
	token := SetupToken(setupURL)
	var chk struct {
		KDF json.RawMessage `json:"kdf"`
	}
	if status := c.Post("/api/auth/setup/check", map[string]string{"token": token}, &chk); status != http.StatusOK {
		e.T.Fatalf("apptest: setup check: HTTP %d", status)
	}
	salt := crypt.NewSalt()
	authKey := e.AuthKey(password, salt, chk.KDF)
	var sess httpapi.SessionDTO
	if status := c.Post("/api/auth/setup", map[string]any{"token": token, "authKey": authKey, "salt": salt, "kdf": chk.KDF}, &sess); status != http.StatusOK {
		e.T.Fatalf("apptest: setup: HTTP %d", status)
	}
	c.CSRF = sess.CSRFToken
	return c
}

// AuthKey derives the sign-in v2 auth key of password, as the browser does.
func (e *Env) AuthKey(password string, salt []byte, kdf json.RawMessage) []byte {
	e.T.Helper()
	k, err := crypt.ParseKDF(string(kdf))
	if err != nil {
		e.T.Fatal(err)
	}
	master, err := crypt.DeriveMaster(auth.NormalizePassword(password), salt, k)
	if err != nil {
		e.T.Fatal(err)
	}
	return crypt.AuthKey(master, salt)
}

// LoginV2 signs in to an account on sign-in v2 like the browser: prelogin,
// the auth key, POST /api/auth/login.
func (e *Env) LoginV2(login, password string) *Client {
	e.T.Helper()
	c := e.Client()
	var pre struct {
		Salt []byte          `json:"salt"`
		KDF  json.RawMessage `json:"kdf"`
	}
	if status := c.Post("/api/auth/prelogin", map[string]string{"login": login}, &pre); status != http.StatusOK {
		e.T.Fatalf("apptest: prelogin %s: HTTP %d", login, status)
	}
	var sess httpapi.SessionDTO
	if status := c.Post("/api/auth/login", map[string]any{"login": login, "authKey": e.AuthKey(password, pre.Salt, pre.KDF)}, &sess); status != http.StatusOK {
		e.T.Fatalf("apptest: v2 login as %s: HTTP %d", login, status)
	}
	c.CSRF = sess.CSRFToken
	return c
}

// APIError is the body of every failed API call.
type APIError struct {
	Error struct {
		Code    string            `json:"code"`
		Message string            `json:"message"`
		Fields  map[string]string `json:"fields"`
		// FieldCodes: machine-readable codes for some fields (httpapi.Error).
		FieldCodes map[string]string `json:"fieldCodes"`
	} `json:"error"`
}

// Do sends a request. body (if non-nil) is sent as JSON; a 2xx response
// body is decoded into out, any other into errOut (both may be nil). It
// returns the status code and fails the test only on transport errors.
func (c *Client) Do(method, path string, body, out any, errOut *APIError) int {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			c.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		c.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range c.Header {
		req.Header[k] = v
	}
	if c.Host != "" {
		// The jar picks cookies by req.Host then; the session still belongs
		// to the test server's address.
		req.Host = c.Host
		if c.HTTP.Jar != nil {
			for _, ck := range c.HTTP.Jar.Cookies(req.URL) {
				req.AddCookie(ck)
			}
		}
	}
	if c.CSRF != "" && method != http.MethodGet && method != http.MethodHead {
		req.Header.Set(httpapi.CSRFHeader, c.CSRF)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		c.t.Fatalf("apptest: %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var dst any
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		dst = out
	} else if errOut != nil {
		dst = errOut
	}
	if dst != nil && len(data) > 0 {
		if err := json.Unmarshal(data, dst); err != nil {
			c.t.Fatalf("apptest: %s %s: HTTP %d with undecodable body %q: %v", method, path, resp.StatusCode, data, err)
		}
	}
	return resp.StatusCode
}

// Get, Post, Put, Patch and Delete are shorthands for Do without errOut.
func (c *Client) Get(path string, out any) int { return c.Do(http.MethodGet, path, nil, out, nil) }
func (c *Client) Post(path string, body, out any) int {
	return c.Do(http.MethodPost, path, body, out, nil)
}
func (c *Client) Put(path string, body, out any) int {
	return c.Do(http.MethodPut, path, body, out, nil)
}
func (c *Client) Patch(path string, body, out any) int {
	return c.Do(http.MethodPatch, path, body, out, nil)
}
func (c *Client) Delete(path string) int { return c.Do(http.MethodDelete, path, nil, nil, nil) }

// Events opens the SSE stream (GET /api/events) and returns a channel of
// event names ("ready", "message.added", ...). The stream ends with the
// test.
func (c *Client) Events() <-chan string {
	c.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	c.t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/api/events", nil)
	stream := &http.Client{Jar: c.HTTP.Jar} // no timeout: the response never ends
	resp, err := stream.Do(req)
	if err != nil {
		c.t.Fatalf("apptest: events: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		c.t.Fatalf("apptest: events: HTTP %d", resp.StatusCode)
	}
	ch := make(chan string, 64)
	go func() {
		defer resp.Body.Close()
		defer close(ch)
		buf := make([]byte, 0, 4096)
		tmp := make([]byte, 1024)
		for {
			n, err := resp.Body.Read(tmp)
			buf = append(buf, tmp[:n]...)
			for {
				i := bytes.IndexByte(buf, '\n')
				if i < 0 {
					break
				}
				line := string(bytes.TrimRight(buf[:i], "\r"))
				buf = buf[i+1:]
				if name, ok := strings.CutPrefix(line, "event: "); ok {
					select {
					case ch <- name:
					default:
					}
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return ch
}
