package news_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/news"
)

// Made-up secrets: shaped like the real ones, valid nowhere.
const (
	fakeToken   = "123456789:AAFakeTokenForTestsOnly_abcdefghijklmn"
	fakeHook    = "https://discord.com/api/webhooks/112233445566778899/fake-webhook-token-for-tests-only-abcdef"
	fakeHookTok = "fake-webhook-token-for-tests-only-abcdef"
	pw          = "correct horse battery staple"
)

// call is one request the fake received.
type call struct {
	Host, Method, Path, Query string
	Body                      map[string]any
}

// fake answers as api.telegram.org and discord.com would. fail maps
// "host method-or-path-suffix" to a canned error answer.
type fake struct {
	mu     sync.Mutex
	calls  []call
	nextID int
	fail   map[string]func(w http.ResponseWriter)
	byCall func(c call, w http.ResponseWriter) bool // answers instead when it returns true
	srv    *httptest.Server
}

func newFake(t *testing.T) *fake {
	f := &fake{nextID: 100, fail: map[string]func(http.ResponseWriter){}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fake) setFail(key string, h func(http.ResponseWriter)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if h == nil {
		delete(f.fail, key)
	} else {
		f.fail[key] = h
	}
}

func (f *fake) serve(w http.ResponseWriter, r *http.Request) {
	host := r.Header.Get("X-Orig-Host")
	b, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(b, &body)
	f.mu.Lock()
	f.calls = append(f.calls, call{Host: host, Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Body: body})
	f.nextID++
	id := f.nextID
	var failer func(http.ResponseWriter)
	for k, h := range f.fail {
		if strings.HasPrefix(k, host+" ") && (strings.HasSuffix(r.URL.Path, strings.TrimPrefix(k, host+" ")) || r.Method == strings.TrimPrefix(k, host+" ")) {
			failer = h
		}
	}
	byCall, c := f.byCall, f.calls[len(f.calls)-1]
	f.mu.Unlock()
	if byCall != nil && byCall(c, w) {
		return
	}
	if failer != nil {
		failer(w)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if host == "api.telegram.org" {
		if strings.HasSuffix(r.URL.Path, "/getMe") {
			fmt.Fprint(w, `{"ok":true,"result":{"id":1,"is_bot":true,"username":"UplanceTestBot"}}`)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/sendMessage") {
			fmt.Fprintf(w, `{"ok":true,"result":{"message_id":%d}}`, id)
			return
		}
		fmt.Fprint(w, `{"ok":true,"result":true}`)
		return
	}
	switch r.Method {
	case http.MethodPost, http.MethodPatch:
		fmt.Fprintf(w, `{"id":"9%017d"}`, id)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// RoundTrip sends every request to the fake, remembering the real host.
func (f *fake) RoundTrip(r *http.Request) (*http.Response, error) {
	r2 := r.Clone(r.Context())
	r2.Header.Set("X-Orig-Host", r.URL.Host)
	r2.URL.Scheme, r2.URL.Host, r2.Host = "http", strings.TrimPrefix(f.srv.URL, "http://"), ""
	return http.DefaultTransport.RoundTrip(r2)
}

func (f *fake) take() []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.calls
	f.calls = nil
	return c
}

func (f *fake) find(t *testing.T, cs []call, host, suffix string) call {
	t.Helper()
	for _, c := range cs {
		if c.Host == host && (strings.HasSuffix(c.Path, suffix) || c.Method == suffix) {
			return c
		}
	}
	t.Fatalf("no %s %s call in %+v", host, suffix, cs)
	return call{}
}

type fixture struct {
	env   *apptest.Env
	fake  *fake
	logs  *syncBuf
	anon  *apptest.Client
	user  *apptest.Client
	admin *apptest.Client
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func setup(t *testing.T, env map[string]string, opts ...apptest.Option) *fixture {
	t.Helper()
	f := &fixture{fake: newFake(t), logs: &syncBuf{}}
	t.Cleanup(news.SetTestHooks(f.fake, slog.NewTextHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	if env == nil {
		env = map[string]string{news.EnvBotToken: fakeToken, news.EnvTelegramChat: "@uplancetest", news.EnvDiscordWebhook: fakeHook}
	}

	for k, v := range env {
		opts = append(opts, apptest.WithEnv(k, v))
	}
	f.env = apptest.Start(t, opts...)
	f.env.Domain("uplance.test")
	f.env.Admin("admin@uplance.test", pw)
	f.env.User("user@uplance.test", pw)
	f.anon, f.user, f.admin = f.env.Client(), f.env.Login("user@uplance.test", pw), f.env.Login("admin@uplance.test", pw)
	return f
}
