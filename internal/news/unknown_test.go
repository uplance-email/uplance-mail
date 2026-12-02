package news_test

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/news"
)

// dropConn closes the connection after the remote read the request: the
// message may have gone out, the answer never arrives.
func dropConn(t *testing.T) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("no hijacker")
			return
		}
		c, _, err := hj.Hijack()
		if err == nil {
			c.Close()
		}
	}
}

func sendCalls(f *fixture) (discord, telegram int) {
	for _, c := range f.fake.take() {
		if c.Host == "discord.com" && c.Method == http.MethodPost {
			discord++
		}
		if strings.HasSuffix(c.Path, "/sendMessage") {
			telegram++
		}
	}
	return
}

// A send whose connection drops after the request is not repeated (it may
// have been posted): the delivery is "unknown" until the admin checked the
// channel and retries by hand. Publishing other posts does not resend it.
func TestSendNotRepeatedAfterConnDrop(t *testing.T) {
	f := setup(t, nil)
	f.fake.setFail("discord.com POST", dropConn(t))
	f.fake.setFail("api.telegram.org /sendMessage", dropConn(t))
	p := publish(t, f, map[string]any{"body": "x", "channels": all()})
	if d, tg := sendCalls(f); d != 1 || tg != 1 {
		t.Fatalf("send repeated after a dropped connection: discord %d telegram %d", d, tg)
	}
	for _, ch := range []string{"telegram", "discord"} {
		if st, e := p.ch(ch); st != "unknown" || e == "" {
			t.Fatalf("%s: %s %q", ch, st, e)
		}
	}
	if st, _ := p.ch("home"); st != "sent" || !p.Retryable {
		t.Fatalf("home %s, retryable %v", st, p.Retryable)
	}
	// Edits and other posts leave it alone.
	f.fake.setFail("discord.com POST", nil)
	f.fake.setFail("api.telegram.org /sendMessage", nil)
	var r postDTO
	var e apptest.APIError
	if st := f.admin.Do(http.MethodPut, fmt.Sprintf("/api/admin/news/posts/%d", p.ID), map[string]any{"body": "y"}, &r, &e); st != http.StatusOK {
		t.Fatalf("edit: %d %+v", st, e)
	}
	publish(t, f, map[string]any{"body": "other", "channels": map[string]bool{"home": true}})
	if d, tg := sendCalls(f); d != 0 || tg != 0 {
		t.Fatalf("unknown delivery sent again on its own: discord %d telegram %d", d, tg)
	}
	// The admin's retry sends it.
	if st := f.admin.Post(fmt.Sprintf("/api/admin/news/posts/%d/retry", p.ID), nil, &r); st != http.StatusOK {
		t.Fatalf("retry: %d", st)
	}
	if d, tg := sendCalls(f); d != 1 || tg != 1 {
		t.Fatalf("retry: discord %d telegram %d", d, tg)
	}
	if st, _ := r.ch("telegram"); st != "sent" {
		t.Fatalf("after retry: %+v", r)
	}

	// Deleted while unknown: nothing to delete by, and the admin is told.
	f.fake.setFail("api.telegram.org /sendMessage", dropConn(t))
	q := publish(t, f, map[string]any{"body": "z", "channels": map[string]bool{"telegram": true}})
	if st := f.admin.Do(http.MethodDelete, fmt.Sprintf("/api/admin/news/posts/%d", q.ID), nil, &r, &e); st != http.StatusOK {
		t.Fatalf("delete: %d %+v", st, e)
	}
	if st, msg := r.ch("telegram"); st != "deleted" || !strings.Contains(msg, "by hand") {
		t.Fatalf("deleted unknown: %s %q", st, msg)
	}
}

// A delivery from before targets were recorded (target ”) is not edited or
// deleted by its stored id: where it went is not known.
func TestEditRefusedWithoutTarget(t *testing.T) {
	f := setup(t, nil)
	p := publish(t, f, map[string]any{"body": "x", "channels": all()})
	execSQL(t, f, `UPDATE news_deliveries SET target = '' WHERE post_id = ?`, p.ID)
	f.fake.take()
	var r postDTO
	var e apptest.APIError
	if st := f.admin.Do(http.MethodPut, fmt.Sprintf("/api/admin/news/posts/%d", p.ID), map[string]any{"body": "y"}, &r, &e); st != http.StatusOK {
		t.Fatalf("edit: %d %+v", st, e)
	}
	for _, c := range r.Channels {
		if c.Channel != "home" && (c.ErrorCode != "moved" || !strings.Contains(c.Error, "recorded")) {
			t.Fatalf("%s: %+v", c.Channel, c)
		}
	}
	if st := f.admin.Do(http.MethodDelete, fmt.Sprintf("/api/admin/news/posts/%d", p.ID), nil, &r, &e); st != http.StatusOK {
		t.Fatalf("delete: %d %+v", st, e)
	}
	for _, c := range f.fake.take() {
		if c.Host == "discord.com" || strings.Contains(c.Path, "Message") {
			t.Fatalf("call without a known target: %+v", c)
		}
	}
}

// A queued subscriber fan-out sends the post as it is when its turn comes:
// the edited text, and nothing for a post deleted meanwhile.
func TestFanOutUsesCurrentPost(t *testing.T) {
	f := setup(t, botEnv(), httpsURL())
	execSQL(t, f, `INSERT INTO news_tg_subscribers (chat_id, lang, created_at) VALUES (1, 'de', 0)`)
	var mu sync.Mutex
	var dms []string
	hold, held := make(chan struct{}), make(chan struct{}, 1)
	f.fake.byCall = func(c call, w http.ResponseWriter) bool {
		if !strings.HasSuffix(c.Path, "/sendMessage") || c.Body["chat_id"] == "@uplancetest" {
			return false
		}
		text := fmt.Sprint(c.Body["text"])
		mu.Lock()
		dms = append(dms, text)
		mu.Unlock()
		if text == "eins" {
			held <- struct{}{}
			<-hold // the next fan-outs wait in the queue
		}
		return false
	}
	publish(t, f, map[string]any{"body": "eins", "channels": map[string]bool{"home": true}})
	<-held
	p2 := publish(t, f, map[string]any{"body": "zwei", "channels": map[string]bool{"home": true}})
	p3 := publish(t, f, map[string]any{"body": "drei", "channels": map[string]bool{"home": true}})
	var e apptest.APIError
	if st := f.admin.Do(http.MethodPut, fmt.Sprintf("/api/admin/news/posts/%d", p2.ID), map[string]any{"body": "zwei neu"}, nil, &e); st != http.StatusOK {
		t.Fatalf("edit: %d %+v", st, e)
	}
	if st := f.admin.Do(http.MethodDelete, fmt.Sprintf("/api/admin/news/posts/%d", p3.ID), nil, nil, &e); st != http.StatusOK {
		t.Fatalf("delete: %d %+v", st, e)
	}
	close(hold)
	news.WaitBackground()
	mu.Lock()
	defer mu.Unlock()
	if got := strings.Join(dms, " | "); got != "eins | zwei neu" {
		t.Fatalf("DMs %q, want %q", got, "eins | zwei neu")
	}
}
