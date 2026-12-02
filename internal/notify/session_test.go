package notify

import (
	"context"
	"fmt"
	"net/url"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/auth"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// sessionID is the stored id of a client's web session.
func sessionID(t *testing.T, h *harness, c *apptest.Client) string {
	t.Helper()
	base, _ := url.Parse(h.env.URL)
	for _, k := range c.HTTP.Jar.Cookies(base) {
		if k.Name == httpapi.SessionCookie {
			return auth.SessionID(k.Value)
		}
	}
	t.Fatal("no session cookie")
	return ""
}

// A push subscription belongs to the session that made it (N1): a sign-out
// here, a remote sign-out ("sign out other sessions", revoking one session)
// and a password change elsewhere stop the pushes to that device. A
// subscription from before subscriptions had a session goes at the next
// password change.
func TestPushEndsWithSession(t *testing.T) {
	h := start(t, testHooks{})
	h.env.Domain("uplance.test")
	u := h.env.User("joe@uplance.test", pw)
	ctx := context.Background()
	st := h.env.App.Store

	subs := func() map[string]bool {
		t.Helper()
		rows, err := st.Reader().QueryContext(ctx, `SELECT endpoint FROM notify_push_subs WHERE user_id = ?`, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]bool{}
		for rows.Next() {
			var e string
			if err := rows.Scan(&e); err != nil {
				t.Fatal(err)
			}
			out[e[len(h.srv.URL):]] = true
		}
		return out
	}
	subscribe := func(path string) {
		t.Helper()
		c := h.env.Login(u.Email, pw)
		if code := c.Post("/api/notifications/push/subscriptions", newSub(t, h.srv.URL+path), nil); code != 200 {
			t.Fatalf("subscribe %s: %d", path, code)
		}
	}
	n := 0
	mail := func() {
		t.Helper()
		n++
		msg := fmt.Sprintf("From: Ann <ann@example.org>\r\nTo: joe@uplance.test\r\nSubject: Ping %d\r\nMessage-ID: <%d@example.org>\r\n\r\nHi.\r\n", n, n)
		if err := h.env.SMTPSend("ann@example.org", []string{u.Email}, msg); err != nil {
			t.Fatal(err)
		}
		eventually(t, "push", func() bool { return len(h.pushesFor(u.ID)) == n })
	}

	// The device's own sign-out (core route).
	c := h.env.Login(u.Email, pw)
	if code := c.Post("/api/notifications/push/subscriptions", newSub(t, h.srv.URL+"/out"), nil); code != 200 {
		t.Fatal(code)
	}
	if code := c.Post("/api/auth/logout", nil, nil); code != 204 {
		t.Fatalf("logout: %d", code)
	}
	if subs()["/out"] {
		t.Fatal("the subscription outlived its sign-out")
	}

	// A remote sign-out: "sign out other sessions" on another device.
	subscribe("/old")
	keeper := h.env.Login(u.Email, pw)
	if code := keeper.Post("/api/notifications/push/subscriptions", newSub(t, h.srv.URL+"/keeper"), nil); code != 200 {
		t.Fatal(code)
	}
	// The keeper's session (internal/accounts, which has the sessions page,
	// is not part of this test binary; its handler calls this).
	keep := sessionID(t, h, keeper)
	if err := st.DeleteUserSessions(ctx, u.ID, keep); err != nil {
		t.Fatalf("sign out other sessions: %v", err)
	}
	if got := subs(); got["/old"] || !got["/keeper"] {
		t.Fatalf("after the remote sign-out: %v", got)
	}
	mail()
	eventually(t, "push to the keeper", func() bool { return h.hit("/keeper") == 1 })
	if h.hit("/old") != 0 || h.hit("/keeper") != 1 {
		t.Fatalf("pushed to old=%d keeper=%d", h.hit("/old"), h.hit("/keeper"))
	}

	// A password change on the keeper ends every other session and the
	// devices of those; a row without a session (made before the column)
	// goes too.
	subscribe("/other")
	if err := st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO notify_push_subs (user_id, endpoint, p256dh, auth, label, created_at)
			SELECT user_id, ?, p256dh, auth, 'legacy', ? FROM notify_push_subs WHERE user_id = ? LIMIT 1`,
			h.srv.URL+"/legacy", time.Now().UnixMilli(), u.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := subs(); !got["/other"] || !got["/legacy"] {
		t.Fatalf("before the change: %v", got)
	}
	if err := h.env.App.Auth.SetPassword(ctx, u.ID, "another long password", keep); err != nil {
		t.Fatalf("password change: %v", err)
	}
	if got := subs(); got["/other"] || got["/legacy"] || !got["/keeper"] {
		t.Fatalf("after the password change: %v", got)
	}
	mail()
	eventually(t, "second push to the keeper", func() bool { return h.hit("/keeper") == 2 })
	if h.hit("/other") != 0 || h.hit("/legacy") != 0 || h.hit("/keeper") != 2 {
		t.Fatalf("pushed to other=%d legacy=%d keeper=%d", h.hit("/other"), h.hit("/legacy"), h.hit("/keeper"))
	}

	// A session that only expired gets no pushes, even before the prune.
	if err := st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE sessions SET expires_at = 1 WHERE user_id = ?`, u.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if subs2, err := h.svc.userSubs(ctx, u.ID); err != nil || len(subs2) != 0 {
		t.Fatalf("devices of expired sessions: %d %v", len(subs2), err)
	}
}
