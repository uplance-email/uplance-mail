package securemsg_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/securemsg"
)

// unreadable is a request body that fails the test when read.
type unreadable struct{ t *testing.T }

func (u unreadable) Read([]byte) (int, error) {
	u.t.Error("the reply body was read")
	return 0, errors.New("must not be read")
}

func replyReq(t *testing.T, link string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/api/secure/s/"+link+"/reply", unreadable{t})
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("link", link)
	return r
}

func apiStatus(err error) int {
	var e *httpapi.Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

// The public reply route is unauthenticated and its body can be tens of
// MB: junk ids, unknown links and a full upload semaphore are answered
// before a byte of it is read.
func TestReplyChecksBeforeBody(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	env.User("alice@example.test", pw)
	out := &fakeSubmitter{}
	env.App.Outbound.Set(out)
	c := env.Login("alice@example.test", pw)

	for _, link := range []string{"junk", "AAAAAAAAAAAAAAAAAAAAAA"} {
		if err := securemsg.Reply(env.App, httptest.NewRecorder(), replyReq(t, link)); !errors.Is(err, httpapi.ErrNotFound) {
			t.Fatalf("%s: %v, want 404", link, err)
		}
	}

	acc := newAccess()
	create := map[string]any{"blob": passwordBlob(t, "Subject: s\r\n\r\nx", "a long password 123"), "access": acc.body,
		"expiresDays": 1, "recipients": []map[string]string{{"email": "x@remote.test"}}}
	if st := c.Post("/api/secure/messages", create, nil); st != http.StatusCreated {
		t.Fatalf("create: HTTP %d", st)
	}
	x := links(t, out.raw)["x@remote.test"]

	free := securemsg.FillUploads(env.App)
	err := securemsg.Reply(env.App, httptest.NewRecorder(), replyReq(t, x))
	free()
	if apiStatus(err) != http.StatusServiceUnavailable {
		t.Fatalf("all upload slots taken: %v, want 503", err)
	}

	// With a free slot the body is read (and here refused: no password).
	var e apptest.APIError
	if st := env.Client().Do(http.MethodPost, "/api/secure/s/"+x+"/reply", map[string]any{"access": make([]byte, 32)}, nil, &e); st != http.StatusForbidden {
		t.Fatalf("reply without the password: HTTP %d %+v", st, e)
	}
}
