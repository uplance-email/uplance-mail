package httpapi_test

import (
	"net/http"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/events"
	"uplancemail/internal/httpapi"
)

// Event streams outlive the HTTP server's write timeout and are capped per user.
func TestEventStreamsTimeoutAndCap(t *testing.T) {
	env := apptest.Start(t, apptest.WithEnv("UPLANCEMAIL_HTTP_WRITE_TIMEOUT", "300ms"),
		apptest.WithEnv("UPLANCEMAIL_HTTP_READ_TIMEOUT", "300ms"))
	env.Domain("example.test")
	u := env.User("alice@example.test", "correct horse battery")
	c := env.Login("alice@example.test", "correct horse battery")

	first := c.Events()
	waitEvent(t, first, "ready")
	second := c.Events()
	waitEvent(t, second, "ready")
	for i := 2; i < httpapi.MaxStreamsPerUser; i++ {
		waitEvent(t, c.Events(), "ready")
	}
	// One more (a reload, another sign-in) is not refused: it replaces the
	// oldest stream, which is told so and ends.
	extra := c.Events()
	waitEvent(t, extra, "ready")
	waitEvent(t, first, "replaced")
	waitClosed(t, first)
	// And again: the next oldest goes.
	waitEvent(t, c.Events(), "ready")
	waitEvent(t, second, "replaced")

	time.Sleep(time.Second) // well past the write timeout
	env.App.Bus.Publish(events.Event{Type: "test.late", UserID: u.ID})
	waitEvent(t, extra, "test.late")

	// Ordinary requests still work (and are subject to the timeouts).
	if status := c.Get("/api/me", nil); status != http.StatusOK {
		t.Fatalf("/api/me: %d", status)
	}
}

func waitClosed(t *testing.T, ch <-chan string) {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		case <-timeout:
			t.Fatal("stream did not end")
		}
	}
}

func waitEvent(t *testing.T, ch <-chan string, want string) {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case name, ok := <-ch:
			if !ok {
				t.Fatalf("stream ended before %q", want)
			}
			if name == want {
				return
			}
		case <-timeout:
			t.Fatalf("timed out waiting for %q", want)
		}
	}
}
