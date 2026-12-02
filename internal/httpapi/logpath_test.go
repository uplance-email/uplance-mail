package httpapi

import "testing"

// Pre-audit I3: a password link's id never reaches the logs.
func TestLogPath(t *testing.T) {
	for in, want := range map[string]string{
		"/api/secure/s/abcDEF123":       "/api/secure/s/…",
		"/api/secure/s/abcDEF123/reply": "/api/secure/s/…/reply",
		"/api/secure/s/":                "/api/secure/s/…",
		"/api/secure/messages/42":       "/api/secure/messages/42",
		"/api/mail/messages/7":          "/api/mail/messages/7",
	} {
		if got := LogPath(in); got != want {
			t.Errorf("LogPath(%q) = %q, want %q", in, got, want)
		}
	}
}
