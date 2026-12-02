package httpapi

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"uplancemail/internal/config"
)

func TestCSPReportLogsShapeOnly(t *testing.T) {
	var logs bytes.Buffer
	s := New(Options{Config: config.ForTest(t.TempDir(), nil), Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	h := s.Handler()
	post := func(body string) int {
		req := httptest.NewRequest(http.MethodPost, "http://mail.test/api/csp-report", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/csp-report")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	secret := "<p>private mail text 4711</p>"
	code := post(`{"csp-report":{"document-uri":"http://mail.test/mail/inbox/42?q=secret-query","effective-directive":"require-trusted-types-for",
		"violated-directive":"require-trusted-types-for","blocked-uri":"trusted-types-sink","script-sample":"Element innerHTML|` + secret + `",
		"source-file":"http://mail.test/assets/pages-AB12.js","line-number":7,"column-number":99}}`)
	if code != http.StatusNoContent {
		t.Fatalf("status %d", code)
	}
	out := logs.String()
	for _, want := range []string{"directive=require-trusted-types-for", "blocked=trusted-types-sink", "source=pages-AB12.js", "line=7", "column=99", "page=mail"} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %q: %s", want, out)
		}
	}
	for _, never := range []string{"4711", "private", "secret-query", "inbox/42", "192.0.2"} {
		if strings.Contains(out, never) {
			t.Errorf("log leaks %q: %s", never, out)
		}
	}

	// Another site's script and URL: only their kind.
	logs.Reset()
	post(`{"csp-report":{"document-uri":"https://evil.test/x","violated-directive":"script-src-elem https://x","blocked-uri":"https://evil.test/a.js?token=abc","source-file":"https://evil.test/b.js"}}`)
	if out := logs.String(); !strings.Contains(out, "blocked=https") || !strings.Contains(out, "source=external") || strings.Contains(out, "evil") || strings.Contains(out, "token") {
		t.Errorf("foreign URLs: %s", out)
	}

	// Garbage and floods: 204, and at most cspReportsPerMinute lines.
	if post(`not json`) != http.StatusNoContent || post(strings.Repeat("x", cspReportMax+10)) != http.StatusNoContent {
		t.Error("bad bodies must still answer 204")
	}
	// Inline handlers in mail HTML, refused while parsing: never logged, and
	// a flood of other reports leaves the Trusted Types budget alone.
	logs.Reset()
	for i := 0; i < 3*cspReportsPerMinute; i++ {
		post(`{"csp-report":{"effective-directive":"script-src-attr","blocked-uri":"inline"}}`)
		post(`{"csp-report":{"effective-directive":"img-src","blocked-uri":"data"}}`)
	}
	if strings.Contains(logs.String(), "script-src-attr") {
		t.Error("inline handler reports logged")
	}
	if n := strings.Count(logs.String(), "csp: refused"); n != cspOtherPerMinute-1 {
		t.Errorf("%d other lines in a minute, want %d (one went earlier)", n, cspOtherPerMinute-1)
	}
	logs.Reset()
	for i := 0; i < 2*cspReportsPerMinute; i++ {
		post(`{"csp-report":{"effective-directive":"require-trusted-types-for","blocked-uri":"trusted-types-sink"}}`)
	}
	if n := strings.Count(logs.String(), "csp: refused"); n != cspReportsPerMinute-1 {
		t.Errorf("%d Trusted Types lines, want %d (one went earlier)", n, cspReportsPerMinute-1)
	}
}
