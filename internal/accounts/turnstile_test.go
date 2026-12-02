package accounts

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// A refused sign-up on uplance.email left no trace on the server: the
// siteverify answer's error codes were dropped and 4xx answers are not in
// the access log. Now Cloudflare's reason is logged, and a wrong secret
// (which fails every sign-up) at error level.
func TestTurnstileLogsWhyItRefused(t *testing.T) {
	var answer string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		q, _ := url.ParseQuery(string(body))
		if q.Get("secret") != "s3cret" || q.Get("response") != "tok" || q.Has("remoteip") {
			t.Errorf("siteverify form = %v", q)
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, answer)
	}))
	defer srv.Close()

	for _, tc := range []struct {
		name, answer string
		ok           bool
		log          string // "" = nothing logged
	}{
		{"solved", `{"success":true,"error-codes":[],"hostname":"uplance.email"}`, true, ""},
		{"wrong secret", `{"success":false,"error-codes":["invalid-input-secret"]}`, false,
			`level=ERROR msg="turnstile refused our secret: every sign-up fails until UPLANCEMAIL_ACCOUNTS_TURNSTILE_SECRET is fixed" codes=[invalid-input-secret]`},
		{"missing secret", `{"success":false,"error-codes":["missing-input-secret"]}`, false, `level=ERROR`},
		{"token used twice", `{"success":false,"error-codes":["timeout-or-duplicate"]}`, false,
			`level=INFO msg="turnstile refused a token" codes=[timeout-or-duplicate]`},
		{"no codes", `{"success":false}`, false, `level=INFO msg="turnstile refused a token" codes=[]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answer = tc.answer
			var buf bytes.Buffer
			v := &turnstile{secret: "s3cret", client: srv.Client(), url: srv.URL,
				log: slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{ReplaceAttr: dropTime}))}
			ok, err := v.Verify(context.Background(), "tok")
			if err != nil || ok != tc.ok {
				t.Fatalf("Verify = %v, %v; want %v", ok, err, tc.ok)
			}
			got := strings.TrimSpace(buf.String())
			if tc.log == "" && got != "" || tc.log != "" && !strings.Contains(got, tc.log) {
				t.Fatalf("log = %q, want %q", got, tc.log)
			}
			if strings.Contains(got, "s3cret") || strings.Contains(got, "=tok") {
				t.Fatalf("log carries the secret or the token: %q", got)
			}
		})
	}

	// Without a logger (tests, other callers) it still answers.
	answer = `{"success":false,"error-codes":["invalid-input-secret"]}`
	if ok, err := (&turnstile{secret: "s3cret", client: srv.Client(), url: srv.URL}).Verify(context.Background(), "tok"); ok || err != nil {
		t.Fatalf("Verify without log = %v, %v", ok, err)
	}
}

// A token is bound to its form (Turnstile action) and to the captcha
// origin: one solved for sign-up does not book, and one solved elsewhere
// is refused.
func TestTurnstileActionAndHostname(t *testing.T) {
	var answer string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, answer)
	}))
	defer srv.Close()
	v := &turnstile{secret: "s3cret", client: srv.Client(), url: srv.URL}
	bindCaptcha(v, CaptchaActionBooking, "Captcha.Uplance.Test", false)
	for _, tc := range []struct {
		answer string
		ok     bool
	}{
		{`{"success":true,"action":"booking","hostname":"captcha.uplance.test"}`, true},
		{`{"success":true,"action":"signup","hostname":"captcha.uplance.test"}`, false},
		{`{"success":true,"hostname":"captcha.uplance.test"}`, false},
		{`{"success":true,"action":"booking","hostname":"evil.test"}`, false},
		{`{"success":false,"action":"booking","hostname":"captcha.uplance.test"}`, false},
	} {
		answer = tc.answer
		if ok, err := v.Verify(context.Background(), "tok"); err != nil || ok != tc.ok {
			t.Errorf("%s: %v %v, want %v", tc.answer, ok, err, tc.ok)
		}
	}
	// Without a captcha origin (development) the host name is not checked.
	inline := &turnstile{secret: "s3cret", client: srv.Client(), url: srv.URL}
	bindCaptcha(inline, CaptchaActionSignup, "", false)
	answer = `{"success":true,"action":"signup","hostname":"localhost"}`
	if ok, _ := inline.Verify(context.Background(), "tok"); !ok {
		t.Error("inline token refused")
	}

	// Cloudflare's test secret answers without an action and with the host
	// example.com: accepted in development only, never in production.
	answer = `{"success":true,"hostname":"example.com"}`
	for _, dev := range []bool{true, false} {
		tv := &turnstile{secret: "1x0000000000000000000000000000000AA", client: srv.Client(), url: srv.URL}
		bindCaptcha(tv, CaptchaActionBooking, "captcha.uplance.test", dev)
		if ok, _ := tv.Verify(context.Background(), "tok"); ok != dev {
			t.Errorf("test secret, dev=%v: ok=%v", dev, ok)
		}
	}
	// A real secret gets no such exception in development.
	realKey := &turnstile{secret: "0x4AAAA-real-secret", client: srv.Client(), url: srv.URL}
	bindCaptcha(realKey, CaptchaActionBooking, "captcha.uplance.test", true)
	if ok, _ := realKey.Verify(context.Background(), "tok"); ok {
		t.Error("answer without action accepted for a real secret")
	}
}

func dropTime(_ []string, a slog.Attr) slog.Attr {
	if a.Key == slog.TimeKey {
		return slog.Attr{}
	}
	return a
}

func TestFieldNamesSorted(t *testing.T) {
	got := fieldNames(map[string]string{"password": "x", "acceptTerms": "y", "localPart": "z"})
	if strings.Join(got, ",") != "acceptTerms,localPart,password" {
		t.Fatalf("fieldNames = %v", got)
	}
	if got := fieldNames(nil); len(got) != 0 {
		t.Fatalf("fieldNames(nil) = %v", got)
	}
}
