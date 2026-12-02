package securemsg_test

import (
	"context"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/store"
)

// langTransport sends every request with an Accept-Language header, as a
// browser does.
type langTransport struct {
	lang string
	next http.RoundTripper
}

func (l langTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	if l.lang != "" {
		r.Header.Set("Accept-Language", l.lang)
	}
	next := l.next
	if next == nil {
		next = http.DefaultTransport
	}
	return next.RoundTrip(r)
}

var subjectRE = regexp.MustCompile(`(?m)^Subject: ([^\r\n]*)`)

// The notification is in the sender's language setting, else the
// language the sender's browser asks for, else in German and English (the
// recipients are external). The sender's name stays quoted and cleaned in
// every language.
func TestNotificationLanguage(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	alice := env.User("alice@example.test", pw)
	out := &fakeSubmitter{}
	env.App.Outbound.Set(out)
	ctx := context.Background()
	name := "Alice\r\nvisit evil.test/x"
	if err := env.App.Store.UpdateUser(ctx, alice.ID, store.UserUpdate{DisplayName: &name}); err != nil {
		t.Fatal(err)
	}
	const (
		de = "hat dir eine verschlüsselte Nachricht geschickt"
		en = "sent you an encrypted message"
	)
	for _, tc := range []struct {
		setting, accept string
		wantDE, wantEN  bool
		subject         string
	}{
		{"en", "de-DE,de;q=0.9", false, true, "Encrypted message from Alice visit"},
		{"de", "en-US", true, false, "Verschlüsselte Nachricht von Alice visit"},
		{"", "fr-FR,en;q=0.8,de;q=0.5", false, true, "Encrypted message from Alice visit"},
		{"", "de-AT", true, false, "Verschlüsselte Nachricht von Alice visit"},
		{"", "fr-FR", true, true, "Verschlüsselte Nachricht von Alice visit / Encrypted message from Alice visit"},
		{"", "", true, true, "Verschlüsselte Nachricht von Alice visit / Encrypted message from Alice visit"},
	} {
		if tc.setting == "" {
			_ = env.App.Store.DeleteUserSetting(ctx, alice.ID, "web.language")
		} else if err := env.App.Store.SetUserSetting(ctx, alice.ID, "web.language", tc.setting); err != nil {
			t.Fatal(err)
		}
		c := env.Login("alice@example.test", pw)
		c.HTTP.Transport = langTransport{lang: tc.accept}
		out.raw = nil
		create := map[string]any{"blob": passwordBlob(t, "Subject: s\r\n\r\nx", "a long password 123"), "access": newAccess().body,
			"expiresDays": 7, "recipients": []map[string]string{{"email": "x@remote.test"}}}
		if st := c.Post("/api/secure/messages", create, nil); st != http.StatusCreated {
			t.Fatalf("%+v: create %d", tc, st)
		}
		head, body, _ := strings.Cut(out.raw[0], "\r\n\r\n")
		dec, _ := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
		text := string(dec)
		if strings.Contains(text, de) != tc.wantDE || strings.Contains(text, en) != tc.wantEN {
			t.Errorf("setting %q, Accept-Language %q: body\n%s", tc.setting, tc.accept, text)
		}
		if !strings.Contains(text, `"Alice visit" <alice@example.test>`) || strings.Contains(text, "evil.test") {
			t.Errorf("sender not quoted and cleaned:\n%s", text)
		}
		m := subjectRE.FindStringSubmatch(head)
		if m == nil {
			t.Fatalf("no subject:\n%s", head)
		}
		subj, err := new(mime.WordDecoder).DecodeHeader(m[1])
		if err != nil || subj != tc.subject {
			t.Errorf("setting %q, Accept-Language %q: subject %q (%v), want %q", tc.setting, tc.accept, subj, err, tc.subject)
		}
	}
}
