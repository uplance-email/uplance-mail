package outbound

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// A trusted sender's mail is scanned without the bulk, campaign and
// new-account scores; content scores still hold and reject it.
func TestTrustedSenderScoring(t *testing.T) {
	g := newSpamGuard(nil, nil, nil)
	set := defaultSpamSettings(nil)
	if errs := set.normalize(); errs != nil {
		t.Fatal(errs)
	}
	set.VirusScan = false
	now := time.Now()
	body := func(text string) func() (io.ReadCloser, error) {
		raw := "From: a@x.test\r\nSubject: November\r\nContent-Type: text/plain\r\n\r\n" + text + "\r\n"
		return func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(raw)), nil }
	}
	newsletter := strings.Repeat("Our shop has new autumn products and opening hours for the holidays. ", 4) + "https://shop.example/autumn"
	in := scanInput{Kind: submit.KindUser, User: &store.User{CreatedAt: now.Add(-time.Hour)}, Meta: &mailmsg.Meta{Subject: "November"},
		Rcpts: 300, Size: 1000, Open: body(newsletter), Now: now,
		HashCounts: func(string) (int, int) { return 900, 5 }}
	has := func(r *scanResult, prefix string) bool {
		for _, x := range r.Reasons {
			if strings.HasPrefix(x.Reason, prefix) {
				return true
			}
		}
		return false
	}
	plain := g.scan(context.Background(), set, in)
	if !has(plain, "bulk=") || !has(plain, "account=") || plain.Verdict == verdictAllow {
		t.Fatalf("untrusted: %s %+v", plain.Verdict, plain.Reasons)
	}
	in.Trusted = true
	trusted := g.scan(context.Background(), set, in)
	if has(trusted, "bulk=") || has(trusted, "account=") || trusted.Verdict != verdictAllow {
		t.Fatalf("trusted: %s %+v", trusted.Verdict, trusted.Reasons)
	}
	// Phishing content is held or rejected all the same.
	in.Meta = &mailmsg.Meta{Subject: "Account notice", From: []mailmsg.Address{{Name: "PayPal Security", Email: "news@news.example"}}}
	in.Open = body("Your account has been suspended. Verify your account within 24 hours or it will be closed: " +
		"click here to verify https://login.example/verify and enter your password and card details. " + newsletter)
	phish := g.scan(context.Background(), set, in)
	if !has(phish, "phish=") || phish.Verdict == verdictAllow {
		t.Fatalf("trusted phishing: %s %+v", phish.Verdict, phish.Reasons)
	}
}
