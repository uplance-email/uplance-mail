package jobs_test

import (
	"bytes"
	"context"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

type sentMail struct {
	To, From, Subject, Body string
}

type fakeOutbound struct {
	mu   sync.Mutex
	sent []sentMail
}

func (f *fakeOutbound) Submit(_ context.Context, sub submit.Submission) (submit.Receipt, error) {
	r, err := sub.Message.Open()
	if err != nil {
		return submit.Receipt{}, err
	}
	defer r.Close()
	raw, _ := io.ReadAll(r)
	head, body, _ := bytes.Cut(raw, []byte("\r\n\r\n"))
	dec, _ := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body)))
	var subject string
	for _, line := range strings.Split(string(head), "\r\n") {
		if v, ok := strings.CutPrefix(line, "Subject: "); ok {
			subject, _ = new(mime.WordDecoder).DecodeHeader(v)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, to := range sub.Rcpts {
		f.sent = append(f.sent, sentMail{To: to, From: sub.MailFrom, Subject: subject, Body: string(dec)})
	}
	return submit.Receipt{ID: int64(len(f.sent))}, nil
}

func (f *fakeOutbound) SubmitTx(ctx context.Context, _ *store.Tx, sub submit.Submission) (submit.Receipt, error) {
	return f.Submit(ctx, sub)
}

func (f *fakeOutbound) all() []sentMail {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sentMail(nil), f.sent...)
}

// wait returns the mails once there are n (or fails after 5 s).
func (f *fakeOutbound) wait(t *testing.T, n int) []sentMail {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if got := f.all(); len(got) >= n {
			return got
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%d confirmation mails, want %d", len(f.all()), n)
	return nil
}

// A stored application gets one confirmation from the system sender, with
// the posting's title and the name only; honeypot hits and repeats get none.
func TestApplyConfirmation(t *testing.T) {
	f := setup(t)
	out := &fakeOutbound{}
	f.env.App.Outbound.Set(out)
	p := f.create(t, posting("Support Engineer", "open"))

	b := applyBody("Ada@Example.com")
	b["name"] = "Ada\u2028Lovelace"
	b["message"] = "Buy now at https://spam.example"
	if st, e := f.apply(f.from("203.0.113.1"), p.Slug, b); st != http.StatusCreated {
		t.Fatalf("apply: %d %+v", st, e)
	}
	got := out.wait(t, 1)
	m := got[0]
	if m.To != "Ada@Example.com" || m.From != "noreply@uplance.test" || !strings.Contains(m.Subject, "Bewerbung") {
		t.Fatalf("mail %+v", m)
	}
	for _, s := range []string{"Hallo Ada Lovelace,", "Hello Ada Lovelace,", "„Support Engineer“", "\"Support Engineer\"",
		"6 Monate", "12 Monate", "6 months", "12 months", "per E-Mail", "by e-mail"} {
		if !strings.Contains(m.Body, s) {
			t.Fatalf("body lacks %q:\n%s", s, m.Body)
		}
	}
	for _, s := range []string{"spam.example", "Buy now", "cv.pdf", "\u2028"} {
		if strings.Contains(m.Body, s) {
			t.Fatalf("body echoes %q:\n%s", s, m.Body)
		}
	}

	// A repeat (in another case) and a honeypot hit: 201, no mail.
	if st, _ := f.apply(f.from("203.0.113.2"), p.Slug, applyBody("ADA@example.COM")); st != http.StatusCreated {
		t.Fatalf("repeat: %d", st)
	}
	hp := applyBody("bot@example.com")
	hp["website"] = "http://spam.example"
	if st, _ := f.apply(f.from("203.0.113.3"), p.Slug, hp); st != http.StatusCreated {
		t.Fatalf("honeypot: %d", st)
	}
	// A second real application is the marker that the others were handled.
	if st, _ := f.apply(f.from("203.0.113.4"), p.Slug, applyBody("grace@example.com")); st != http.StatusCreated {
		t.Fatalf("second: %d", st)
	}
	out.wait(t, 2)
	time.Sleep(200 * time.Millisecond)
	if got := out.all(); len(got) != 2 || got[1].To != "grace@example.com" {
		t.Fatalf("mails %+v", got)
	}
}

// Without outbound mail the application still succeeds, and nothing is sent.
func TestApplyConfirmationNoSender(t *testing.T) {
	f := setup(t)
	p := f.create(t, posting("No sender", "open"))
	if st, e := f.apply(f.from("203.0.113.9"), p.Slug, applyBody("ada@example.com")); st != http.StatusCreated {
		t.Fatalf("apply: %d %+v", st, e)
	}
	if n := len(f.applications(t, p.ID)); n != 1 {
		t.Fatalf("%d applications", n)
	}
}
