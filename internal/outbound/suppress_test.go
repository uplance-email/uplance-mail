package outbound

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

func TestHardBounce(t *testing.T) {
	for _, c := range []struct {
		o    outcome
		want bool
	}{
		{outcome{perm: true, code: 550, status: "5.1.1"}, true},
		{outcome{perm: true, code: 550, status: "5.1.2"}, true},
		{outcome{perm: true, code: 550, status: "5.2.1"}, true},
		{outcome{perm: true, code: 0, status: "5.1.10"}, true}, // null MX
		{outcome{perm: true, code: 550, status: "5.7.1"}, false},
		{outcome{perm: true, code: 554, status: "5.7.26"}, false}, // DMARC
		{outcome{perm: true, code: 552, status: "5.2.2"}, false},  // mailbox full
		{outcome{perm: true, code: 0, status: "5.1.2"}, false},    // our own NXDOMAIN: maybe a DNS fault
		{outcome{perm: true, code: 0, status: "4.4.7"}, false},
		{outcome{perm: true, code: 550, status: "5.1.1", local: true}, false},
		{outcome{code: 450, status: "4.1.1"}, false},
	} {
		if got := hardBounce(c.o); got != c.want {
			t.Errorf("hardBounce(%+v) = %v", c.o, got)
		}
	}
}

// Only "the address does not exist" puts a recipient on the list; policy
// refusals do not. The sender is told "undeliverable", not "unsubscribed".
func TestPoolBounceSuppresses(t *testing.T) {
	p := poolSetup(t)
	ctx := context.Background()
	p.setPool(p.alice.ID, "bulk")
	rec, err := p.submit(submit.Submission{Kind: submit.KindUser, UserID: p.alice.ID, MailFrom: "letter@news.example",
		Rcpts: []string{"perm1@remote.test", "policy1@remote.test", "temp1@remote.test"}, Source: "test"},
		newsMsg("letter@news.example", "list@news.example"))
	if err != nil {
		t.Fatal(err)
	}
	p.waitRcpt(rec.ID, "perm1@remote.test", func(s rcptState) bool { return s.status == "failed" })
	p.waitRcpt(rec.ID, "policy1@remote.test", func(s rcptState) bool { return s.status == "failed" })
	p.waitRcpt(rec.ID, "temp1@remote.test", func(s rcptState) bool { return s.attempts >= 1 })
	k := p.q.unsubKeys(ctx)
	var source string
	if err := p.st.Reader().QueryRow(`SELECT source FROM outbound_suppressions WHERE user_id = ? AND rcpt_hash = ?`, p.alice.ID,
		k.rcptHash(p.alice.ID, "perm1@remote.test")).Scan(&source); err != nil || source != sourceBounce {
		t.Fatalf("bounce suppression: %q %v", source, err)
	}
	if u, b, _ := SuppressionCount(ctx, p.st, p.alice.ID); u != 0 || b != 1 {
		t.Fatalf("counts %d/%d: a policy refusal or temporary failure was suppressed", u, b)
	}
	rec, err = p.submit(submit.Submission{Kind: submit.KindUser, UserID: p.alice.ID, MailFrom: "letter@news.example",
		Rcpts: []string{"perm1@remote.test", "policy1@remote.test"}, Source: "test"}, newsMsg("letter@news.example", "list@news.example"))
	if err != nil || rec.Undeliverable != 1 || rec.Skipped != 0 {
		t.Fatalf("receipt %+v %v", rec, err)
	}
	_, err = p.submit(submit.Submission{Kind: submit.KindUser, UserID: p.alice.ID, MailFrom: "letter@news.example",
		Rcpts: []string{"perm1@remote.test"}, Source: "test"}, newsMsg("letter@news.example", "perm1@remote.test"))
	var re *submit.RecipientError
	if !errors.As(err, &re) || !strings.Contains(re.Reason, "undeliverable") || strings.Contains(re.Reason, "unsubscribed") {
		t.Fatalf("bounced recipient: %v", err)
	}
	// Main-address mail bounces are not recorded.
	rec, err = p.userSubmit("alice@example.test", []string{"perm2@remote.test"}, simpleMsg("alice@example.test", "perm2@remote.test", "x"))
	if err != nil {
		t.Fatal(err)
	}
	p.waitRcpt(rec.ID, "perm2@remote.test", func(s rcptState) bool { return s.status == "failed" })
	if _, b, _ := SuppressionCount(ctx, p.st, p.alice.ID); b != 1 {
		t.Fatalf("main-address bounce suppressed (%d)", b)
	}

	// An unsubscribe turns a bounce entry into one that stays; bounce
	// entries expire after a year, unsubscribes do not.
	err = p.st.Write(ctx, func(tx *store.Tx) error {
		old := time.Now().Add(-bounceSuppressionAge - time.Hour)
		if _, err := suppress(ctx, tx, p.alice.ID, k.rcptHash(p.alice.ID, "old-bounce@remote.test"), sourceBounce, old); err != nil {
			return err
		}
		if _, err := suppress(ctx, tx, p.alice.ID, k.rcptHash(p.alice.ID, "old-unsub@remote.test"), sourceBounce, old); err != nil {
			return err
		}
		if _, err := suppress(ctx, tx, p.alice.ID, k.rcptHash(p.alice.ID, "old-unsub@remote.test"), sourceUnsubscribe, old); err != nil {
			return err
		}
		// A later bounce does not demote it.
		_, err := suppress(ctx, tx, p.alice.ID, k.rcptHash(p.alice.ID, "old-unsub@remote.test"), sourceBounce, time.Now())
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	p.q.maintain(ctx)
	if u, b, _ := SuppressionCount(ctx, p.st, p.alice.ID); u != 1 || b != 1 {
		t.Fatalf("after expiry: %d unsubscribed, %d undeliverable", u, b)
	}
}

// An administrator takes a recipient off a customer's list by its
// address; the address is stored nowhere, the action is audited.
func TestSuppressionRemove(t *testing.T) {
	p := poolSetup(t)
	ctx := context.Background()
	k := p.q.unsubKeys(ctx)
	err := p.st.Write(ctx, func(tx *store.Tx) error {
		_, err := suppress(ctx, tx, p.alice.ID, k.rcptHash(p.alice.ID, "gone@remote.test"), sourceBounce, time.Now())
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	p.env.Admin("root@example.test", pw)
	admin := p.env.Login("root@example.test", pw)
	body := map[string]any{"userId": p.alice.ID, "address": "Gone@Remote.Test"}
	if s := p.env.Login("bob@example.test", pw).Post("/api/admin/outbound/suppressions/remove", body, nil); s != http.StatusForbidden {
		t.Fatalf("customer: HTTP %d", s)
	}
	var out struct{ Source string }
	if s := admin.Post("/api/admin/outbound/suppressions/remove", body, &out); s != 200 || out.Source != sourceBounce {
		t.Fatalf("remove: HTTP %d %+v", s, out)
	}
	if s := admin.Post("/api/admin/outbound/suppressions/remove", body, nil); s != http.StatusNotFound {
		t.Fatalf("second remove: HTTP %d", s)
	}
	if s := admin.Post("/api/admin/outbound/suppressions/remove", map[string]any{"userId": p.alice.ID, "address": "nope"}, nil); s != http.StatusUnprocessableEntity {
		t.Fatalf("bad address: HTTP %d", s)
	}
	var n int
	var detail string
	p.st.Reader().QueryRow(`SELECT count(*), max(detail) FROM audit_log WHERE action = 'outbound.suppression.remove'`).Scan(&n, &detail)
	if n != 1 || strings.Contains(strings.ToLower(detail), "gone") {
		t.Fatalf("audit %d %q", n, detail)
	}
	// Rank: not on a peer administrator.
	other := p.env.Admin("other@example.test", pw)
	if s := admin.Post("/api/admin/outbound/suppressions/remove", map[string]any{"userId": other.ID, "address": "x@remote.test"}, nil); s != http.StatusForbidden {
		t.Fatalf("peer admin: HTTP %d", s)
	}
}

// A valid one-click unsubscribe is never refused for its client address
// (providers post from shared addresses); invalid tokens are limited.
func TestUnsubscribeRateLimit(t *testing.T) {
	p := poolSetup(t)
	k := p.q.unsubKeys(context.Background())
	get := func(path string) int {
		t.Helper()
		res, err := http.Get(p.env.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	for i := 0; i < 2*unsubBadLimit.Max; i++ {
		if s := get("/u/" + k.token(p.alice.ID, "x@remote.test")); s != 200 {
			t.Fatalf("valid token %d: HTTP %d", i, s)
		}
	}
	last := 0
	for i := 0; i <= unsubBadLimit.Max; i++ {
		last = get("/u/not-a-token")
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("invalid token %d: HTTP %d", unsubBadLimit.Max+1, last)
	}
	if s := get("/u/" + k.token(p.alice.ID, "y@remote.test")); s != 200 {
		t.Fatalf("valid token after the invalid ones: HTTP %d", s)
	}
}

// The key in use is pinned by its fingerprint: a key that appears,
// changes or disappears refuses the start unless the rotation flag is set.
func TestUnsubscribeKeyPinned(t *testing.T) {
	p := poolSetup(t)
	ctx := context.Background()
	q := p.q
	id, _, _ := q.st.GetSetting(ctx, unsubKeyIDKey)
	stored, _, _ := q.st.GetSetting(ctx, unsubSettingKey)
	if id == "" || id != unsubKeyID(stored) || strings.Contains(id, stored) {
		t.Fatalf("fingerprint %q", id)
	}
	if err := q.ensureUnsubSecret(ctx); err != nil {
		t.Fatalf("same key again: %v", err)
	}
	q.opts.UnsubSecret = "a secret from the environment"
	if err := q.ensureUnsubSecret(ctx); err == nil || !strings.Contains(err.Error(), "ROTATE") {
		t.Fatalf("env key over a generated one: %v", err)
	}
	q.opts.UnsubRotate = true
	if err := q.ensureUnsubSecret(ctx); err != nil {
		t.Fatalf("rotation: %v", err)
	}
	q.opts.UnsubRotate = false
	if err := q.ensureUnsubSecret(ctx); err != nil {
		t.Fatalf("after rotation: %v", err)
	}
	q.opts.UnsubSecret = "" // removed again: the generated key is not the one in use
	if err := q.ensureUnsubSecret(ctx); err == nil {
		t.Fatal("env key removed: no error")
	}
}
