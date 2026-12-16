package admin_test

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/legal/terms"
	"uplancemail/internal/store"
)

// Suspending an account sends it a statement of reasons with the
// moderator's reason (also to the recovery address: it cannot sign in);
// unsuspending tells it that it is active again, and saving other fields
// sends nothing. The user page shows the accepted terms version.
func TestSuspensionStatementAndTerms(t *testing.T) {
	env, root, _ := start(t)
	ctx := context.Background()
	ann, err := env.App.Store.UserByEmail(ctx, "ann@uplance.test")
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/admin/users/" + strconv.FormatInt(ann.ID, 10)
	if code := root.Patch(path, map[string]any{"status": "suspended", "statusReason": "Versand von Phishing-Mails.", "automatedDetection": true}, nil); code != http.StatusOK {
		t.Fatalf("suspend: HTTP %d", code)
	}
	var n int
	var body string
	var recovery bool
	if err := env.App.Store.Reader().QueryRowContext(ctx, `SELECT count(*), COALESCE(max(body), ''), COALESCE(max(mail_recovery), 0)
		FROM notices_items WHERE user_id = ? AND kind = 'account_suspended'`, ann.ID).Scan(&n, &body, &recovery); err != nil {
		t.Fatal(err)
	}
	if n != 1 || !recovery || !contains(body, "Versand von Phishing-Mails.", "Automatische Prüfungen haben zur Erkennung beigetragen", "#sperrung") {
		t.Fatalf("statement: %d %v\n%s", n, recovery, body)
	}
	root.Patch(path, map[string]any{"status": "suspended"}, nil) // already suspended: no second one
	root.Patch(path, map[string]any{"status": "active"}, nil)
	root.Patch(path, map[string]any{"status": "active"}, nil) // already active: no second one
	root.Patch(path, map[string]any{"displayName": "Ann"}, nil)
	env.App.Store.Reader().QueryRowContext(ctx, `SELECT count(*) FROM notices_items WHERE user_id = ?`, ann.ID).Scan(&n)
	var restored string
	env.App.Store.Reader().QueryRowContext(ctx, `SELECT COALESCE(max(title), '') FROM notices_items WHERE user_id = ? AND kind = 'restored'`, ann.ID).Scan(&restored)
	if n != 2 || restored != "Dein Konto ist wieder aktiv" {
		t.Errorf("notices after unsuspend: %d, restored %q", n, restored)
	}

	var d struct {
		User struct {
			TermsVersion    string     `json:"termsVersion"`
			TermsAcceptedAt *time.Time `json:"termsAcceptedAt"`
		} `json:"user"`
	}
	u := &d.User
	if root.Get(path, &d); u.TermsVersion != "" || u.TermsAcceptedAt != nil {
		t.Errorf("terms of an account made without sign-up: %+v", u)
	}
	at := time.Now().Add(-time.Hour).Truncate(time.Millisecond)
	if err := env.App.Store.Write(ctx, func(tx *store.Tx) error { return tx.RecordTermsAcceptance(ctx, ann.ID, terms.Version, at) }); err != nil {
		t.Fatal(err)
	}
	if root.Get(path, &d); u.TermsVersion != terms.Version || u.TermsAcceptedAt == nil || !u.TermsAcceptedAt.Equal(at) {
		t.Errorf("terms on the user page: %+v", u)
	}
}

func contains(s string, parts ...string) bool {
	for _, p := range parts {
		if !strings.Contains(s, p) {
			return false
		}
	}
	return true
}
