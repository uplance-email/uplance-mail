package domains_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/domains"
)

// A domain owner makes no sign-in v1 mailbox (docs/E2EE.md, "Account
// creation"): a setup link (shown to the owner, never mailed to the new
// mailbox) or a first password the user must change. Both count against
// the owner's limits; a refused password takes no mailbox and no storage.
func TestMailboxSetupModes(t *testing.T) {
	s := start(t)
	ctx := context.Background()
	st := s.env.App.Store
	tier, _ := st.DefaultTier(ctx)
	if err := domains.SetMaxMailboxes(ctx, st, tier.ID, 2); err != nil {
		t.Fatal(err)
	}
	d := s.addVerified(t, "setup.example")
	ann, _ := st.UserByEmail(ctx, "ann@uplance.test")
	pool := ann.QuotaBytes

	var mb mailboxDTO
	if code := s.c.Post(path(d.ID, "/mailboxes"), map[string]any{"localPart": "link"}, &mb); code != http.StatusCreated ||
		!mb.SetupPending || !strings.Contains(mb.SetupURL, "/setup#") {
		t.Fatalf("link mode: HTTP %d %+v", code, mb)
	}
	linkURL := mb.SetupURL
	if u, _ := st.UserByID(ctx, mb.ID); !u.SetupPending() || u.PasswordHash != "" {
		t.Fatalf("link mailbox: %+v", u)
	}
	// Nothing goes out to the new mailbox: the owner hands the link over.
	if boxes, _ := st.ListMailboxes(ctx, mb.ID); len(boxes) == 0 {
		t.Fatal("no mailboxes")
	} else {
		for _, b := range boxes {
			if b.Total != 0 {
				t.Fatalf("%d messages in %s of the new mailbox", b.Total, b.Name)
			}
		}
	}

	// A delegated domain administrator gives out no new link: it would
	// revoke the owner's and get its holder the account.
	s.env.User("bob@uplance.test", pw)
	bob := s.env.Login("bob@uplance.test", pw)
	grantVia(t, s.c, bob, d.ID, "bob@uplance.test")
	var e0 apptest.APIError
	if code := bob.Do(http.MethodPost, mbPath(d, mb.ID, "/setup-link"), nil, nil, &e0); code != http.StatusForbidden || e0.Error.Code != "owner_only" {
		t.Fatalf("delegated admin re-issues a link: HTTP %d %+v", code, e0)
	}
	if code := s.env.Client().Do(http.MethodPost, "/api/auth/setup/check", map[string]string{"token": apptest.SetupToken(linkURL)}, nil, &e0); code != http.StatusOK {
		t.Fatalf("the owner's link after the refused re-issue: HTTP %d", code)
	}

	// A new link replaces the first one.
	var again struct {
		SetupURL string `json:"setupUrl"`
	}
	if code := s.c.Post(mbPath(d, mb.ID, "/setup-link"), nil, &again); code != http.StatusOK || again.SetupURL == "" || again.SetupURL == linkURL {
		t.Fatalf("new link: HTTP %d %+v", code, again)
	}
	var e apptest.APIError
	if code := s.env.Client().Do(http.MethodPost, "/api/auth/setup/check", map[string]string{"token": apptest.SetupToken(linkURL)}, nil, &e); code != http.StatusBadRequest {
		t.Fatalf("older link: HTTP %d", code)
	}
	box := s.env.Setup(again.SetupURL, pw)
	if code := box.Get("/api/me", nil); code != http.StatusOK {
		t.Fatalf("signed in by the link: HTTP %d", code)
	}
	if code := s.c.Do(http.MethodPost, mbPath(d, mb.ID, "/setup-link"), nil, nil, &e); code != http.StatusConflict {
		t.Fatalf("link for a mailbox with a password: HTTP %d", code)
	}

	// Password mode; a weak one is refused and takes nothing.
	before, _ := st.UserByID(ctx, ann.ID)
	if code := s.c.Do(http.MethodPost, path(d.ID, "/mailboxes"), map[string]any{"localPart": "pw", "setup": "password", "password": "kurz"}, nil, &e); code != http.StatusUnprocessableEntity ||
		e.Error.FieldCodes["password"] == "" {
		t.Fatalf("weak first password: HTTP %d %+v", code, e)
	}
	if after, _ := st.UserByID(ctx, ann.ID); after.QuotaBytes != before.QuotaBytes {
		t.Fatalf("a refused mailbox took storage: %d -> %d", before.QuotaBytes, after.QuotaBytes)
	}
	mb = mailboxDTO{}
	if code := s.c.Post(path(d.ID, "/mailboxes"), map[string]any{"localPart": "pw", "setup": "password", "password": "given first password"}, &mb); code != http.StatusCreated ||
		mb.SetupPending || mb.SetupURL != "" {
		t.Fatalf("password mode: HTTP %d %+v", code, mb)
	}
	if u, _ := st.UserByID(ctx, mb.ID); u.AuthVersion != 2 || u.PasswordHash != "" || !u.PasswordChangeRequired() {
		t.Fatalf("password mailbox: %+v", u)
	}
	// The limit counts both.
	if code := s.c.Do(http.MethodPost, path(d.ID, "/mailboxes"), map[string]any{"localPart": "third"}, nil, &e); code != http.StatusForbidden {
		t.Fatalf("third mailbox over the limit: HTTP %d %+v", code, e)
	}
	if ann, _ = st.UserByID(ctx, ann.ID); ann.QuotaBytes >= pool {
		t.Fatalf("mailboxes took no storage from the owner: %d of %d", ann.QuotaBytes, pool)
	}
}
