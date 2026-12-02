package e2e_test

// An SMTP submission connection re-checks its login before MAIL, RCPT and
// DATA (Store.AuthState), as IMAP and DAV do: a reset by someone else, a
// suspension, a password change (auth epoch) or the revocation of the app
// password it logged in with ends it.

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"

	"uplancemail/internal/apptest"
	"uplancemail/internal/store"
)

func submissionDial(t *testing.T, env *apptest.Env, login, password string) *smtp.Client {
	t.Helper()
	c, err := smtp.DialStartTLS(env.App.Addr("submission"), env.TLSClientConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.Hello("client.test"); err != nil {
		t.Fatal(err)
	}
	if err := c.Auth(sasl.NewPlainClient("", login, password)); err != nil {
		t.Fatal(err)
	}
	return c
}

func submissionMsg(id string) string {
	return "From: alice@example.test\r\nTo: bob@example.test\r\nSubject: " + id + "\r\n" +
		"Message-ID: <" + id + "@example.test>\r\nDate: Tue, 24 Nov 2026 10:00:00 +0000\r\n\r\nhello\r\n"
}

// submissionRefused asserts the connection is refused with the generic 421
// and closed: a further command fails too.
func submissionRefused(t *testing.T, c *smtp.Client, id string) {
	t.Helper()
	err := c.SendMail("alice@example.test", []string{"bob@example.test"}, strings.NewReader(submissionMsg(id)))
	var se *smtp.SMTPError
	if err == nil {
		t.Fatalf("%s: the old connection still sends", id)
	}
	if !errorsAs(err, &se) || se.Code != 421 || !strings.Contains(se.Message, "Authentication no longer valid") {
		t.Fatalf("%s: want the generic 421, got %v", id, err)
	}
	// The server closes it right after the reply.
	for deadline := time.Now().Add(3 * time.Second); c.Noop() == nil; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s: the connection stays open", id)
		}
	}
}

func errorsAs(err error, se **smtp.SMTPError) bool {
	s, ok := err.(*smtp.SMTPError)
	if ok {
		*se = s
	}
	return ok
}

func TestSubmissionSessionEndsOnCredentialChange(t *testing.T) {
	env := apptest.Start(t)
	ctx := context.Background()
	env.Domain("example.test")
	a := env.User("alice@example.test", "alice password 1")
	env.User("bob@example.test", "bob password 1")

	setStatus := func(status string) {
		if err := env.App.Store.Write(ctx, func(tx *store.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE users SET status = ? WHERE id = ?`, status, a.ID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("suspension", func(t *testing.T) {
		c := submissionDial(t, env, "alice@example.test", "alice password 1")
		if err := c.SendMail("alice@example.test", []string{"bob@example.test"}, strings.NewReader(submissionMsg("before-suspend"))); err != nil {
			t.Fatalf("send before the change: %v", err)
		}
		setStatus(store.UserSuspended)
		defer setStatus(store.UserActive)
		submissionRefused(t, c, "after-suspend")
	})

	t.Run("password change (auth epoch)", func(t *testing.T) {
		c := submissionDial(t, env, "alice@example.test", "alice password 1")
		if err := env.App.Store.BumpAuthEpoch(ctx, a.ID); err != nil {
			t.Fatal(err)
		}
		submissionRefused(t, c, "after-epoch")
	})

	t.Run("revoked app password", func(t *testing.T) {
		appPw, ap, err := env.App.Auth.CreateAppPassword(ctx, a.ID, "phone")
		if err != nil {
			t.Fatal(err)
		}
		c := submissionDial(t, env, "alice@example.test", appPw)
		if err := c.Mail("alice@example.test", nil); err != nil {
			t.Fatalf("MAIL before the revocation: %v", err)
		}
		if err := env.App.Store.DeleteAppPassword(ctx, a.ID, ap.ID); err != nil {
			t.Fatal(err)
		}
		// mid-transaction: the next RCPT is refused
		err = c.Rcpt("bob@example.test", nil)
		var se *smtp.SMTPError
		if err == nil || !errorsAs(err, &se) || se.Code != 421 {
			t.Fatalf("RCPT after the revocation: %v", err)
		}
	})

	// Last: the reset leaves the account restricted.
	t.Run("reset by someone else", func(t *testing.T) {
		c := submissionDial(t, env, "alice@example.test", "alice password 1")
		u, err := env.App.Store.UserByID(ctx, a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := env.App.Keys.ResetByOther(ctx, u, "given password 1", ""); err != nil {
			t.Fatal(err)
		}
		submissionRefused(t, c, "after-reset")
	})
}
