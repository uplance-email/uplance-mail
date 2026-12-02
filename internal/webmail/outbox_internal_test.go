package webmail

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/crypt"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

type countingSubmitter struct {
	mu sync.Mutex
	n  int
}

func (c *countingSubmitter) Submit(ctx context.Context, sub submit.Submission) (submit.Receipt, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n++
	return submit.Receipt{ID: int64(c.n)}, nil
}

func (c *countingSubmitter) SubmitTx(ctx context.Context, tx *store.Tx, sub submit.Submission) (submit.Receipt, error) {
	return c.Submit(ctx, sub)
}

func (c *countingSubmitter) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

// TestOutboxRestart plays a restart: what the previous run left in the
// outbox is handled by the new worker before anything else. A due message
// goes out; one caught in the middle of a submit returns to Drafts instead
// of maybe going twice; one still waiting stays.
func TestOutboxRestart(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	u := env.User("alice@example.test", "correct horse battery staple")
	out := &countingSubmitter{}
	env.App.Outbound.Set(out)
	ctx := context.Background()
	st := env.App.Store
	if err := st.SetUserSetting(ctx, u.ID, prefUndoSend, "30"); err != nil {
		t.Fatal(err)
	}
	c := env.Login("alice@example.test", "correct horse battery staple")
	send := func(subject string) int64 {
		t.Helper()
		var res SendResultDTO
		if s := c.Post("/api/send", map[string]any{"to": []map[string]string{{"email": "bob@remote.test"}}, "subject": subject, "text": "hi"}, &res); s != http.StatusAccepted {
			t.Fatalf("send %s: %d", subject, s)
		}
		return res.OutboxID
	}
	due, interrupted, waiting := send("Due"), send("Interrupted"), send("Waiting")
	if err := st.Write(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE webmail_outbox SET send_at = 0 WHERE id = ?`, due); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE webmail_outbox SET state = 'sending' WHERE id = ?`, interrupted)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// The new run. The running app's worker is still alive, and a late kick
	// from the sends above can make it claim "Due" first: the claim is atomic,
	// so exactly one of the two submits it, but the Sent copy may land a moment
	// after processOutbox returns. Hence the wait below.
	h := newHandlers(env.App)
	h.recoverOutbox(ctx)
	if _, err := h.processOutbox(ctx); err != nil {
		t.Fatal(err)
	}

	// The web login gave alice a key: read her sealed copies with it.
	kr, err := env.App.Keys.Protocol(ctx, u, "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	ctx = crypt.WithKeyring(ctx, kr)
	sent, _ := st.MailboxBySpecialUse(ctx, u.ID, store.SpecialSent)
	drafts, _ := st.MailboxBySpecialUse(ctx, u.ID, store.SpecialDrafts)
	outbox := func() []int64 {
		var left []int64
		rows, err := st.Reader().Query(`SELECT id FROM webmail_outbox ORDER BY id`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			left = append(left, id)
		}
		return left
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		ms, _ := st.ListMessages(ctx, store.ListParams{MailboxID: sent.ID})
		if left := outbox(); len(ms) == 1 && len(left) == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	if n := out.count(); n != 1 {
		t.Errorf("submissions = %d, want 1 (only the due one)", n)
	}
	if ms, _ := st.ListMessages(ctx, store.ListParams{MailboxID: sent.ID}); len(ms) != 1 || ms[0].Subject != "Due" {
		t.Errorf("sent: %d messages", len(ms))
	}
	if ms, _ := st.ListMessages(ctx, store.ListParams{MailboxID: drafts.ID}); len(ms) != 1 || ms[0].Subject != "Interrupted" {
		t.Errorf("drafts: %d messages", len(ms))
	}
	if left := outbox(); len(left) != 1 || left[0] != waiting {
		t.Errorf("outbox after restart: %v, want [%d]", left, waiting)
	}
}
