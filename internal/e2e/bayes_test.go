package e2e_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"

	"uplancemail/internal/app"
	"uplancemail/internal/apptest"
	"uplancemail/internal/crypt"
	"uplancemail/internal/store"
)

type bayesModel struct {
	UserID int64 `json:"userId"`
	Spam   int64 `json:"spam"`
	Ham    int64 `json:"ham"`
}

type bayesStatus struct {
	Global bayesModel   `json:"global"`
	Users  []bayesModel `json:"users"`
	Queue  int64        `json:"queue"`
}

// waitBayes polls the admin API until the user's model has the counts.
func waitBayes(t *testing.T, admin *apptest.Client, userID, spam, ham int64) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var st bayesStatus
	for time.Now().Before(deadline) {
		st = bayesStatus{}
		if code := admin.Get("/api/admin/inbound/bayes", &st); code != 200 {
			t.Fatalf("GET bayes: %d", code)
		}
		for _, u := range st.Users {
			if u.UserID == userID && u.Spam == spam && u.Ham == ham && st.Queue == 0 {
				return
			}
		}
		if spam == 0 && ham == 0 && len(st.Users) == 0 && st.Queue == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("model of user %d: %+v, want spam=%d ham=%d", userID, st, spam, ham)
}

func TestBayesLearnsFromIMAPMovesAndWebmail(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	alice := env.User("alice@example.test", password)
	env.Admin("root@example.test", password)
	admin := env.Login("root@example.test", password)
	web := env.Login("alice@example.test", password)
	for _, s := range []string{"Cheap pills offer", "Lottery winner", "Quarterly report"} {
		if err := env.SMTPSend("bob@remote.test", []string{"alice@example.test"}, rawMessage(s, "Body of "+s)); err != nil {
			t.Fatal(err)
		}
	}
	waitBayes(t, admin, alice.ID, 0, 0) // delivery alone trains nothing

	c, err := imapclient.DialTLS(env.App.Addr(app.ListenIMAPS), &imapclient.Options{TLSConfig: env.TLSClientConfig()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Login("alice@example.test", password).Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Select("INBOX", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	// IMAP MOVE of two messages into Junk: spam.
	if _, err := c.Move(imap.SeqSetNum(1, 2), "Junk").Wait(); err != nil {
		t.Fatal(err)
	}
	waitBayes(t, admin, alice.ID, 2, 0)

	// Moving one back out of Junk is a reversal: unlearned, then ham.
	if _, err := c.Select("Junk", nil).Wait(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Move(imap.SeqSetNum(1), "INBOX").Wait(); err != nil {
		t.Fatal(err)
	}
	waitBayes(t, admin, alice.ID, 1, 1)

	// Deleting spam (Junk -> Trash) says nothing.
	if _, err := c.Move(imap.SeqSetNum(1), "Trash").Wait(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	waitBayes(t, admin, alice.ID, 1, 1)

	// Webmail: "Mark as spam" on an INBOX message, then "Not spam". The
	// web login gave alice a key: her subjects need the keyring.
	kr, err := env.App.Keys.Protocol(context.Background(), alice, password)
	if err != nil {
		t.Fatal(err)
	}
	ctx := crypt.WithKeyring(context.Background(), kr)
	inbox, err := env.App.Store.MailboxBySpecialUse(ctx, alice.ID, store.SpecialInbox)
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := env.App.Store.ListMessages(ctx, store.ListParams{MailboxID: inbox.ID})
	if err != nil || len(msgs) != 2 {
		t.Fatalf("inbox: %d %v", len(msgs), err)
	}
	var target int64
	for _, m := range msgs {
		if strings.Contains(m.Subject, "Quarterly") {
			target = m.ID
		}
	}
	var res struct {
		Moved []struct{ NewID int64 } `json:"moved"`
	}
	if code := web.Post("/api/messages/spam", map[string]any{"ids": []int64{target}}, &res); code != 200 || len(res.Moved) != 1 {
		t.Fatalf("spam: %d %+v", code, res)
	}
	waitBayes(t, admin, alice.ID, 2, 1)
	if code := web.Post("/api/messages/notspam", map[string]any{"ids": []int64{res.Moved[0].NewID}}, &res); code != 200 {
		t.Fatalf("notspam: %d", code)
	}
	waitBayes(t, admin, alice.ID, 1, 2)
	var st bayesStatus
	admin.Get("/api/admin/inbound/bayes", &st)
	if st.Global.Spam != 1 || st.Global.Ham != 2 {
		t.Fatalf("global model %+v", st.Global)
	}
}
