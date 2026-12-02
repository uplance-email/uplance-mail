package securemsg_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"uplancemail/internal/aliases"
	"uplancemail/internal/apptest"
	"uplancemail/internal/securemsg"
	"uplancemail/internal/store"
)

// aliasMessage sends a password message from from (an alias of the user's,
// as is or "+tagged") and returns the recipient's link and its access key.
func aliasMessage(t *testing.T, c *apptest.Client, out *fakeSubmitter, from string) (string, access) {
	t.Helper()
	acc := newAccess()
	var created securemsg.StatusDTO
	var e apptest.APIError
	if st := c.Do(http.MethodPost, "/api/secure/messages", map[string]any{"blob": passwordBlob(t, "Subject: s\r\n\r\ntext", "a long password 123"),
		"access": acc.body, "expiresDays": 3, "from": from, "fromName": "",
		"recipients": []map[string]string{{"email": "x@remote.test"}}}, &created, &e); st != http.StatusCreated {
		t.Fatalf("create from %s: %d %+v", from, st, e)
	}
	return links(t, out.raw[len(out.raw)-1:])["x@remote.test"], acc
}

// noReplyKey fails when the /s/ page offers a reply (the account key, whose
// UID and fingerprint name the account) or the reply endpoint accepts one.
func noReplyKey(t *testing.T, env *apptest.Env, link string, acc access, what string) {
	t.Helper()
	anon := env.Client()
	var info securemsg.PublicInfo
	if st := anon.Get("/api/secure/s/"+link, &info); st != http.StatusOK {
		t.Fatalf("%s: info: %d", what, st)
	}
	if info.CanReply || info.ReplyKey != "" {
		t.Fatalf("%s: the page offers the account key: canReply=%v", what, info.CanReply)
	}
	var re apptest.APIError
	st := anon.Do(http.MethodPost, "/api/secure/s/"+link+"/reply", map[string]any{"access": acc.key,
		"blob": []byte("x"), "encMeta": []byte("x"), "size": 1}, nil, &re)
	if st != http.StatusConflict || re.Error.Code != "no_key" {
		t.Fatalf("%s: reply: %d %+v", what, st, re)
	}
}

// unflag clears from_alias, as on a message from before that column.
func unflag(t *testing.T, env *apptest.Env) {
	t.Helper()
	err := env.App.Store.Write(context.Background(), func(tx *store.Tx) error {
		_, err := tx.ExecContext(context.Background(), `UPDATE securemsg_messages SET from_alias = 0`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Deleting the alias must not turn its links into ones that hand out the
// account key: whether a message came from an alias is recorded when it is
// sent, not looked up among the live aliases.
func TestAliasDeletedKeepsKeyHidden(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	env.User("alice@example.test", pw)
	out := &fakeSubmitter{}
	env.App.Outbound.Set(out)
	c := env.Login("alice@example.test", pw)
	var a aliases.AliasDTO
	if st := c.Post("/api/aliases", map[string]any{"label": "shop"}, &a); st != http.StatusCreated {
		t.Fatalf("create alias: %d", st)
	}
	link, acc := aliasMessage(t, c, out, a.Email)
	noReplyKey(t, env, link, acc, "live alias")
	if st := c.Do(http.MethodDelete, fmt.Sprintf("/api/aliases/%d", a.ID), nil, nil, nil); st >= 300 {
		t.Fatalf("delete alias: %d", st)
	}
	noReplyKey(t, env, link, acc, "deleted alias")

	// A message from before the flag existed (from_alias 0): the register of
	// issued aliases still knows the deleted alias.
	unflag(t, env)
	noReplyKey(t, env, link, acc, "deleted alias, unflagged message")
}

// "alias+tag@" is delivered to the alias and may be sent from: its messages
// get no reply key either, like the bare alias.
func TestAliasTaggedNoReplyKey(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	env.User("alice@example.test", pw)
	out := &fakeSubmitter{}
	env.App.Outbound.Set(out)
	c := env.Login("alice@example.test", pw)
	var a aliases.AliasDTO
	if st := c.Post("/api/aliases", map[string]any{"label": "shop"}, &a); st != http.StatusCreated {
		t.Fatalf("create alias: %d", st)
	}
	at := strings.LastIndexByte(a.Email, '@')
	tagged := a.Email[:at] + "+News" + a.Email[at:]
	link, acc := aliasMessage(t, c, out, tagged)
	noReplyKey(t, env, link, acc, tagged)
	// Also when only the live lookup (not the recorded flag) can tell.
	unflag(t, env)
	noReplyKey(t, env, link, acc, tagged+", unflagged message")
}

// A password message answering mail that reached a now deleted alias is
// refused from an empty From and from the account address (alias_lost):
// it would show the recipient who is behind the alias.
func TestReplyToLostAliasNeedsSender(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	alice := env.User("alice@example.test", pw)
	out := &fakeSubmitter{}
	env.App.Outbound.Set(out)
	c := env.Login("alice@example.test", pw)
	var a aliases.AliasDTO
	if st := c.Post("/api/aliases", map[string]any{"label": "shop"}, &a); st != http.StatusCreated {
		t.Fatalf("create alias: %d", st)
	}
	if err := env.SMTPSend("x@remote.test", []string{a.Email}, "From: x@remote.test\r\nTo: "+a.Email+"\r\nSubject: hi\r\nMessage-ID: <l1@remote.test>\r\n\r\nhello\r\n"); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	inbox, _ := env.App.Store.MailboxBySpecialUse(ctx, alice.ID, store.SpecialInbox)
	ms, err := env.App.Store.ListMessages(ctx, store.ListParams{MailboxID: inbox.ID})
	if err != nil || len(ms) != 1 {
		t.Fatalf("inbox: %d %v", len(ms), err)
	}
	if st := c.Do(http.MethodDelete, fmt.Sprintf("/api/aliases/%d", a.ID), nil, nil, nil); st >= 300 {
		t.Fatalf("delete alias: %d", st)
	}
	for _, from := range []string{"", "alice@example.test"} {
		var e apptest.APIError
		st := c.Do(http.MethodPost, "/api/secure/messages", map[string]any{"blob": passwordBlob(t, "Subject: s\r\n\r\ntext", "a long password 123"),
			"access": newAccess().body, "expiresDays": 3, "from": from, "replyToId": ms[0].ID,
			"recipients": []map[string]string{{"email": "x@remote.test"}}}, nil, &e)
		if st != http.StatusConflict || e.Error.Code != "alias_lost" {
			t.Fatalf("from %q: %d %+v", from, st, e)
		}
	}
	if strings.Join(out.raw, "") != "" {
		t.Fatal("a link was sent")
	}
}
