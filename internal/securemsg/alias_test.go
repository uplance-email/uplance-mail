package securemsg_test

import (
	"context"
	"io"
	"mime/quotedprintable"
	"net/http"
	"strings"
	"testing"

	"uplancemail/internal/aliases"
	"uplancemail/internal/apptest"
	"uplancemail/internal/securemsg"
	"uplancemail/internal/store"
)

// A password message from a hide-my-email alias (docs/ARCHITECTURE.md 5b):
// the notification and the /s/ page name the alias only, and the page gets
// no reply key (the account key names the account and its fingerprint would
// tie the alias to the account and the user's other aliases).
func TestSecureMessageFromAlias(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	alice := env.User("alice@example.test", pw)
	out := &fakeSubmitter{}
	env.App.Outbound.Set(out)
	ctx := context.Background()
	name := "Alice Example"
	if err := env.App.Store.UpdateUser(ctx, alice.ID, store.UserUpdate{DisplayName: &name}); err != nil {
		t.Fatal(err)
	}
	c := env.Login("alice@example.test", pw)
	var a aliases.AliasDTO
	if st := c.Post("/api/aliases", map[string]any{"label": "shop"}, &a); st != http.StatusCreated {
		t.Fatalf("create alias: %d", st)
	}
	pk, err := env.App.Store.ActivePublicKey(ctx, alice.ID)
	if err != nil {
		t.Fatal(err)
	}

	acc := newAccess()
	var created securemsg.StatusDTO
	var e apptest.APIError
	if st := c.Do(http.MethodPost, "/api/secure/messages", map[string]any{"blob": passwordBlob(t, "Subject: s\r\n\r\ntext", "a long password 123"),
		"access": acc.body, "expiresDays": 3, "from": a.Email, "fromName": "",
		"recipients": []map[string]string{{"email": "x@remote.test"}}}, &created, &e); st != http.StatusCreated {
		t.Fatalf("create: %d %+v", st, e)
	}
	if len(out.raw) != 1 {
		t.Fatalf("notifications: %d", len(out.raw))
	}
	raw := out.raw[0]
	head, body, _ := strings.Cut(raw, "\r\n\r\n")
	dec, _ := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
	for _, s := range []string{head, string(dec)} {
		low := strings.ToLower(s)
		if strings.Contains(low, "alice@") || strings.Contains(low, "alice example") || strings.Contains(low, strings.ToLower(pk.Fingerprint)) {
			t.Fatalf("the notification names the account:\n%s\n\n%s", head, dec)
		}
	}
	if !strings.Contains(head, "From: <"+a.Email+">") || !strings.Contains(string(dec), a.Email) {
		t.Fatalf("notification is not from the alias:\n%s\n\n%s", head, dec)
	}

	link := links(t, out.raw)["x@remote.test"]
	anon := env.Client()
	var info securemsg.PublicInfo
	if st := anon.Get("/api/secure/s/"+link, &info); st != http.StatusOK {
		t.Fatalf("info: %d", st)
	}
	if info.Sender != a.Email || info.SenderName != "" || info.CanReply || info.ReplyKey != "" {
		t.Fatalf("the page names more than the alias: %+v", info)
	}
	// A reply is refused (no key was offered for one).
	var re apptest.APIError
	st := anon.Do(http.MethodPost, "/api/secure/s/"+link+"/reply", map[string]any{"access": acc.key,
		"blob": []byte("x"), "encMeta": []byte("x"), "size": 1}, nil, &re)
	if st != http.StatusConflict || re.Error.Code != "no_key" {
		t.Fatalf("reply to an alias: %d %+v", st, re)
	}
}
