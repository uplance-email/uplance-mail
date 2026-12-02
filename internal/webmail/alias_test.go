package webmail_test

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"uplancemail/internal/aliases"
	"uplancemail/internal/apptest"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
	"uplancemail/internal/webmail"
)

// Hide-my-email aliases (docs/ARCHITECTURE.md 5b): nothing sent from an
// alias may name the account's address or its key, so that no recipient can
// tie the alias to the account or to the user's other aliases.

type aliasFixture struct {
	*fixture
	alias  string
	ownIDs map[uint64]bool
	fpr    string // the account key's fingerprint, lower-case hex
	own    openpgp.EntityList
	bob    *openpgp.Entity
}

func setupAlias(t *testing.T) *aliasFixture {
	f := setup(t)
	ctx := context.Background()
	name := "Alice Example"
	if err := f.env.App.Store.UpdateUser(ctx, f.user.ID, store.UserUpdate{DisplayName: &name}); err != nil {
		t.Fatal(err)
	}
	var a aliases.AliasDTO
	var e apptest.APIError
	if st := f.c.Do(http.MethodPost, "/api/aliases", map[string]any{"label": "shop"}, &a, &e); st != http.StatusCreated {
		t.Fatalf("create alias: %d %+v", st, e)
	}
	pk, err := f.env.App.Store.ActivePublicKey(ctx, f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	own, err := openpgp.ReadKeyRing(bytes.NewReader(pk.Binary()))
	if err != nil {
		t.Fatal(err)
	}
	ids := map[uint64]bool{}
	for _, e := range own {
		ids[e.PrimaryKey.KeyId] = true
		for _, sk := range e.Subkeys {
			ids[sk.PublicKey.KeyId] = true
		}
	}
	bob, err := openpgp.NewEntity("", "", "bob@remote.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	return &aliasFixture{fixture: f, alias: a.Email, ownIDs: ids, own: own, bob: bob,
		fpr: fmt.Sprintf("%x", own[0].PrimaryKey.Fingerprint)}
}

// armoredTo encrypts plain to the given keys, armored, without a signature.
func armoredTo(t *testing.T, plain string, to ...*openpgp.Entity) string {
	t.Helper()
	var out bytes.Buffer
	aw, _ := armor.Encode(&out, "PGP MESSAGE", nil)
	w, err := openpgp.Encrypt(aw, to, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(plain))
	_ = w.Close()
	_ = aw.Close()
	return out.String()
}

// pkeskIDs lists the session key packets' key ids of an RFC 3156 message.
func pkeskIDs(t *testing.T, raw string) []uint64 {
	t.Helper()
	tp := textproto.NewReader(bufio.NewReader(strings.NewReader(raw)))
	hdr, err := tp.ReadMIMEHeader()
	if err != nil {
		t.Fatal(err)
	}
	_, params, _ := mime.ParseMediaType(hdr.Get("Content-Type"))
	mr := multipart.NewReader(tp.R, params["boundary"])
	for {
		p, err := mr.NextPart()
		if err != nil {
			t.Fatalf("no encrypted part: %v", err)
		}
		if !strings.HasPrefix(p.Header.Get("Content-Type"), "application/octet-stream") {
			continue
		}
		block, err := armor.Decode(p)
		if err != nil {
			t.Fatal(err)
		}
		var ids []uint64
		pr := packet.NewReader(block.Body)
		for {
			pk, err := pr.Next()
			if err != nil {
				return ids
			}
			k, ok := pk.(*packet.EncryptedKey)
			if !ok {
				_, _ = io.Copy(io.Discard, block.Body)
				return ids
			}
			ids = append(ids, k.KeyId)
		}
	}
}

// noLeak fails when raw names the account's address, name, user id or key.
func (f *aliasFixture) noLeak(t *testing.T, what, raw string) {
	t.Helper()
	low := strings.ToLower(raw)
	for _, s := range []string{"alice@example.test", "alice example", f.fpr, fmt.Sprintf("uid=%d", f.user.ID)} {
		if strings.Contains(low, strings.ToLower(s)) {
			t.Errorf("%s names %q:\n%s", what, s, raw[:min(len(raw), 600)])
		}
	}
	for id := range f.ownIDs {
		if strings.Contains(low, fmt.Sprintf("%016x", id)) {
			t.Errorf("%s names the account key id %016x", what, id)
		}
	}
}

func mailAddrs(emails ...string) []mailmsg.Address {
	var out []mailmsg.Address
	for _, e := range emails {
		out = append(out, mailmsg.Address{Email: e})
	}
	return out
}

func (f *aliasFixture) lastSub(t *testing.T) (string, string) {
	t.Helper()
	f.out.mu.Lock()
	defer f.out.mu.Unlock()
	if len(f.out.subs) == 0 {
		t.Fatal("nothing submitted")
	}
	return f.out.subs[len(f.out.subs)-1].MailFrom, f.out.raw[len(f.out.raw)-1]
}

func TestAliasIdentityIsMarked(t *testing.T) {
	f := setupAlias(t)
	var res struct {
		Items []webmail.IdentityDTO `json:"items"`
	}
	f.c.Get("/api/send/identities", &res)
	seen := 0
	for _, i := range res.Items {
		switch i.Email {
		case f.alias:
			seen++
			if !i.Hidden || i.Name != "" || i.ReplyTo != "" || i.SignatureHTML != "" {
				t.Fatalf("alias identity = %+v", i)
			}
		case "alice@example.test":
			seen++
			if i.Hidden {
				t.Fatal("the account address is marked as an alias")
			}
		}
	}
	if seen != 2 {
		t.Fatalf("identities = %+v", res.Items)
	}
}

func TestAliasPlainSendNamesOnlyTheAlias(t *testing.T) {
	f := setupAlias(t)
	var res webmail.SendResultDTO
	var e apptest.APIError
	if st := f.c.Do(http.MethodPost, "/api/send", webmail.ComposeBody{From: f.alias, To: mailAddrs("shop@remote.test"),
		Subject: "Order", Text: "Where is my order?", InReplyTo: "o1@remote.test", References: []string{"o1@remote.test"}}, &res, &e); st != http.StatusOK {
		t.Fatalf("send: %d %+v", st, e)
	}
	from, raw := f.lastSub(t)
	if from != f.alias {
		t.Fatalf("envelope sender = %q", from)
	}
	hdr, _, _ := strings.Cut(raw, "\r\n\r\n")
	f.noLeak(t, "plain message", raw)
	for _, h := range []string{"\r\nSender:", "\r\nReply-To:", "\r\nX-", "\r\nAutocrypt:"} {
		if strings.Contains("\r\n"+hdr, h) {
			t.Errorf("header %s in a message from an alias:\n%s", h, hdr)
		}
	}
	if !strings.Contains(hdr, "From: <"+f.alias+">") && !strings.Contains(hdr, "From: "+f.alias) {
		t.Errorf("From is not the bare alias:\n%s", hdr)
	}
	if !strings.Contains(hdr, "@example.test>") || strings.Contains(strings.ToLower(hdr), "message-id: <alice") {
		t.Errorf("Message-ID:\n%s", hdr)
	}
}

func TestAliasEncryptedSend(t *testing.T) {
	f := setupAlias(t)
	env := webmail.EncryptedEnvelope{From: f.alias, To: []string{"bob@remote.test"}}
	toBob := pgpMIME(f.alias, "bob@remote.test", armoredTo(t, "Subject: hi\r\n\r\nsecret", f.bob), "")
	copyMsg := pgpMIME(f.alias, "copy-marker@remote.test", armoredTo(t, "Subject: hi\r\n\r\nsecret", f.own...), "")
	post := func(b webmail.EncryptedBody, out any) (int, apptest.APIError) {
		var e apptest.APIError
		return f.c.Do(http.MethodPost, "/api/mail/send-encrypted", b, out, &e), e
	}

	// Encrypted to the account key as well (what the browser did before):
	// refused, the key id would link the alias to the account.
	both := pgpMIME(f.alias, "bob@remote.test", armoredTo(t, "x", append([]*openpgp.Entity{f.bob}, f.own...)...), "")
	if st, e := post(webmail.EncryptedBody{Envelope: env, Message: both, SentCopy: copyMsg}, nil); st != http.StatusBadRequest || e.Error.Code != "alias_own_key" {
		t.Fatalf("own key: %d %+v", st, e)
	}
	// Filed in Sent but without a copy for the user: refused.
	if st, e := post(webmail.EncryptedBody{Envelope: env, Message: toBob}, nil); st != http.StatusBadRequest || e.Error.Code != "sent_copy_required" {
		t.Fatalf("no sent copy: %d %+v", st, e)
	}
	// A copy that is not PGP/MIME, or from another sender: refused.
	if st, _ := post(webmail.EncryptedBody{Envelope: env, Message: toBob, SentCopy: []byte("From: " + f.alias + "\r\n\r\nplain")}, nil); st != http.StatusBadRequest {
		t.Fatalf("plain sent copy: %d", st)
	}
	if st, _ := post(webmail.EncryptedBody{Envelope: env, Message: toBob,
		SentCopy: pgpMIME("alice@example.test", "bob@remote.test", armoredTo(t, "x", f.own...), "")}, nil); st != http.StatusUnprocessableEntity && st != http.StatusBadRequest {
		t.Fatalf("sent copy from another sender: %d", st)
	}
	if f.subCount() != 0 {
		t.Fatal("a refused message was queued")
	}

	var res webmail.SendResultDTO
	if st, e := post(webmail.EncryptedBody{Envelope: env, Message: toBob, SentCopy: copyMsg}, &res); st != http.StatusOK {
		t.Fatalf("send: %d %+v", st, e)
	}
	from, raw := f.lastSub(t)
	if from != f.alias {
		t.Fatalf("envelope sender = %q", from)
	}
	f.noLeak(t, "encrypted message", raw)
	for _, id := range pkeskIDs(t, raw) {
		if f.ownIDs[id] {
			t.Fatalf("session key for the account key %016x", id)
		}
	}
	if strings.Contains(raw, "copy-marker") {
		t.Fatal("the Sent copy went out")
	}
	sent := f.list("sent")
	if len(sent) != 1 || len(sent[0].To) != 1 || sent[0].To[0].Email != "copy-marker@remote.test" {
		t.Fatalf("Sent holds %+v, want the user's copy", sent)
	}

	// A Bcc copy is not filed and needs no copy of its own.
	no := false
	bcc := webmail.EncryptedEnvelope{From: f.alias, Bcc: []string{"carl@remote.test"}}
	if st, e := post(webmail.EncryptedBody{Envelope: bcc, SaveSent: &no, Message: pgpMIME(f.alias, "", armoredTo(t, "x", f.bob), "")}, nil); st != http.StatusOK {
		t.Fatalf("bcc copy: %d %+v", st, e)
	}

	// The account address is unchanged: encrypted to the sender, no copy needed.
	main := webmail.EncryptedEnvelope{From: "alice@example.test", To: []string{"bob@remote.test"}}
	if st, e := post(webmail.EncryptedBody{Envelope: main, Message: pgpMIME("alice@example.test", "bob@remote.test",
		armoredTo(t, "x", append([]*openpgp.Entity{f.bob}, f.own...)...), "")}, nil); st != http.StatusOK {
		t.Fatalf("account address: %d %+v", st, e)
	}
}

func TestAliasScheduledEncryptedSend(t *testing.T) {
	f := setupAlias(t)
	env := webmail.EncryptedEnvelope{From: f.alias, To: []string{"bob@remote.test"}}
	toBob := pgpMIME(f.alias, "bob@remote.test", armoredTo(t, "Subject: hi\r\n\r\nsecret", f.bob), "")
	copyMsg := pgpMIME(f.alias, "copy-marker@remote.test", armoredTo(t, "Subject: hi\r\n\r\nsecret", f.own...), "")
	at := time.Now().Add(time.Hour)
	schedule := func() webmail.SendResultDTO {
		var res webmail.SendResultDTO
		var e apptest.APIError
		if st := f.c.Do(http.MethodPost, "/api/mail/send-encrypted", webmail.EncryptedBody{Envelope: env, SendAt: &at,
			Message: toBob, SentCopy: copyMsg}, &res, &e); st != http.StatusAccepted {
			t.Fatalf("schedule: %d %+v", st, e)
		}
		return res
	}
	// The same rules before it waits.
	var e apptest.APIError
	if st := f.c.Do(http.MethodPost, "/api/mail/send-encrypted", webmail.EncryptedBody{Envelope: env, SendAt: &at, Message: toBob}, nil, &e); st != http.StatusBadRequest {
		t.Fatalf("scheduled without a copy: %d %+v", st, e)
	}

	// Cancelled: the draft is the user's copy (the outgoing one is not
	// encrypted to the user).
	res := schedule()
	if st := f.c.Post(fmt.Sprintf("/api/send/%d/cancel", res.OutboxID), nil, nil); st != http.StatusOK {
		t.Fatalf("cancel: %d", st)
	}
	drafts := f.list("drafts")
	if len(drafts) != 1 || len(drafts[0].To) != 1 || drafts[0].To[0].Email != "copy-marker@remote.test" || f.outboxRows() != 0 {
		t.Fatalf("drafts after cancel: %+v", drafts)
	}

	// Sent when due: the outgoing message to the recipients, the copy in Sent.
	res = schedule()
	f.makeDue(res.OutboxID)
	webmail.RunWorkersOnce(t, f.env.App)
	eventually(t, "alias scheduled send", func() bool { return f.outboxRows() == 0 && len(f.list("sent")) == 1 })
	from, raw := f.lastSub(t)
	if from != f.alias || strings.Contains(raw, "copy-marker") || !strings.HasPrefix(raw, "Date: ") {
		t.Fatalf("submitted %q: %q", from, raw[:min(len(raw), 300)])
	}
	f.noLeak(t, "scheduled message", raw)
	for _, id := range pkeskIDs(t, raw) {
		if f.ownIDs[id] {
			t.Fatalf("session key for the account key %016x", id)
		}
	}
	if sent := f.list("sent"); sent[0].To[0].Email != "copy-marker@remote.test" {
		t.Fatalf("Sent holds %+v", sent)
	}
	// Both blob references were released with the row.
	var n int
	if err := f.env.App.Store.Reader().QueryRowContext(context.Background(), `SELECT COUNT(*) FROM blobs WHERE refcount < 0`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("negative blob refcounts: %d %v", n, err)
	}
}

// "alias+tag@" is delivered to the alias and may be sent from: the end-to-end
// rules for an alias apply to it unchanged (no own key, a separate Sent copy).
func TestAliasTaggedEncryptedSend(t *testing.T) {
	f := setupAlias(t)
	at := strings.LastIndexByte(f.alias, '@')
	tagged := f.alias[:at] + "+News" + f.alias[at:]
	env := webmail.EncryptedEnvelope{From: tagged, To: []string{"bob@remote.test"}}
	toBob := pgpMIME(tagged, "bob@remote.test", armoredTo(t, "Subject: hi\r\n\r\nsecret", f.bob), "")
	copyMsg := pgpMIME(tagged, "copy-marker@remote.test", armoredTo(t, "Subject: hi\r\n\r\nsecret", f.own...), "")
	post := func(b webmail.EncryptedBody) (int, apptest.APIError) {
		var e apptest.APIError
		return f.c.Do(http.MethodPost, "/api/mail/send-encrypted", b, nil, &e), e
	}
	both := pgpMIME(tagged, "bob@remote.test", armoredTo(t, "x", append([]*openpgp.Entity{f.bob}, f.own...)...), "")
	if st, e := post(webmail.EncryptedBody{Envelope: env, Message: both, SentCopy: copyMsg}); st != http.StatusBadRequest || e.Error.Code != "alias_own_key" {
		t.Fatalf("own key from %s: %d %+v", tagged, st, e)
	}
	if st, e := post(webmail.EncryptedBody{Envelope: env, Message: toBob}); st != http.StatusBadRequest || e.Error.Code != "sent_copy_required" {
		t.Fatalf("no sent copy from %s: %d %+v", tagged, st, e)
	}
	if f.subCount() != 0 {
		t.Fatal("a refused message was queued")
	}
	if st, e := post(webmail.EncryptedBody{Envelope: env, Message: toBob, SentCopy: copyMsg}); st != http.StatusOK {
		t.Fatalf("send from %s: %d %+v", tagged, st, e)
	}
	_, raw := f.lastSub(t)
	f.noLeak(t, "encrypted message", raw)
}

// A reply or forward to mail that reached an alias that is now deleted (or
// disabled) is refused from an empty From (the default identity) and from
// the account address: it would show the sender who is behind the alias.
// Plain, scheduled and end-to-end sends alike; mail without a recorded
// delivered-to address (older than the record) is not checked.
func TestReplyToLostAliasNeedsSender(t *testing.T) {
	f := setupAlias(t)
	msg := "From: Mallory <mallory@remote.test>\r\nTo: " + f.alias + "\r\nSubject: hi\r\nMessage-ID: <lost1@remote.test>\r\n\r\nhello\r\n"
	if err := f.env.SMTPSend("mallory@remote.test", []string{f.alias}, msg); err != nil {
		t.Fatal(err)
	}
	in := f.list("inbox")
	var list struct {
		Items []struct {
			ID int64 `json:"id"`
		} `json:"items"`
	}
	f.c.Get("/api/aliases", &list)
	if st := f.c.Delete(fmt.Sprintf("/api/aliases/%d", list.Items[0].ID)); st/100 != 2 {
		t.Fatal(st)
	}
	later := time.Now().Add(time.Hour)
	for _, c := range []struct {
		name string
		body map[string]any
	}{
		{"empty from", map[string]any{"from": ""}},
		{"account address", map[string]any{"from": "alice@example.test"}},
		{"account address with a tag", map[string]any{"from": "Alice <Alice+x@example.test>"}},
		{"forward", map[string]any{"from": "", "replyToId": 0, "forwardOfId": in[0].ID}},
		{"scheduled", map[string]any{"from": "", "sendAt": later}},
	} {
		body := map[string]any{"to": []map[string]string{{"email": "mallory@remote.test"}}, "subject": "Re: hi", "text": "reply",
			"inReplyTo": "lost1@remote.test", "replyToId": in[0].ID}
		for k, v := range c.body {
			body[k] = v
		}
		var e apptest.APIError
		if st := f.c.Do(http.MethodPost, "/api/send", body, nil, &e); st != http.StatusConflict || e.Error.Code != "alias_lost" {
			t.Fatalf("%s: HTTP %d %+v", c.name, st, e)
		}
	}
	env := webmail.EncryptedEnvelope{From: "alice@example.test", To: []string{"bob@remote.test"}}
	var e apptest.APIError
	if st := f.c.Do(http.MethodPost, "/api/mail/send-encrypted", webmail.EncryptedBody{Envelope: env, ReplyToID: in[0].ID,
		Message: pgpMIME("alice@example.test", "bob@remote.test", armoredTo(t, "Subject: hi\r\n\r\nsecret", f.bob), "")}, nil, &e); st != http.StatusConflict || e.Error.Code != "alias_lost" {
		t.Fatalf("encrypted: HTTP %d %+v", st, e)
	}
	if len(f.list("sent")) != 0 {
		t.Fatalf("something was sent: %+v", f.list("sent"))
	}

	// Older mail (no delivered-to record): as before.
	if err := f.env.App.Store.Write(context.Background(), func(tx *store.Tx) error {
		_, err := tx.ExecContext(context.Background(), `UPDATE messages SET delivered_to = '' WHERE id = ?`, in[0].ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if st := f.c.Do(http.MethodPost, "/api/send", map[string]any{"from": "", "to": []map[string]string{{"email": "mallory@remote.test"}},
		"subject": "Re: hi", "text": "reply", "replyToId": in[0].ID}, nil, &e); st != http.StatusOK {
		t.Fatalf("older mail: HTTP %d %+v", st, e)
	}
}
