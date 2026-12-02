package webmail_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/config"
	"uplancemail/internal/crypt"
	"uplancemail/internal/store"
	"uplancemail/internal/webmail"
)

// lockSession turns the fixture's session into a stage B session: the
// server holds no keyring for it, so the browser has to decrypt.
func (f *fixture) lockSession() {
	f.env.T.Helper()
	ctx := context.Background()
	if err := f.env.App.Store.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE sessions SET unlock = NULL WHERE user_id = ?`, f.user.ID)
		return err
	}); err != nil {
		f.env.T.Fatal(err)
	}
	f.env.App.Keys.ForgetUser(f.user.ID)
}

// sealTo encrypts b to the user's active key, as the browser does.
func sealTo(t testing.TB, env *apptest.Env, userID int64, b []byte) []byte {
	t.Helper()
	pk, err := env.App.Store.ActivePublicKey(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pk.SealBytes(b)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// getRaw fetches GET /api/mail/messages/{id}/raw.
func getRaw(t *testing.T, c *apptest.Client, base string, id int64) (*http.Response, []byte) {
	t.Helper()
	resp, err := c.HTTP.Get(fmt.Sprintf("%s/api/mail/messages/%d/raw", base, id))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func TestStoredBlobAndSealedListing(t *testing.T) {
	f := setup(t)
	m := f.deliver("inbox", simple("Quarterly numbers", "Bob <bob@remote.test>", "secret body text"))
	if !m.Sealed {
		t.Fatal("delivery to a keyed user was not sealed")
	}
	f.lockSession()

	// The stored blob, as is: an OpenPGP message, not the plaintext.
	resp, body := getRaw(t, f.c, f.env.URL, m.ID)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/octet-stream" ||
		resp.Header.Get("X-Sealed") != "1" || !strings.Contains(resp.Header.Get("Cache-Control"), "no-store") {
		t.Fatalf("raw: HTTP %d %v", resp.StatusCode, resp.Header)
	}
	if bytes.Contains(body, []byte("secret body text")) || bytes.Contains(body, []byte("Quarterly")) {
		t.Fatal("raw blob of a sealed message carries plaintext")
	}
	if len(body) == 0 || body[0]&0x80 == 0 {
		t.Fatalf("raw blob is not an OpenPGP packet stream: % x", body[:min(8, len(body))])
	}

	// Another user cannot fetch it.
	f.env.User("bob@example.test", pw)
	bob := f.env.Login("bob@example.test", pw)
	if resp, _ := getRaw(t, bob, f.env.URL, m.ID); resp.StatusCode != 404 {
		t.Fatalf("other user's raw: HTTP %d", resp.StatusCode)
	}

	// Lists, threads and the detail carry the sealed meta for the browser.
	items := f.list("inbox")
	if len(items) != 1 || !items[0].Sealed || len(items[0].EncMeta) == 0 || items[0].Subject != "" || items[0].Preview != "" {
		t.Fatalf("locked list item: %+v", items)
	}
	var th page
	if st := f.c.Get("/api/threads?mailbox=inbox", &th); st != 200 || len(th.Items) != 1 || !th.Items[0].Sealed || len(th.Items[0].EncMeta) == 0 {
		t.Fatalf("threads: HTTP %d %+v", st, th.Items)
	}
	var d webmail.MessageDetailDTO
	if st := f.c.Get(fmt.Sprintf("/api/messages/%d", m.ID), &d); st != 200 || !d.Sealed || len(d.EncMeta) == 0 || d.HTML != "" || d.Text != "" {
		t.Fatalf("sealed detail: HTTP %d %+v", st, d)
	}
	var res page
	if st := f.c.Get("/api/search?from=bob", &res); st != 200 || len(res.Items) != 1 || !res.Items[0].Sealed {
		t.Fatalf("search by sender: HTTP %d %+v", st, res.Items)
	}
}

// draftRaw is a draft as the browser builds it (mime.ts).
func draftRaw(subject, inReplyTo string) []byte {
	s := "From: Alice <alice@example.test>\r\nTo: Carol <carol@remote.test>\r\nSubject: " + subject +
		"\r\nMessage-ID: <draft." + fmt.Sprint(time.Now().UnixNano()) + "@example.test>\r\n"
	if inReplyTo != "" {
		s += "In-Reply-To: <" + inReplyTo + ">\r\nReferences: <" + inReplyTo + ">\r\n"
	}
	return []byte(s + "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nDraft text\r\n")
}

type sealedReq struct {
	Blob      []byte         `json:"blob"`
	EncMeta   []byte         `json:"encMeta"`
	Size      int64          `json:"size"`
	Meta      map[string]any `json:"meta"`
	ReplaceID int64          `json:"replaceId,omitempty"`
}

func (f *fixture) sealedDraft(subject, inReplyTo string) sealedReq {
	raw := draftRaw(subject, inReplyTo)
	meta, _ := json.Marshal(crypt.Meta{Subject: subject, Preview: "Draft text"})
	m := map[string]any{
		"from":  []map[string]string{{"name": "Alice", "email": "alice@example.test"}},
		"to":    []map[string]string{{"name": "Carol", "email": "carol@remote.test"}},
		"flags": []string{"draft", "seen"},
		"date":  time.Now().UTC(),
	}
	if inReplyTo != "" {
		m["inReplyTo"], m["references"] = inReplyTo, []string{inReplyTo}
	}
	return sealedReq{Blob: sealTo(f.env.T, f.env, f.user.ID, raw), EncMeta: sealTo(f.env.T, f.env, f.user.ID, meta),
		Size: int64(len(raw)), Meta: m}
}

func TestAppendSealed(t *testing.T) {
	f := setupWith(t, apptest.WithConfig(func(c *config.Config) { c.MaxMessageBytes = 200 << 10 }))
	orig := f.deliver("inbox", simple("Plans", "Carol <carol@remote.test>", "hi"))
	f.lockSession()
	drafts := f.mailbox("drafts")
	url := fmt.Sprintf("/api/mail/mailboxes/%d/sealed", drafts.ID)

	req := f.sealedDraft("Re: Plans", orig.MessageID)
	var saved webmail.MessageDTO
	if st := f.c.Post(url, req, &saved); st != 201 {
		t.Fatalf("append: HTTP %d", st)
	}
	if !saved.Sealed || len(saved.EncMeta) == 0 || !saved.Draft || !saved.Seen || saved.Subject != "" || saved.ThreadID != orig.ThreadID {
		t.Fatalf("appended: %+v (thread of the original %d)", saved, orig.ThreadID)
	}
	items := f.list("drafts")
	if len(items) != 1 || items[0].ID != saved.ID || !items[0].Sealed || !bytes.Equal(items[0].EncMeta, req.EncMeta) {
		t.Fatalf("drafts listing: %+v", items)
	}
	if resp, body := getRaw(t, f.c, f.env.URL, saved.ID); resp.Header.Get("X-Sealed") != "1" || !bytes.Equal(body, req.Blob) {
		t.Fatalf("stored blob differs (sealed=%q)", resp.Header.Get("X-Sealed"))
	}
	// FTS has the recipients, not the text.
	var res page
	if f.c.Get("/api/search?to=carol&mailbox=drafts", &res); len(res.Items) != 1 {
		t.Fatalf("search by recipient: %+v", res.Items)
	}

	// Replacing the draft removes the old version.
	req2 := f.sealedDraft("Re: Plans (2)", orig.MessageID)
	req2.ReplaceID = saved.ID
	var saved2 webmail.MessageDTO
	if st := f.c.Post(url, req2, &saved2); st != 201 {
		t.Fatalf("replace: HTTP %d", st)
	}
	if items := f.list("drafts"); len(items) != 1 || items[0].ID != saved2.ID {
		t.Fatalf("after replace: %+v", items)
	}

	// Refusals: another user's mailbox, data that is not an OpenPGP message
	// to the user's key, oversize.
	f.env.User("bob@example.test", pw)
	bob := f.env.Login("bob@example.test", pw)
	bu, _ := f.env.App.Store.UserByEmail(context.Background(), "bob@example.test")
	bobInbox, _ := f.env.App.Store.MailboxBySpecialUse(context.Background(), bu.ID, store.SpecialInbox)
	var e apptest.APIError
	if st := f.c.Do("POST", fmt.Sprintf("/api/mail/mailboxes/%d/sealed", bobInbox.ID), f.sealedDraft("x", ""), nil, &e); st != 404 {
		t.Fatalf("other user's mailbox: HTTP %d %+v", st, e)
	}
	plain := f.sealedDraft("x", "")
	plain.Blob = draftRaw("x", "")
	if st := f.c.Do("POST", url, plain, nil, &e); st != 400 || e.Error.Code != "not_openpgp" {
		t.Fatalf("plaintext blob: HTTP %d %+v", st, e)
	}
	toBob := f.sealedDraft("x", "")
	toBob.Blob = sealTo(t, f.env, bu.ID, draftRaw("x", ""))
	if st := f.c.Do("POST", url, toBob, nil, &e); st != 400 || e.Error.Code != "not_openpgp" {
		t.Fatalf("blob sealed to another user: HTTP %d %+v", st, e)
	}
	truncated := f.sealedDraft("x", "")
	truncated.Blob = truncated.Blob[:len(truncated.Blob)-20]
	if st := f.c.Do("POST", url, truncated, nil, &e); st != 400 {
		t.Fatalf("truncated blob: HTTP %d %+v", st, e)
	}
	big := f.sealedDraft("x", "")
	big.Blob = sealTo(t, f.env, f.user.ID, bytes.Repeat([]byte("A"), 2<<20))
	big.Size = 2 << 20
	if st := f.c.Do("POST", url, big, nil, &e); st != 413 {
		t.Fatalf("oversize: HTTP %d %+v", st, e)
	}
	_ = bob
}

func TestTrainRaw(t *testing.T) {
	f := setup(t)
	m := f.deliver("inbox", simple("Cheap pills", "Spammer <spam@remote.test>", "buy now"))
	f.lockSession()
	sub := f.env.App.Bus.SubscribeAll(64)
	defer sub.Close()

	raw := []byte(strings.ReplaceAll(simple("Cheap pills", "Spammer <spam@remote.test>", "buy now"), "\n", "\r\n"))
	if st := f.c.Post(fmt.Sprintf("/api/mail/messages/%d/train", m.ID), map[string]any{"raw": raw, "spam": true}, nil); st != 202 {
		t.Fatalf("train: HTTP %d", st)
	}
	deadline := time.After(5 * time.Second)
	for got := false; !got; {
		select {
		case ev := <-sub.C:
			if ev.Type != webmail.EventTrainRaw {
				continue
			}
			tr, ok := ev.Data.(*webmail.TrainRaw)
			if !ok {
				t.Fatalf("event data %T", ev.Data)
			}
			tm, b, spam := tr.TrainRaw()
			if tm == nil || tm.ID != m.ID || tm.BlobID != m.BlobID || !spam || !bytes.Equal(b, raw) || ev.UserID != f.user.ID {
				t.Fatalf("train event: %+v spam %v user %d", tm, spam, ev.UserID)
			}
			if js, _ := json.Marshal(ev); bytes.Contains(js, []byte("buy now")) {
				t.Fatal("serialized event carries the message")
			}
			got = true
		case <-deadline:
			t.Fatal("no train event")
		}
	}

	f.env.User("bob@example.test", pw)
	bob := f.env.Login("bob@example.test", pw)
	if st := bob.Post(fmt.Sprintf("/api/mail/messages/%d/train", m.ID), map[string]any{"raw": raw, "spam": true}, nil); st != 404 {
		t.Fatalf("other user's message: HTTP %d", st)
	}
	if st := f.c.Post(fmt.Sprintf("/api/mail/messages/%d/train", m.ID), map[string]any{"spam": true}, nil); st != 400 {
		t.Fatalf("empty raw: HTTP %d", st)
	}
	// 60 requests per user and minute (two were made above).
	accepted, limited := 0, 0
	for i := 0; i < 62; i++ {
		switch st := f.c.Post(fmt.Sprintf("/api/mail/messages/%d/train", m.ID), map[string]any{"raw": raw, "spam": true}, nil); st {
		case 202:
			accepted++
		case 429:
			limited++
		default:
			t.Fatalf("burst: HTTP %d", st)
		}
	}
	if accepted != 58 || limited != 4 {
		t.Fatalf("burst: %d accepted, %d limited", accepted, limited)
	}
	// Another user has a limit of their own.
	bu, err := f.env.App.Store.UserByEmail(context.Background(), "bob@example.test")
	if err != nil {
		t.Fatal(err)
	}
	inbox, err := f.env.App.Store.MailboxBySpecialUse(context.Background(), bu.ID, store.SpecialInbox)
	if err != nil {
		t.Fatal(err)
	}
	bobMsg, err := f.env.App.Store.AppendRaw(context.Background(), store.AppendParams{MailboxID: inbox.ID},
		strings.NewReader(strings.ReplaceAll(simple("Hi", "x@remote.test", "hello"), "\n", "\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	if st := bob.Post(fmt.Sprintf("/api/mail/messages/%d/train", bobMsg.ID), map[string]any{"raw": raw, "spam": true}, nil); st != 202 {
		t.Fatalf("bob: HTTP %d", st)
	}
}
