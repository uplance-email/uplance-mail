package securemsg_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"mime/quotedprintable"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"

	"uplancemail/internal/apptest"
	"uplancemail/internal/crypt"
	"uplancemail/internal/securemsg"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

const pw = "correct horse battery staple"

type fakeSubmitter struct {
	mu  sync.Mutex
	raw []string
}

func (f *fakeSubmitter) Submit(ctx context.Context, sub submit.Submission) (submit.Receipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, _ := sub.Message.Open()
	b, _ := io.ReadAll(r)
	r.Close()
	f.raw = append(f.raw, string(b))
	return submit.Receipt{ID: int64(len(f.raw))}, nil
}

func (f *fakeSubmitter) SubmitTx(ctx context.Context, tx *store.Tx, sub submit.Submission) (submit.Receipt, error) {
	return f.Submit(ctx, sub)
}

// passwordBlob encrypts plain with a password (SKESK + SEIPD), as the browser does.
func passwordBlob(t *testing.T, plain, password string) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := openpgp.SymmetricallyEncrypt(&out, []byte(password), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(plain))
	_ = w.Close()
	return out.Bytes()
}

type access struct {
	key  []byte
	body map[string]any
}

func newAccess() access {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	sum := sha256.Sum256(key)
	return access{key: key, body: map[string]any{"salt": salt, "hash": sum[:], "kdf": map[string]any{"alg": "argon2id", "t": 3, "m": 65536, "p": 1}}}
}

var (
	linkRE = regexp.MustCompile(`/s/([A-Za-z0-9_-]{22})`)
	toRE   = regexp.MustCompile(`(?m)^To: (?:.*<)?([\w.]+@[\w.]+)>?\r?$`)
)

// links maps each notified recipient to their link id.
func links(t *testing.T, raws []string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, raw := range raws {
		head, body, _ := strings.Cut(raw, "\r\n\r\n")
		dec, _ := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
		to := toRE.FindStringSubmatch(head)
		m := linkRE.FindStringSubmatch(string(dec))
		if to == nil || m == nil {
			t.Fatalf("no link in %q", raw)
		}
		out[to[1]] = m[1]
	}
	return out
}

func TestSecureMessageLifecycle(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	alice := env.User("alice@example.test", pw)
	env.User("bob@example.test", pw)
	out := &fakeSubmitter{}
	env.App.Outbound.Set(out)
	c := env.Login("alice@example.test", pw)
	ctx := context.Background()

	acc := newAccess()
	blob := passwordBlob(t, "Subject: secret\r\n\r\nthe secret text", "a long password 123")
	create := map[string]any{"blob": blob, "access": acc.body, "expiresDays": 7, "hint": "our dog",
		"recipients": []map[string]string{{"email": "x@remote.test"}, {"email": "y@remote.test", "name": "Yan"}}}

	// Refused input.
	var e apptest.APIError
	for name, mod := range map[string]func(m map[string]any){
		"plaintext blob": func(m map[string]any) { m["blob"] = []byte("the secret text") },
		"public-key blob": func(m map[string]any) {
			pk, _ := env.App.Store.ActivePublicKey(ctx, alice.ID)
			b, _ := pk.SealBytes([]byte("x"))
			m["blob"] = b
		},
		"29 days":       func(m map[string]any) { m["expiresDays"] = 29 },
		"no recipients": func(m map[string]any) { m["recipients"] = []any{} },
		"foreign from":  func(m map[string]any) { m["from"] = "mallory@example.test" },
	} {
		m := map[string]any{}
		for k, v := range create {
			m[k] = v
		}
		mod(m)
		if st := c.Do(http.MethodPost, "/api/secure/messages", m, nil, &e); st < 400 {
			t.Errorf("%s: HTTP %d", name, st)
		}
	}
	if st := env.Client().Post("/api/secure/messages", create, nil); st != http.StatusUnauthorized && st != http.StatusForbidden {
		t.Fatalf("anonymous create: HTTP %d", st)
	}
	if len(out.raw) != 0 {
		t.Fatalf("refused requests sent mail: %d", len(out.raw))
	}

	var created securemsg.StatusDTO
	if st := c.Do(http.MethodPost, "/api/secure/messages", create, &created, &e); st != http.StatusCreated {
		t.Fatalf("create: HTTP %d %+v", st, e)
	}
	if len(out.raw) != 2 || len(created.Links) != 2 || time.Until(created.ExpiresAt) < 6*24*time.Hour {
		t.Fatalf("created: %+v, %d mails", created, len(out.raw))
	}
	for _, raw := range out.raw {
		if strings.Contains(raw, "secret") || strings.Contains(raw, "our dog") {
			t.Fatal("the notification carries content or the hint")
		}
	}
	ls := links(t, out.raw)
	x, y := ls["x@remote.test"], ls["y@remote.test"]
	if x == "" || y == "" || x == y {
		t.Fatalf("links: %v", ls)
	}

	// The public page, before the password.
	anon := env.Client()
	var info securemsg.PublicInfo
	if st := anon.Get("/api/secure/s/"+x, &info); st != http.StatusOK {
		t.Fatalf("info: HTTP %d", st)
	}
	if info.Sender != "alice@example.test" || info.Hint != "our dog" || !info.CanReply || !strings.Contains(info.ReplyKey, "PUBLIC KEY") ||
		info.AttemptsLeft != securemsg.DefaultMaxAttempts || len(info.Salt) != 16 {
		t.Fatalf("info: %+v", info)
	}
	if st := anon.Get("/api/secure/s/AAAAAAAAAAAAAAAAAAAAAA", nil); st != http.StatusNotFound {
		t.Fatalf("unknown link: HTTP %d", st)
	}

	// Wrong, then right.
	wrong := make([]byte, 32)
	if st := anon.Do(http.MethodPost, "/api/secure/s/"+x+"/open", map[string]any{"access": wrong}, nil, &e); st != http.StatusForbidden || e.Error.Fields["attemptsLeft"] != "4" {
		t.Fatalf("wrong password: HTTP %d %+v", st, e)
	}
	var opened struct{ Blob []byte }
	if st := anon.Post("/api/secure/s/"+x+"/open", map[string]any{"access": acc.key}, &opened); st != http.StatusOK || !bytes.Equal(opened.Blob, blob) {
		t.Fatalf("open: HTTP %d", st)
	}

	// The one reply, encrypted to alice, lands in her inbox sealed.
	pk, _ := env.App.Store.ActivePublicKey(ctx, alice.ID)
	replyRaw := "From: x@remote.test\r\nTo: alice@example.test\r\nSubject: Re: secret\r\n\r\nthanks\r\n"
	sealed, _ := pk.SealBytes([]byte(replyRaw))
	meta, _ := pk.SealMeta(crypt.Meta{Subject: "Re: secret", Preview: "thanks"})
	reply := map[string]any{"access": acc.key, "blob": sealed, "encMeta": meta, "size": len(replyRaw), "inReplyTo": "<orig@example.test>"}

	other, _ := openpgp.NewEntity("", "", "o@remote.test", nil)
	var foreign bytes.Buffer
	w, _ := openpgp.Encrypt(&foreign, []*openpgp.Entity{other}, nil, nil, nil)
	_, _ = w.Write([]byte(replyRaw))
	_ = w.Close()
	bad := map[string]any{"access": acc.key, "blob": foreign.Bytes(), "encMeta": meta, "size": len(replyRaw)}
	if st := anon.Post("/api/secure/s/"+x+"/reply", bad, nil); st != http.StatusBadRequest {
		t.Fatalf("reply not to the sender's key: HTTP %d", st)
	}
	noAccess := map[string]any{"access": wrong, "blob": sealed, "encMeta": meta, "size": len(replyRaw)}
	if st := anon.Post("/api/secure/s/"+x+"/reply", noAccess, nil); st != http.StatusForbidden {
		t.Fatalf("reply without the password: HTTP %d", st)
	}
	if st := anon.Post("/api/secure/s/"+x+"/reply", reply, nil); st != http.StatusCreated {
		t.Fatalf("reply: HTTP %d", st)
	}
	if st := anon.Post("/api/secure/s/"+x+"/reply", reply, nil); st != http.StatusConflict {
		t.Fatalf("second reply: HTTP %d", st)
	}
	inbox, _ := env.App.Store.MailboxBySpecialUse(ctx, alice.ID, store.SpecialInbox)
	var n, sealedN int
	if err := env.App.Store.Reader().QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(b.sealed), 0) FROM messages m JOIN blobs b ON b.id = m.blob_id WHERE m.mailbox_id = ?`, inbox.ID).Scan(&n, &sealedN); err != nil {
		t.Fatal(err)
	}
	if n != 1 || sealedN != 1 {
		t.Fatalf("inbox: %d messages, %d sealed", n, sealedN)
	}
	// Filed as delivered to the address the message came from.
	var deliveredTo, keywords string
	if err := env.App.Store.Reader().QueryRowContext(ctx, `SELECT delivered_to, keywords FROM messages WHERE mailbox_id = ?`, inbox.ID).Scan(&deliveredTo, &keywords); err != nil || deliveredTo != "alice@example.test" {
		t.Fatalf("reply delivered to %q (%v)", deliveredTo, err)
	}
	// Marked by the server, so the reader shows the recorded sender (pre-audit L1).
	if !strings.Contains(keywords, securemsg.ReplyKeyword) {
		t.Fatalf("reply keywords %q lack %s", keywords, securemsg.ReplyKeyword)
	}
	info = securemsg.PublicInfo{}
	if st := anon.Get("/api/secure/s/"+x, &info); st != http.StatusOK || info.CanReply || info.ReplyKey != "" {
		t.Fatalf("after the reply: HTTP %d %+v", st, info)
	}

	// Attempt limit: burned after max_attempts wrong passwords.
	if err := env.App.Store.SetSetting(ctx, securemsg.SettingMaxAttempts, "2"); err != nil {
		t.Fatal(err)
	}
	anon.Post("/api/secure/s/"+y+"/open", map[string]any{"access": wrong}, nil)
	if st := anon.Post("/api/secure/s/"+y+"/open", map[string]any{"access": wrong}, nil); st != http.StatusGone {
		t.Fatalf("burn: HTTP %d", st)
	}
	if st := anon.Post("/api/secure/s/"+y+"/open", map[string]any{"access": acc.key}, nil); st != http.StatusNotFound {
		t.Fatalf("burned link opened: HTTP %d", st)
	}

	// The sender's view and revoke; nobody else sees it.
	var status securemsg.StatusDTO
	if st := c.Get("/api/secure/messages/"+created.ID, &status); st != http.StatusOK || len(status.Links) != 2 {
		t.Fatalf("status: HTTP %d %+v", st, status)
	}
	for _, l := range status.Links {
		if l.Recipient == "x@remote.test" && (l.Opened == nil || l.Replied == nil) || l.Recipient == "y@remote.test" && !l.Burned {
			t.Fatalf("status link: %+v", l)
		}
	}
	bob := env.Login("bob@example.test", pw)
	if st := bob.Get("/api/secure/messages/"+created.ID, nil); st != http.StatusNotFound {
		t.Fatalf("bob sees alice's message: HTTP %d", st)
	}
	if st := bob.Delete("/api/secure/messages/" + created.ID); st != http.StatusNotFound {
		t.Fatalf("bob revoked: HTTP %d", st)
	}
	files, _ := os.ReadDir(securemsg.Dir(env.App))
	if len(files) != 1 {
		t.Fatalf("files: %d", len(files))
	}
	if st := c.Delete("/api/secure/messages/" + created.ID); st != http.StatusNoContent {
		t.Fatalf("revoke: HTTP %d", st)
	}
	if st := anon.Get("/api/secure/s/"+x, nil); st != http.StatusNotFound {
		t.Fatalf("revoked link: HTTP %d", st)
	}
	if files, _ := os.ReadDir(securemsg.Dir(env.App)); len(files) != 0 {
		t.Fatalf("file left after revoke: %d", len(files))
	}
}

func TestSecureMessageExpiry(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	env.User("alice@example.test", pw)
	out := &fakeSubmitter{}
	env.App.Outbound.Set(out)
	c := env.Login("alice@example.test", pw)

	acc := newAccess()
	create := map[string]any{"blob": passwordBlob(t, "hello", "pw pw pw pw pw"), "access": acc.body, "expiresDays": 1,
		"recipients": []map[string]string{{"email": "x@remote.test"}}}
	if st := c.Post("/api/secure/messages", create, nil); st != http.StatusCreated {
		t.Fatalf("create: HTTP %d", st)
	}
	link := links(t, out.raw)["x@remote.test"]
	anon := env.Client()
	if st := anon.Get("/api/secure/s/"+link, nil); st != http.StatusOK {
		t.Fatalf("fresh: HTTP %d", st)
	}
	later := time.Now().Add(25 * time.Hour)
	securemsg.SetClock(env.App, func() time.Time { return later })
	if st := anon.Get("/api/secure/s/"+link, nil); st != http.StatusNotFound {
		t.Fatalf("expired: HTTP %d", st)
	}
	if err := securemsg.For(env.App).Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = env.App.Store.Reader().QueryRow(`SELECT COUNT(*) FROM securemsg_messages`).Scan(&n)
	files, _ := os.ReadDir(securemsg.Dir(env.App))
	if n != 0 || len(files) != 0 {
		t.Fatalf("after sweep: %d rows, %d files", n, len(files))
	}
}
