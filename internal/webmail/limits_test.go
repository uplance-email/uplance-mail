package webmail_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/config"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
	"uplancemail/internal/webmail"
)

func setupWith(t *testing.T, opts ...apptest.Option) *fixture {
	env := apptest.Start(t, opts...)
	env.Domain("example.test")
	u := env.User("alice@example.test", pw)
	out := &fakeSubmitter{}
	env.App.Outbound.Set(out)
	immediateSend(t, env, u)
	return &fixture{env: env, user: u, c: env.Login("alice@example.test", pw), out: out}
}

// tryUpload posts one file and answers the status, the upload (on 201) and
// the error code (otherwise).
func (f *fixture) tryUpload(name string, data []byte) (int, webmail.UploadDTO, string) {
	f.env.T.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	pw, _ := mw.CreateFormFile("file", name)
	pw.Write(data)
	mw.Close()
	req, _ := http.NewRequest("POST", f.env.URL+"/api/attachments", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set(httpapi.CSRFHeader, f.c.CSRF)
	resp, err := f.c.HTTP.Do(req)
	if err != nil {
		f.env.T.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == 201 {
		var d webmail.UploadDTO
		if err := jsonDecode(resp.Body, &d); err != nil {
			f.env.T.Fatal(err)
		}
		return 201, d, ""
	}
	var e apptest.APIError
	b, _ := io.ReadAll(resp.Body)
	_ = jsonDecode(bytes.NewReader(b), &e)
	return resp.StatusCode, webmail.UploadDTO{}, e.Error.Code
}

func TestUploadCaps(t *testing.T) {
	f := setupWith(t, apptest.WithConfig(func(c *config.Config) { c.MaxMessageBytes = 100 << 10 }))
	made := 0

	// Bytes: all pending uploads of a user together stay within MaxMessageBytes.
	st, a, _ := f.tryUpload("a.bin", bytes.Repeat([]byte("a"), 60<<10))
	made++
	if st != 201 {
		t.Fatalf("first upload: %d", st)
	}
	st, _, code := f.tryUpload("b.bin", bytes.Repeat([]byte("b"), 60<<10))
	made++
	if st != 507 || code != "uploads_full" {
		t.Fatalf("over byte cap: %d %s", st, code)
	}
	if st := f.c.Delete("/api/attachments/" + a.ID); st != 204 {
		t.Fatalf("delete: %d", st)
	}

	// Count: at most 50 pending files.
	var ids []string
	for i := 0; i < 50; i++ {
		st, d, code := f.tryUpload("n.txt", []byte("x"))
		made++
		if st != 201 {
			t.Fatalf("upload %d: %d %s", i, st, code)
		}
		ids = append(ids, d.ID)
	}
	if st, _, code := f.tryUpload("n.txt", []byte("x")); st != 507 || code != "uploads_full" {
		t.Fatalf("over count cap: %d %s", st, code)
	}
	made++
	for _, id := range ids {
		f.c.Delete("/api/attachments/" + id)
	}

	// Rate: 60 uploads per user and hour, then 429 even with room left.
	for ; made < 60; made++ {
		if st, d, code := f.tryUpload("r.txt", []byte("x")); st != 201 {
			t.Fatalf("upload %d: %d %s", made, st, code)
		} else {
			f.c.Delete("/api/attachments/" + d.ID)
		}
	}
	if st, _, code := f.tryUpload("r.txt", []byte("x")); st != 429 || code != "rate_limited" {
		t.Fatalf("rate limit: %d %s", st, code)
	}
}

func TestDraftDeleteRemovesUploads(t *testing.T) {
	f := setup(t)
	up := f.upload("keep.txt", "text/plain", []byte("draft file"))
	other := f.upload("other.txt", "text/plain", []byte("unrelated"))
	compose := map[string]any{"to": []map[string]string{{"email": "bob@remote.test"}}, "subject": "Draft",
		"text": "hi", "attachments": []map[string]any{{"uploadId": up.ID}}}
	var d1, d2 webmail.MessageDTO
	if st := f.c.Post("/api/drafts", compose, &d1); st != 200 {
		t.Fatalf("draft: %d", st)
	}
	// Re-saving keeps the upload usable (the client still refers to it).
	if st := f.c.Put(fmt.Sprintf("/api/drafts/%d", d1.ID), compose, &d2); st != 200 {
		t.Fatalf("update draft: %d", st)
	}
	if st := f.c.Delete(fmt.Sprintf("/api/drafts/%d", d2.ID)); st != 204 {
		t.Fatalf("delete draft: %d", st)
	}
	var e apptest.APIError
	send := map[string]any{"to": []map[string]string{{"email": "bob@remote.test"}}, "attachments": []map[string]any{{"uploadId": up.ID}}}
	if st := f.c.Do("POST", "/api/send", send, nil, &e); st != 422 {
		t.Errorf("upload of the discarded draft still there: %d", st)
	}
	send["attachments"] = []map[string]any{{"uploadId": other.ID}}
	if st := f.c.Post("/api/send", send, nil); st != 200 {
		t.Errorf("unrelated upload removed: %d", st)
	}
}

func TestSentCopyQuota(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	setQuota := func(q int64) {
		if err := f.env.App.Store.UpdateUser(ctx, f.user.ID, store.UserUpdate{QuotaBytes: &q}); err != nil {
			t.Fatal(err)
		}
	}
	used := func() int64 {
		u, err := f.env.App.Store.UserByID(ctx, f.user.ID)
		if err != nil {
			t.Fatal(err)
		}
		return u.UsedBytes
	}

	// A message whose Sent copy goes beyond quota + overdraft (1 MB) is refused
	// before anything is sent.
	setQuota(1 << 20)
	big := f.upload("big.bin", "application/octet-stream", bytes.Repeat([]byte("z"), 1700<<10))
	var e apptest.APIError
	send := map[string]any{"to": []map[string]string{{"email": "bob@remote.test"}}, "text": "big",
		"attachments": []map[string]any{{"uploadId": big.ID}}}
	if st := f.c.Do("POST", "/api/send", send, nil, &e); st != 507 || e.Error.Code != "quota_exceeded" {
		t.Fatalf("over quota: %d %+v", st, e)
	}
	if len(f.out.subs) != 0 {
		t.Fatal("over-quota message was submitted")
	}

	// A nearly full user may still send a short reply; the Sent copy is held
	// to the quota (no IgnoreQuota) and the send reports it was not filed.
	f.deliver("inbox", simple("Hi", "bob@remote.test", strings.Repeat("filler ", 50)))
	var draft webmail.MessageDTO
	short := map[string]any{"to": []map[string]string{{"email": "bob@remote.test"}}, "text": "ok, thanks"}
	if st := f.c.Post("/api/drafts", short, &draft); st != 200 {
		t.Fatalf("draft: %d", st)
	}
	before := used()
	setQuota(before + 10)
	short["draftId"] = draft.ID
	var res webmail.SendResultDTO
	if st := f.c.Post("/api/send", short, &res); st != 200 || res.SentID != 0 || !strings.Contains(res.Warning, "full") {
		t.Fatalf("short reply: %d %+v", st, res)
	}
	if len(f.out.subs) != 1 {
		t.Fatalf("submissions: %d", len(f.out.subs))
	}
	if len(f.list("sent")) != 0 || len(f.list("drafts")) != 0 {
		t.Error("sent copy stored beyond quota, or draft kept")
	}
	if u := used(); u >= before { // the draft went, no copy came in
		t.Errorf("used bytes %d, before %d", u, before)
	}
}
