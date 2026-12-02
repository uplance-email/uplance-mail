package webmail_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/imgproxy"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
	"uplancemail/internal/webmail"
)

const pw = "correct horse battery staple"

// fakeSubmitter records submissions; err (if set) is returned instead.
type fakeSubmitter struct {
	mu   sync.Mutex
	subs []submit.Submission
	raw  []string
	err  error
}

func (f *fakeSubmitter) Submit(ctx context.Context, sub submit.Submission) (submit.Receipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return submit.Receipt{}, f.err
	}
	r, _ := sub.Message.Open()
	b, _ := io.ReadAll(r)
	r.Close()
	f.subs = append(f.subs, sub)
	f.raw = append(f.raw, string(b))
	return submit.Receipt{ID: int64(len(f.subs))}, nil
}

func (f *fakeSubmitter) SubmitTx(ctx context.Context, tx *store.Tx, sub submit.Submission) (submit.Receipt, error) {
	return f.Submit(ctx, sub)
}

type fixture struct {
	env  *apptest.Env
	user *store.User
	c    *apptest.Client
	out  *fakeSubmitter
}

func setup(t *testing.T) *fixture {
	env := apptest.Start(t)
	env.Domain("example.test")
	u := env.User("alice@example.test", pw)
	out := &fakeSubmitter{}
	env.App.Outbound.Set(out)
	immediateSend(t, env, u)
	return &fixture{env: env, user: u, c: env.Login("alice@example.test", pw), out: out}
}

// immediateSend turns undo send off: these tests check what a send does,
// outbox_test.go the delay.
func immediateSend(t *testing.T, env *apptest.Env, u *store.User) {
	t.Helper()
	if err := env.App.Store.SetUserSetting(context.Background(), u.ID, "web.undoSendSeconds", "0"); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) mailbox(role string) *store.Mailbox {
	f.env.T.Helper()
	mb, err := f.env.App.Store.MailboxBySpecialUse(context.Background(), f.user.ID, role)
	if err != nil {
		f.env.T.Fatal(err)
	}
	return mb
}

func (f *fixture) deliver(role, raw string) *store.Message {
	f.env.T.Helper()
	m, err := f.env.App.Store.AppendRaw(context.Background(), store.AppendParams{MailboxID: f.mailbox(role).ID},
		strings.NewReader(strings.ReplaceAll(raw, "\n", "\r\n")))
	if err != nil {
		f.env.T.Fatal(err)
	}
	return m
}

func simple(subject, from, body string) string {
	return fmt.Sprintf("From: %s\nTo: alice@example.test\nSubject: %s\nMessage-ID: <%d@remote.test>\nDate: %s\n\n%s\n",
		from, subject, time.Now().UnixNano(), time.Now().Format(time.RFC1123Z), body)
}

type page struct {
	Items      []webmail.MessageDTO `json:"items"`
	NextCursor *string              `json:"nextCursor"`
}

func (f *fixture) list(mailbox string) []webmail.MessageDTO {
	f.env.T.Helper()
	var p page
	if st := f.c.Get("/api/messages?mailbox="+mailbox, &p); st != 200 {
		f.env.T.Fatalf("list %s: HTTP %d", mailbox, st)
	}
	return p.Items
}

const htmlMail = `From: Bob <bob@remote.test>
To: alice@example.test
Subject: Newsletter
Message-ID: <html-1@remote.test>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="mixed"

--mixed
Content-Type: multipart/related; boundary="rel"

--rel
Content-Type: text/html; charset=utf-8

<html><head><style>body{display:none}</style><script>alert(1)</script></head><body>
<p style="position:fixed;color:red;background:url(http://evil.test/x)" onclick="steal()">Hello <b>there</b></p>
<img src="http://tracker.test/pixel.gif" width="1"><img src="cid:logo@x"><img src="http://images.test/banner.png" width="600">
<a href="https://example.org/?utm_source=news&amp;id=7&amp;fbclid=abc">link</a><form action="http://evil.test"><input name="pw"></form>
<iframe src="http://evil.test"></iframe><a href="javascript:alert(1)">js</a>
</body></html>
--rel
Content-Type: image/png
Content-ID: <logo@x>
Content-Transfer-Encoding: base64

` + "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==" + `
--rel--
--mixed
Content-Type: application/pdf; name="report.pdf"
Content-Disposition: attachment; filename="report.pdf"
Content-Transfer-Encoding: base64

JVBERi0xLjQK
--mixed--
`

func TestReadAndSanitize(t *testing.T) {
	f := setup(t)
	m := f.deliver("inbox", htmlMail)

	var mbs struct{ Items []webmail.MailboxDTO }
	f.c.Get("/api/mailboxes", &mbs)
	if len(mbs.Items) < 6 || mbs.Items[0].SpecialUse != "inbox" || mbs.Items[0].Unseen != 1 {
		t.Fatalf("mailboxes: %+v", mbs.Items)
	}
	items := f.list("inbox")
	if len(items) != 1 || items[0].Subject != "Newsletter" || !items[0].HasAttachments {
		t.Fatalf("list: %+v", items)
	}

	var d webmail.MessageDetailDTO
	if st := f.c.Get(fmt.Sprintf("/api/messages/%d", m.ID), &d); st != 200 {
		t.Fatalf("detail: %d", st)
	}
	for _, bad := range []string{"<script", "alert(1)", "onclick", "position", "url(", "<form", "<iframe", "<style", "tracker.test", "javascript:", "display:none"} {
		if strings.Contains(d.HTML, bad) {
			t.Errorf("sanitized HTML still contains %q:\n%s", bad, d.HTML)
		}
	}
	for _, good := range []string{"color: red", "<b>there</b>", `target="_blank"`, "noopener", "data:image/png;base64,"} {
		if !strings.Contains(d.HTML, good) {
			t.Errorf("sanitized HTML lacks %q:\n%s", good, d.HTML)
		}
	}
	if !d.HTMLSanitized || d.RemoteImages != 1 {
		t.Errorf("htmlSanitized=%v remoteImages=%d", d.HTMLSanitized, d.RemoteImages)
	}
	if len(d.Attachments) != 1 || d.Attachments[0].Filename != "report.pdf" {
		t.Fatalf("attachments (inline image must be hidden): %+v", d.Attachments)
	}
	// The remote image is a placeholder naming its URL's index; the frame
	// never gets a remote or proxy URL, also not with the old ?images=1.
	var withImages webmail.MessageDetailDTO
	f.c.Get(fmt.Sprintf("/api/messages/%d?images=1", m.ID), &withImages)
	for _, got := range []webmail.MessageDetailDTO{d, withImages} {
		if len(got.RemoteURLs) != 1 || got.RemoteURLs[0] != "http://images.test/banner.png" ||
			!strings.Contains(got.HTML, `<img data-remote="0" width="600">`) ||
			strings.Contains(got.HTML, "images.test") || strings.Contains(got.HTML, "/api/proxy") || strings.Contains(got.HTML, "tracker.test") {
			t.Errorf("remote image not held back: %v %s", got.RemoteURLs, got.HTML)
		}
	}
	// The app page has the URL signed and fetches it with its session; the
	// same link without the session (the message frame sends none) is 403.
	link, err := imgproxy.For(f.env.App.Store).Sign(context.Background(), f.user.ID, d.RemoteURLs[0], imgproxy.DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}
	proxyCode := func(c *http.Client) (int, string) {
		resp, err := c.Get(f.env.URL + link)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var e struct {
			Error struct{ Code string } `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&e)
		return resp.StatusCode, e.Error.Code
	}
	if st, code := proxyCode(http.DefaultClient); st != http.StatusForbidden || code != "session_required" {
		t.Errorf("signed link without a session: %d %s", st, code)
	}
	// With the session it passes the check (the test host does not
	// resolve, so the fetch itself may still fail after it).
	if st, code := proxyCode(f.c.HTTP); st == http.StatusForbidden || st == http.StatusUnauthorized {
		t.Errorf("signed link with the session: %d %s", st, code)
	}
	if !strings.Contains(d.HTML, `href="https://example.org/?id=7"`) {
		t.Errorf("tracking parameters kept in links: %s", d.HTML)
	}

	// Attachment download and raw message.
	resp, err := f.c.HTTP.Get(fmt.Sprintf("%s/api/messages/%d/attachments/%s", f.env.URL, m.ID, d.Attachments[0].ID))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/pdf" ||
		!strings.HasPrefix(resp.Header.Get("Content-Disposition"), "attachment") || !strings.HasPrefix(string(body), "%PDF-1.4") {
		t.Errorf("download: %d %v %q", resp.StatusCode, resp.Header, body)
	}
	resp, _ = f.c.HTTP.Get(fmt.Sprintf("%s/api/messages/%d/raw", f.env.URL, m.ID))
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.Header.Get("Content-Type") != "message/rfc822" || !strings.Contains(string(body), "Subject: Newsletter") {
		t.Errorf("raw: %v", resp.Header)
	}
	resp, _ = f.c.HTTP.Get(fmt.Sprintf("%s/api/messages/%d/attachments/9.9", f.env.URL, m.ID))
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Errorf("missing part: %d", resp.StatusCode)
	}

	// Someone else's message is not found.
	f.env.User("eve@example.test", pw)
	eve := f.env.Login("eve@example.test", pw)
	if st := eve.Get(fmt.Sprintf("/api/messages/%d", m.ID), nil); st != 404 {
		t.Errorf("foreign message: %d", st)
	}
}

func TestFlagsMoveDelete(t *testing.T) {
	f := setup(t)
	a := f.deliver("inbox", simple("First", "bob@remote.test", "one"))
	b := f.deliver("inbox", simple("Second", "carol@remote.test", "two"))

	var dto webmail.MessageDTO
	if st := f.c.Patch(fmt.Sprintf("/api/messages/%d", a.ID), map[string]any{"seen": true, "flagged": true}, &dto); st != 200 || !dto.Seen || !dto.Flagged {
		t.Fatalf("patch: %d %+v", st, dto)
	}
	if st := f.c.Post("/api/messages/flags", map[string]any{"ids": []int64{a.ID, b.ID}, "seen": false}, nil); st != 204 {
		t.Fatalf("bulk flags: %d", st)
	}
	for _, m := range f.list("inbox") {
		if m.Seen {
			t.Errorf("message %d still seen", m.ID)
		}
	}

	var res webmail.MoveResultDTO
	if st := f.c.Post("/api/messages/archive", map[string]any{"ids": []int64{a.ID}}, &res); st != 200 || len(res.Moved) != 1 || res.Moved[0].ID != a.ID {
		t.Fatalf("archive: %d %+v", st, res)
	}
	archived := f.list("archive")
	if len(archived) != 1 || archived[0].ID != res.Moved[0].NewID || !archived[0].Flagged {
		t.Fatalf("archive list: %+v", archived)
	}

	res = webmail.MoveResultDTO{}
	f.c.Post("/api/messages/spam", map[string]any{"ids": []int64{b.ID}}, &res)
	junk := f.list("junk")
	if len(junk) != 1 || junk[0].Keywords[0] != "$Junk" {
		t.Fatalf("junk: %+v", junk)
	}
	res2 := webmail.MoveResultDTO{}
	f.c.Post("/api/messages/notspam", map[string]any{"ids": []int64{junk[0].ID}}, &res2)
	if inbox := f.list("inbox"); len(inbox) != 1 || inbox[0].Keywords[0] != "$NotJunk" {
		t.Fatalf("not spam: %+v", inbox)
	}

	// Delete: to Trash, then for good.
	res = webmail.MoveResultDTO{}
	f.c.Post("/api/messages/delete", map[string]any{"ids": []int64{archived[0].ID}}, &res)
	if len(res.Moved) != 1 || len(res.Deleted) != 0 {
		t.Fatalf("delete to trash: %+v", res)
	}
	res3 := webmail.MoveResultDTO{}
	f.c.Post("/api/messages/delete", map[string]any{"ids": []int64{res.Moved[0].NewID}}, &res3)
	if len(res3.Deleted) != 1 || len(f.list("trash")) != 0 {
		t.Fatalf("permanent delete: %+v", res3)
	}

	// Move to a folder of our own, then mailbox management.
	var mb webmail.MailboxDTO
	if st := f.c.Post("/api/mailboxes", map[string]string{"name": "Projects"}, &mb); st != 201 {
		t.Fatalf("create mailbox: %d", st)
	}
	inbox := f.list("inbox")
	res = webmail.MoveResultDTO{}
	if st := f.c.Post("/api/messages/move", map[string]any{"ids": []int64{inbox[0].ID}, "mailbox": fmt.Sprint(mb.ID)}, &res); st != 200 || res.MailboxID != mb.ID {
		t.Fatalf("move: %d %+v", st, res)
	}
	if st := f.c.Patch(fmt.Sprintf("/api/mailboxes/%d", mb.ID), map[string]string{"name": "Work"}, &mb); st != 200 || mb.Name != "Work" || mb.Total != 1 {
		t.Fatalf("rename: %d %+v", st, mb)
	}
	var apiErr apptest.APIError
	if st := f.c.Do("PATCH", fmt.Sprintf("/api/mailboxes/%d", f.mailbox("inbox").ID), map[string]string{"name": "X"}, nil, &apiErr); st != 400 {
		t.Errorf("rename inbox: %d", st)
	}
	if st := f.c.Delete(fmt.Sprintf("/api/mailboxes/%d", mb.ID)); st != 204 {
		t.Errorf("delete mailbox: %d", st)
	}
	if st := f.c.Delete(fmt.Sprintf("/api/mailboxes/%d", f.mailbox("sent").ID)); st != 400 {
		t.Errorf("delete Sent: %d", st)
	}
}

func TestSearchAndThreads(t *testing.T) {
	f := setup(t)
	f.deliver("inbox", simple("Quarterly report", "bob@remote.test", "the numbers look good"))
	f.deliver("inbox", simple("Lunch", "carol@remote.test", "pizza tomorrow?"))
	att := f.deliver("inbox", htmlMail)
	f.deliver("junk", simple("Quarterly offer", "spam@remote.test", "buy now"))

	search := func(q string) []webmail.MessageDTO {
		t.Helper()
		var p page
		if st := f.c.Get("/api/search?"+q, &p); st != 200 {
			t.Fatalf("search %s: %d", q, st)
		}
		return p.Items
	}
	if r := search("q=quart"); len(r) != 1 || r[0].Subject != "Quarterly report" {
		t.Errorf("q=quart (junk excluded): %+v", r)
	}
	if r := search("q=quart&mailbox=junk"); len(r) != 1 || r[0].Subject != "Quarterly offer" {
		t.Errorf("q in junk: %+v", r)
	}
	if r := search("from=carol"); len(r) != 1 || r[0].Subject != "Lunch" {
		t.Errorf("from=carol: %+v", r)
	}
	if r := search("q=pizza&subject=lunch"); len(r) != 1 {
		t.Errorf("subject filter: %+v", r)
	}
	if r := search("attachment=1"); len(r) != 1 || r[0].ID != att.ID {
		t.Errorf("attachment=1: %+v", r)
	}
	if r := search(`q="unbalanced`); len(r) != 0 {
		t.Errorf("quote: %+v", r)
	}
	if r := search("unread=1&q=lunch"); len(r) != 1 {
		t.Errorf("unread: %+v", r)
	}

	// A reply joins the thread.
	reply := f.deliver("inbox", "From: bob@remote.test\nTo: alice@example.test\nSubject: Re: Newsletter\nMessage-ID: <html-2@remote.test>\nIn-Reply-To: <html-1@remote.test>\n\nthanks\n")
	var th struct{ Items []webmail.MessageDTO }
	f.c.Get(fmt.Sprintf("/api/threads/%d", reply.ThreadID), &th)
	if len(th.Items) != 2 || th.Items[0].ID != att.ID {
		t.Errorf("thread: %+v", th.Items)
	}

	var contacts struct {
		Items []struct{ Name, Email string }
	}
	f.c.Get("/api/search/contacts?q=car", &contacts)
	if len(contacts.Items) != 1 || contacts.Items[0].Email != "carol@remote.test" {
		t.Errorf("contacts: %+v", contacts.Items)
	}
}

func (f *fixture) upload(name, ct string, data []byte) webmail.UploadDTO {
	f.env.T.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	h := make(map[string][]string)
	h["Content-Disposition"] = []string{fmt.Sprintf(`form-data; name="file"; filename=%q`, name)}
	h["Content-Type"] = []string{ct}
	pw, _ := mw.CreatePart(h)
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
	if resp.StatusCode != 201 {
		b, _ := io.ReadAll(resp.Body)
		f.env.T.Fatalf("upload: %d %s", resp.StatusCode, b)
	}
	var d webmail.UploadDTO
	if err := jsonDecode(resp.Body, &d); err != nil {
		f.env.T.Fatal(err)
	}
	return d
}

func TestDraftsAndSend(t *testing.T) {
	f := setup(t)
	orig := f.deliver("inbox", simple("Question", "Bob <bob@remote.test>", "can you send the file?"))
	up := f.upload("notes.txt", "text/plain", []byte("hello file"))
	if up.Filename != "notes.txt" || up.Size != 10 {
		t.Fatalf("upload: %+v", up)
	}

	// Draft: save, update (the id changes), the old version is gone.
	compose := map[string]any{
		"to": []map[string]string{{"email": "bob@remote.test", "name": "Bob"}}, "subject": "Re: Question",
		"html": "<p>Here <b>it</b> is<script>x()</script></p>", "attachments": []map[string]any{{"uploadId": up.ID}},
		"inReplyTo": orig.MessageID, "references": []string{orig.MessageID},
	}
	var d1, d2 webmail.MessageDTO
	if st := f.c.Post("/api/drafts", compose, &d1); st != 200 || !d1.Draft {
		t.Fatalf("draft: %d %+v", st, d1)
	}
	compose["subject"] = "Re: Question (v2)"
	if st := f.c.Put(fmt.Sprintf("/api/drafts/%d", d1.ID), compose, &d2); st != 200 || d2.ID == d1.ID {
		t.Fatalf("update draft: %d %+v", st, d2)
	}
	if drafts := f.list("drafts"); len(drafts) != 1 || drafts[0].Subject != "Re: Question (v2)" || !drafts[0].HasAttachments {
		t.Fatalf("drafts: %+v", drafts)
	}
	// The client relies on files following the text as parts 2, 3, ...
	var dd webmail.MessageDetailDTO
	f.c.Get(fmt.Sprintf("/api/messages/%d", d2.ID), &dd)
	if len(dd.Attachments) != 1 || dd.Attachments[0].ID != "2" || dd.Attachments[0].Filename != "notes.txt" {
		t.Fatalf("draft attachment part: %+v", dd.Attachments)
	}

	// Send with a Bcc; the draft goes, a copy lands in Sent, the original is answered.
	compose["bcc"] = []map[string]string{{"email": "secret@remote.test"}}
	compose["draftId"] = d2.ID
	compose["replyToId"] = orig.ID
	var res webmail.SendResultDTO
	if st := f.c.Post("/api/send", compose, &res); st != 200 || res.SentID == 0 || res.Warning != "" {
		t.Fatalf("send: %d %+v", st, res)
	}
	if len(f.out.subs) != 1 {
		t.Fatalf("submissions: %d", len(f.out.subs))
	}
	sub, raw := f.out.subs[0], f.out.raw[0]
	if sub.Kind != submit.KindUser || sub.MailFrom != "alice@example.test" || len(sub.Rcpts) != 2 || sub.UserID != f.user.ID {
		t.Errorf("submission: %+v", sub)
	}
	for _, want := range []string{"In-Reply-To: <" + orig.MessageID + ">", "multipart/alternative", "text/plain", "notes.txt", "Subject: Re: Question (v2)"} {
		if !strings.Contains(raw, want) {
			t.Errorf("sent message lacks %q:\n%s", want, raw)
		}
	}
	if strings.Contains(raw, "secret@remote.test") || strings.Contains(raw, "<script") {
		t.Errorf("sent message leaks Bcc or script:\n%s", raw)
	}
	if len(f.list("drafts")) != 0 {
		t.Error("draft not deleted")
	}
	sent := f.list("sent")
	if len(sent) != 1 || sent[0].ID != res.SentID {
		t.Fatalf("sent: %+v", sent)
	}
	var sd webmail.MessageDetailDTO
	f.c.Get(fmt.Sprintf("/api/messages/%d", res.SentID), &sd)
	if len(sd.Bcc) != 1 || sd.Bcc[0].Email != "secret@remote.test" {
		t.Errorf("sent copy keeps Bcc: %+v", sd.Bcc)
	}
	if in := f.list("inbox"); !in[0].Answered {
		t.Error("original not answered")
	}
	var contacts struct{ Items []struct{ Email string } }
	f.c.Get("/api/search/contacts?q=secret", &contacts)
	if len(contacts.Items) != 1 {
		t.Errorf("contacts after send: %+v", contacts.Items)
	}

	// Forward with the original's attachment as a part reference.
	att := f.deliver("inbox", htmlMail)
	var ad webmail.MessageDetailDTO
	f.c.Get(fmt.Sprintf("/api/messages/%d", att.ID), &ad)
	fwd := map[string]any{"to": []map[string]string{{"email": "dave@remote.test"}}, "subject": "Fwd: Newsletter", "text": "see below",
		"attachments": []map[string]any{{"messageId": att.ID, "partId": ad.Attachments[0].ID}}, "forwardOfId": att.ID}
	if st := f.c.Post("/api/send", fwd, &res); st != 200 {
		t.Fatalf("forward: %d", st)
	}
	if raw := f.out.raw[1]; !strings.Contains(raw, "report.pdf") || !strings.Contains(raw, "JVBERi0xLjQK") {
		t.Errorf("forwarded attachment missing:\n%s", raw)
	}

	// Errors.
	var e apptest.APIError
	if st := f.c.Do("POST", "/api/send", map[string]any{"to": []map[string]string{{"email": "not an address"}}}, nil, &e); st != 422 || e.Error.Fields["to"] == "" {
		t.Errorf("bad recipient: %d %+v", st, e)
	}
	if st := f.c.Do("POST", "/api/send", map[string]any{"subject": "x"}, nil, &e); st != 422 {
		t.Errorf("no recipient: %d", st)
	}
	if st := f.c.Do("POST", "/api/send", map[string]any{"from": "boss@other.test", "to": []map[string]string{{"email": "x@remote.test"}}}, nil, &e); st != 403 || e.Error.Code != "sender_not_allowed" {
		t.Errorf("foreign sender: %d %+v", st, e)
	}
	f.out.err = &submit.LimitError{Limit: "hour", Max: 10, RetryAfter: time.Minute}
	if st := f.c.Do("POST", "/api/send", map[string]any{"to": []map[string]string{{"email": "x@remote.test"}}}, nil, &e); st != 429 || e.Error.Code != "send_limit" {
		t.Errorf("limit: %d %+v", st, e)
	}
	f.out.err = &submit.RecipientError{Rcpt: "x@remote.test", Reason: "no such user"}
	if st := f.c.Do("POST", "/api/send", map[string]any{"to": []map[string]string{{"email": "x@remote.test"}}}, nil, &e); st != 422 {
		t.Errorf("recipient refused: %d", st)
	}
	f.out.err = nil
	if st := f.c.Do("POST", "/api/send", map[string]any{"to": []map[string]string{{"email": "x@remote.test"}}, "attachments": []map[string]any{{"uploadId": up.ID}}}, nil, &e); st != 422 {
		t.Errorf("used upload is gone: %d", st)
	}

	var ids struct{ Items []webmail.IdentityDTO }
	f.c.Get("/api/send/identities", &ids)
	if len(ids.Items) == 0 || ids.Items[0].Email != "alice@example.test" {
		t.Errorf("identities: %+v", ids.Items)
	}
}

func jsonDecode(r io.Reader, v any) error { return json.NewDecoder(r).Decode(v) }
