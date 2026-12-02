package booking_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/quotedprintable"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/booking"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

const pw = "correct horse battery staple"

// fakeOutbound records queued mail; fail makes SubmitTx refuse; refuse
// makes ScanText refuse texts containing it.
type fakeOutbound struct {
	mu     sync.Mutex
	msgs   []sent
	fail   error
	refuse string
}

type sent struct {
	sub  submit.Submission
	text string // the decoded text part
	raw  string
}

func (f *fakeOutbound) Submit(ctx context.Context, sub submit.Submission) (submit.Receipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return submit.Receipt{}, f.fail
	}
	r, _ := sub.Message.Open()
	b, _ := io.ReadAll(r)
	r.Close()
	f.msgs = append(f.msgs, sent{sub: sub, raw: string(b), text: textPart(string(b))})
	return submit.Receipt{ID: int64(len(f.msgs))}, nil
}

func (f *fakeOutbound) SubmitTx(ctx context.Context, tx *store.Tx, sub submit.Submission) (submit.Receipt, error) {
	return f.Submit(ctx, sub)
}

func (f *fakeOutbound) ScanText(ctx context.Context, userID int64, subject, text string) (bool, []string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refuse != "" && strings.Contains(subject+text, f.refuse) {
		return true, []string{"phish=test"}, nil
	}
	return false, nil, nil
}

func (f *fakeOutbound) all() []sent {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sent(nil), f.msgs...)
}

func (f *fakeOutbound) last(t *testing.T) sent {
	t.Helper()
	all := f.all()
	if len(all) == 0 {
		t.Fatal("no mail")
	}
	return all[len(all)-1]
}

// textPart decodes the quoted-printable text part of a generated mail.
func textPart(raw string) string {
	i := strings.Index(raw, "Content-Transfer-Encoding: quoted-printable\r\n\r\n")
	if i < 0 {
		return ""
	}
	rest := raw[i+len("Content-Transfer-Encoding: quoted-printable\r\n\r\n"):]
	if j := strings.Index(rest, "\r\n--b-"); j >= 0 {
		rest = rest[:j]
	}
	b, _ := io.ReadAll(quotedprintable.NewReader(strings.NewReader(rest)))
	return string(b)
}

type fixture struct {
	env       *apptest.Env
	out       *fakeOutbound
	owner     *store.User
	anon      *apptest.Client
	ownerC    *apptest.Client
	otherC    *apptest.Client
	otherUser *store.User
	ctx       context.Context
}

func setup(t *testing.T, opts ...apptest.Option) *fixture {
	t.Helper()
	env := apptest.Start(t, opts...)
	env.Domain("uplance.test")
	owner := env.User("owner@uplance.test", pw)
	other := env.User("other@uplance.test", pw)
	out := &fakeOutbound{}
	env.App.Outbound.Set(out)
	return &fixture{env: env, out: out, owner: owner, otherUser: other, anon: env.Client(),
		ownerC: env.Login("owner@uplance.test", pw), otherC: env.Login("other@uplance.test", pw), ctx: context.Background()}
}

type pageDTO struct {
	ID            int64      `json:"id"`
	Slug          string     `json:"slug"`
	URL           string     `json:"url"`
	Title         string     `json:"title"`
	FreeBusy      bool       `json:"freeBusy"`
	Paused        bool       `json:"paused"`
	OverLimit     bool       `json:"overLimit"`
	Upcoming      int        `json:"upcoming"`
	BusyUpdatedAt *time.Time `json:"busyUpdatedAt"`
}

func pageInput(slug string) map[string]any {
	var avail []map[string]int
	for d := 0; d < 7; d++ {
		avail = append(avail, map[string]int{"day": d, "start": 0, "end": 1440})
	}
	return map[string]any{"slug": slug, "title": "Erstgespräch", "description": "Kurz kennenlernen", "durationMin": 30,
		"timeZone": "UTC", "availability": avail, "horizonDays": 14, "location": "https://video.example/room",
		"calendarIds": []int{}, "freeBusy": false}
}

func (f *fixture) createPage(t *testing.T, c *apptest.Client, in map[string]any) pageDTO {
	t.Helper()
	var p pageDTO
	var e apptest.APIError
	if st := c.Do(http.MethodPost, "/api/booking/pages", in, &p, &e); st != http.StatusCreated {
		t.Fatalf("create page: %d %+v", st, e)
	}
	return p
}

func (f *fixture) slots(t *testing.T, slug string, from, to time.Time) []time.Time {
	t.Helper()
	var out struct{ Slots []time.Time }
	path := "/api/public/booking/" + slug + "/slots?from=" + from.UTC().Format(time.RFC3339) + "&to=" + to.UTC().Format(time.RFC3339)
	if st := f.anon.Get(path, &out); st != http.StatusOK {
		t.Fatalf("slots: %d", st)
	}
	return out.Slots
}

func has(list []time.Time, t time.Time) bool {
	for _, s := range list {
		if s.Equal(t) {
			return true
		}
	}
	return false
}

type held struct {
	Held      bool      `json:"held"`
	Start     time.Time `json:"start"`
	End       time.Time `json:"end"`
	HoldUntil time.Time `json:"holdUntil"`
}

type info struct {
	Title       string    `json:"title"`
	Location    string    `json:"location"`
	Start       time.Time `json:"start"`
	Status      string    `json:"status"`
	Cancellable bool      `json:"cancellable"`
	Mailed      bool      `json:"mailed"`
}

func bookBody(start time.Time, email string) map[string]any {
	return map[string]any{"start": start, "name": "Grace Hopper", "email": email, "note": "Please call me Grace. Visit https://spam.example",
		"timeZone": "Europe/Berlin", "lang": "de", "captchaToken": "", "website": ""}
}

func (f *fixture) book(t *testing.T, slug string, body map[string]any) (int, held, apptest.APIError) {
	t.Helper()
	var b held
	var e apptest.APIError
	st := f.anon.Do(http.MethodPost, "/api/public/booking/"+slug+"/book", body, &b, &e)
	return st, b, e
}

var (
	confirmLinkRe = regexp.MustCompile(`/book/confirm#([A-Za-z0-9_-]+)`)
	cancelLinkRe  = regexp.MustCompile(`/book/cancel#([A-Za-z0-9_-]+)`)
	optoutLinkRe  = regexp.MustCompile(`/book/optout#([A-Za-z0-9_-]+)`)
)

func token(t *testing.T, re *regexp.Regexp, text string) string {
	t.Helper()
	m := re.FindStringSubmatch(text)
	if m == nil {
		t.Fatalf("no link %s in:\n%s", re, text)
	}
	return m[1]
}

// confirm confirms the request whose mail was sent last and answers the
// cancel token of the confirmation.
func (f *fixture) confirm(t *testing.T) string {
	t.Helper()
	tok := token(t, confirmLinkRe, f.out.last(t).text)
	var in info
	var e apptest.APIError
	if st := f.anon.Do(http.MethodPost, "/api/public/booking/confirm", map[string]string{"token": tok}, &in, &e); st != http.StatusOK || in.Status != "confirmed" {
		t.Fatalf("confirm: %d %+v %+v", st, in, e)
	}
	return token(t, cancelLinkRe, f.out.last(t).text)
}

// bookAndConfirm books start and confirms it; it answers the cancel token.
func (f *fixture) bookAndConfirm(t *testing.T, slug string, start time.Time, email string) string {
	t.Helper()
	if st, _, e := f.book(t, slug, bookBody(start, email)); st != http.StatusCreated {
		t.Fatalf("book: %d %+v", st, e)
	}
	return f.confirm(t)
}

type bookingDTO struct {
	ID          int64     `json:"id"`
	PageID      int64     `json:"pageId"`
	Start       time.Time `json:"start"`
	Status      string    `json:"status"`
	Details     []byte    `json:"details"`
	CancelledBy string    `json:"cancelledBy"`
}

func (f *fixture) inboxCount(t *testing.T, userID int64) int {
	t.Helper()
	var n int
	err := f.env.App.Store.Reader().QueryRowContext(f.ctx, `SELECT count(*) FROM messages m JOIN mailboxes b ON b.id = m.mailbox_id
		WHERE m.user_id = ? AND b.special_use = 'inbox'`, userID).Scan(&n)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func (f *fixture) count(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if err := f.env.App.Store.Reader().QueryRowContext(f.ctx, q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestPagesCRUDAndAuthz(t *testing.T) {
	f := setup(t)
	if st := f.anon.Get("/api/booking/pages", nil); st != http.StatusUnauthorized {
		t.Fatalf("anonymous list: %d", st)
	}
	p := f.createPage(t, f.ownerC, pageInput("Anna-Beratung"))
	if p.Slug != "anna-beratung" || !strings.HasSuffix(p.URL, "/book/anna-beratung") {
		t.Fatalf("page = %+v", p)
	}
	var list struct {
		Items []pageDTO
		Limit struct{ Max, Used int64 }
	}
	if f.ownerC.Get("/api/booking/pages", &list); len(list.Items) != 1 || list.Limit.Max != 1 || list.Limit.Used != 1 {
		t.Fatalf("list = %+v", list)
	}
	if f.otherC.Get("/api/booking/pages", &list); len(list.Items) != 0 {
		t.Fatalf("other sees %+v", list.Items)
	}
	id := "/api/booking/pages/" + itoa(p.ID)
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, id}, {http.MethodPut, id}, {http.MethodDelete, id}, {http.MethodPut, id + "/busy"}, {http.MethodDelete, id + "/busy"},
	} {
		var body any
		switch {
		case c.method == http.MethodPut && strings.HasSuffix(c.path, "/busy"):
			body = map[string]any{"from": time.Now(), "until": time.Now().Add(time.Hour), "intervals": []any{}}
		case c.method == http.MethodPut:
			body = pageInput("stolen")
		}
		if st := f.otherC.Do(c.method, c.path, body, nil, nil); st != http.StatusNotFound {
			t.Errorf("other %s %s: %d", c.method, c.path, st)
		}
	}
	var e apptest.APIError
	bad := pageInput("admin")
	bad["durationMin"] = 20
	if st := f.otherC.Do(http.MethodPost, "/api/booking/pages", bad, nil, &e); st != http.StatusUnprocessableEntity ||
		e.Error.Fields["slug"] != "reserved" || e.Error.Fields["durationMin"] != "invalid" {
		t.Fatalf("invalid page: %d %+v", st, e)
	}
	for _, s := range []string{"paypal", "support", "datenschutz", "confirm"} {
		if st := f.otherC.Do(http.MethodPost, "/api/booking/pages", pageInput(s), nil, &e); st != http.StatusUnprocessableEntity {
			t.Errorf("reserved %s: %d", s, st)
		}
	}
	if st := f.otherC.Do(http.MethodPost, "/api/booking/pages", pageInput("anna-beratung"), nil, &e); st != http.StatusConflict || e.Error.Code != "slug_taken" {
		t.Fatalf("taken slug: %d %+v", st, e)
	}
	in := pageInput("anna-beratung")
	in["title"], in["paused"] = "Neu", true
	var got pageDTO
	if st := f.ownerC.Put(id, in, &got); st != http.StatusOK || got.Title != "Neu" || !got.Paused {
		t.Fatalf("update: %d %+v", st, got)
	}
	var pub struct {
		Title         string
		Open          bool
		HasLocation   bool
		Location      string
		ReportAddress string
	}
	if st := f.anon.Get("/api/public/booking/anna-beratung", &pub); st != http.StatusOK || pub.Open || pub.Title != "Neu" ||
		!pub.HasLocation || pub.Location != "" || pub.ReportAddress != "abuse@uplance.test" {
		t.Fatalf("public paused: %d %+v", st, pub)
	}
	if s := f.slots(t, "anna-beratung", time.Now(), time.Now().Add(48*time.Hour)); len(s) != 0 {
		t.Fatalf("paused page has %d slots", len(s))
	}
	if st, _, e := f.book(t, "anna-beratung", bookBody(time.Now().Add(time.Hour), "x@example.org")); st != http.StatusConflict || e.Error.Code != "closed" {
		t.Fatalf("book paused: %d %+v", st, e)
	}
	if st := f.ownerC.Delete(id); st != http.StatusNoContent {
		t.Fatalf("delete: %d", st)
	}
	if st := f.anon.Get("/api/public/booking/anna-beratung", nil); st != http.StatusNotFound {
		t.Fatalf("deleted page: %d", st)
	}
	// The freed slug stays blocked for others for 30 days; its owner may
	// take it again.
	if st := f.otherC.Do(http.MethodPost, "/api/booking/pages", pageInput("anna-beratung"), nil, &e); st != http.StatusConflict || e.Error.Code != "slug_taken" {
		t.Fatalf("held slug for another account: %d %+v", st, e)
	}
	f.createPage(t, f.ownerC, pageInput("anna-beratung"))
}

func TestPageContentScan(t *testing.T) {
	f := setup(t)
	f.out.refuse = "verify your account"
	in := pageInput("anna")
	in["description"] = "Please verify your account at http://198.51.100.7/login"
	var e apptest.APIError
	if st := f.ownerC.Do(http.MethodPost, "/api/booking/pages", in, nil, &e); st != http.StatusUnprocessableEntity || e.Error.Code != "content_refused" {
		t.Fatalf("phishing page: %d %+v", st, e)
	}
	p := f.createPage(t, f.ownerC, pageInput("anna"))
	if st := f.ownerC.Do(http.MethodPut, "/api/booking/pages/"+itoa(p.ID), in, nil, &e); st != http.StatusUnprocessableEntity || e.Error.Code != "content_refused" {
		t.Fatalf("phishing edit: %d %+v", st, e)
	}
}

func TestPageLimitPerTier(t *testing.T) {
	f := setup(t)
	f.createPage(t, f.ownerC, pageInput("first"))
	var e apptest.APIError
	if st := f.ownerC.Do(http.MethodPost, "/api/booking/pages", pageInput("second"), nil, &e); st != http.StatusConflict || e.Error.Code != "page_limit" {
		t.Fatalf("second page on free: %d %+v", st, e)
	}
	if err := booking.SetMaxPages(f.ctx, f.env.App.Store, f.owner.TierID, 2); err != nil {
		t.Fatal(err)
	}
	f.createPage(t, f.ownerC, pageInput("second"))
	if err := booking.SetMaxPages(f.ctx, f.env.App.Store, f.owner.TierID, -1); err != nil {
		t.Fatal(err)
	}
	f.createPage(t, f.ownerC, pageInput("third"))
	if err := booking.SetMaxPages(f.ctx, f.env.App.Store, f.owner.TierID, 1); err != nil {
		t.Fatal(err)
	}
	var list struct{ Items []pageDTO }
	f.ownerC.Get("/api/booking/pages", &list)
	if len(list.Items) != 3 || list.Items[0].OverLimit || !list.Items[1].OverLimit || !list.Items[2].OverLimit {
		t.Fatalf("over limit = %+v", list.Items)
	}
	var pub struct{ Open bool }
	if f.anon.Get("/api/public/booking/third", &pub); pub.Open {
		t.Fatal("a page over the limit takes bookings")
	}
	if max, err := booking.MaxPages(f.ctx, f.env.App.Store, f.owner.TierID); err != nil || max != 1 {
		t.Fatalf("MaxPages = %d %v", max, err)
	}
	all, def, err := booking.AllMaxPages(f.ctx, f.env.App.Store)
	if err != nil || def != booking.DefaultMaxPages {
		t.Fatalf("AllMaxPages: %v %d", err, def)
	}
	tiers, _ := f.env.App.Store.ListTiers(f.ctx)
	for _, tr := range tiers {
		want, ok := map[string]int64{"business": 10, "business_pro": -1}[tr.Name]
		if ok && all[tr.ID] != want {
			t.Errorf("tier %s: %d, want %d", tr.Name, all[tr.ID], want)
		}
	}
}

func TestPageChangesAreLimited(t *testing.T) {
	f := setup(t)
	f.env.App.Store.SetSetting(f.ctx, booking.SettingPageChanges, "3")
	p := f.createPage(t, f.ownerC, pageInput("anna"))   // 1
	f.ownerC.Delete("/api/booking/pages/" + itoa(p.ID)) // 2
	f.createPage(t, f.ownerC, pageInput("anna"))        // 3
	var e apptest.APIError
	if st := f.ownerC.Do(http.MethodPost, "/api/booking/pages", pageInput("anna-2"), nil, &e); st != http.StatusTooManyRequests && st != http.StatusConflict {
		t.Fatalf("fourth change: %d %+v", st, e)
	}
	var list struct{ Items []pageDTO }
	f.ownerC.Get("/api/booking/pages", &list)
	if st := f.ownerC.Do(http.MethodDelete, "/api/booking/pages/"+itoa(list.Items[0].ID), nil, nil, &e); st != http.StatusTooManyRequests || e.Error.Code != "page_changes" {
		t.Fatalf("delete over the limit: %d %+v", st, e)
	}
}

func TestDoubleOptInBookAndCancel(t *testing.T) {
	f := setup(t)
	p := f.createPage(t, f.ownerC, pageInput("anna"))
	now := time.Now()
	slots := f.slots(t, "anna", now, now.Add(72*time.Hour))
	if len(slots) < 100 {
		t.Fatalf("slots = %d", len(slots))
	}
	start := slots[3]
	st, h, e := f.book(t, "anna", bookBody(start, "grace@example.org"))
	if st != http.StatusCreated || !h.Held || !h.Start.Equal(start) || h.End.Sub(h.Start) != 30*time.Minute || h.HoldUntil.Sub(now) < 29*time.Minute {
		t.Fatalf("book: %d %+v %+v", st, h, e)
	}
	// The request: fixed text, no page text, no visitor text, charged to
	// the owner as booking mail.
	m := f.out.last(t)
	if m.sub.Kind != submit.KindSystem || m.sub.Source != submit.SourceBookingRequest || m.sub.UserID != f.owner.ID || m.sub.MailFrom != "" ||
		len(m.sub.Rcpts) != 1 || m.sub.Rcpts[0] != "grace@example.org" {
		t.Fatalf("submission = %+v", m.sub)
	}
	for _, bad := range []string{"Grace", "spam.example", "Erstgespräch", "video.example", "Kurz kennenlernen", "text/calendar"} {
		if strings.Contains(m.raw, bad) {
			t.Fatalf("%q in the request mail:\n%s", bad, m.raw)
		}
	}
	if !strings.Contains(m.raw, "Subject: =?utf-8?q?Bitte_best=C3=A4tigen_Sie_Ihre_Terminanfrage?=") ||
		!strings.Contains(m.text, "Uhr (Europe/Berlin)") || !optoutLinkRe.MatchString(m.text) {
		t.Fatalf("request mail:\n%s", m.raw)
	}
	// Held: the slot is taken, the owner knows nothing yet.
	if has(f.slots(t, "anna", now, now.Add(72*time.Hour)), start) {
		t.Fatal("held slot still offered")
	}
	if st, _, e := f.book(t, "anna", bookBody(start, "ada@example.org")); st != http.StatusConflict || e.Error.Code != "slot_taken" {
		t.Fatalf("double booking: %d %+v", st, e)
	}
	if n := f.inboxCount(t, f.owner.ID); n != 0 {
		t.Fatalf("owner told before the confirmation: %d", n)
	}
	var lst struct{ Items []bookingDTO }
	if f.ownerC.Get("/api/booking/bookings", &lst); len(lst.Items) != 0 {
		t.Fatal("unconfirmed request listed for the owner")
	}
	ctok := token(t, confirmLinkRe, m.text)
	var in info
	if f.anon.Post("/api/public/booking/confirm/info", map[string]string{"token": ctok}, &in); in.Status != "held" || in.Title != "" {
		t.Fatalf("confirm info: %+v", in)
	}
	var stored int
	f.env.App.Store.Reader().QueryRowContext(f.ctx, `SELECT count(*) FROM booking_bookings WHERE notice IS NOT NULL AND instr(notice, 'Grace') = 0`).Scan(&stored)
	if stored != 1 {
		t.Fatal("the owner's notice is not stored sealed")
	}

	// Confirm: the owner's notice, the full confirmation.
	if st := f.anon.Post("/api/public/booking/confirm", map[string]string{"token": ctok}, &in); st != http.StatusOK ||
		in.Status != "confirmed" || in.Title != "Erstgespräch" || in.Location != "https://video.example/room" || !in.Mailed {
		t.Fatalf("confirm: %d %+v", st, in)
	}
	m = f.out.last(t)
	if strings.Contains(m.raw, "Subject: Termin") && strings.Contains(m.raw, "Erstgespr") && strings.Index(m.raw, "Erstgespr") < strings.Index(m.raw, "\r\n\r\n") {
		t.Fatal("page title in the subject")
	}
	if !strings.Contains(m.text, "Erstgespräch") || !strings.Contains(m.text, "https://video.example/room") || !strings.Contains(m.raw, "text/calendar") ||
		strings.Contains(m.raw, "Grace") {
		t.Fatalf("confirmation:\n%s", m.text)
	}
	cancelTok := token(t, cancelLinkRe, m.text)
	if n := f.inboxCount(t, f.owner.ID); n != 1 {
		t.Fatalf("owner inbox = %d", n)
	}
	var sealed bool
	f.env.App.Store.Reader().QueryRowContext(f.ctx, `SELECT bl.sealed FROM messages m JOIN blobs bl ON bl.id = m.blob_id WHERE m.user_id = ?`, f.owner.ID).Scan(&sealed)
	if !sealed {
		t.Fatal("owner notice not sealed")
	}
	if n := f.count(t, `SELECT count(*) FROM booking_bookings WHERE notice IS NOT NULL OR confirm_hash IS NOT NULL`); n != 0 {
		t.Fatal("notice or confirm hash kept after the confirmation")
	}
	// Confirming again answers the same and sends nothing.
	n := len(f.out.all())
	if st := f.anon.Post("/api/public/booking/confirm", map[string]string{"token": ctok}, &in); st != http.StatusNotFound && in.Status != "confirmed" {
		t.Fatalf("confirm again: %d %+v", st, in)
	}
	if len(f.out.all()) != n {
		t.Fatal("second confirmation mail")
	}

	// The owner opens the sealed details.
	f.ownerC.Get("/api/booking/bookings", &lst)
	if len(lst.Items) != 1 || lst.Items[0].PageID != p.ID || lst.Items[0].Status != "confirmed" {
		t.Fatalf("bookings = %+v", lst.Items)
	}
	un, err := f.env.App.Keys.UnlockPassword(f.ctx, f.owner.ID, pw)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := f.env.App.Keys.Keyring(f.ctx, f.owner.ID, un)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := kr.Open(bytes.NewReader(lst.Items[0].Details), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	var d booking.Details
	if json.Unmarshal(plain, &d); d.Name != "Grace Hopper" || d.Email != "grace@example.org" || !strings.Contains(d.Note, "Grace") {
		t.Fatalf("details = %+v", d)
	}
	if f.otherC.Get("/api/booking/bookings", &lst); len(lst.Items) != 0 {
		t.Fatal("other account sees the booking")
	}

	// Later page edits do not change the booking's texts.
	in2 := pageInput("anna")
	in2["title"], in2["location"] = "Neuer Titel", "Anderswo"
	f.ownerC.Put("/api/booking/pages/"+itoa(p.ID), in2, nil)

	// The cancel link.
	if st := f.anon.Post("/api/public/booking/cancel/info", map[string]string{"token": cancelTok}, &in); st != http.StatusOK || !in.Cancellable || in.Title != "Erstgespräch" {
		t.Fatalf("cancel info: %d %+v", st, in)
	}
	if st := f.anon.Post("/api/public/booking/cancel/info", map[string]string{"token": ctok}, nil); st != http.StatusNotFound {
		t.Fatalf("confirm token as cancel token: %d", st)
	}
	if st := f.anon.Post("/api/public/booking/cancel", map[string]string{"token": cancelTok}, &in); st != http.StatusOK || in.Status != "cancelled" {
		t.Fatalf("cancel: %d %+v", st, in)
	}
	if st := f.anon.Post("/api/public/booking/cancel", map[string]string{"token": cancelTok}, &in); st != http.StatusOK || in.Cancellable {
		t.Fatalf("cancel again: %d %+v", st, in)
	}
	m = f.out.last(t)
	if !strings.Contains(m.text, "abgesagt") || !strings.Contains(m.text, "Erstgespräch") || strings.Contains(m.text, "Neuer Titel") ||
		!strings.Contains(m.raw, "method=CANCEL") {
		t.Fatalf("cancel mail:\n%s", m.text)
	}
	if n := f.inboxCount(t, f.owner.ID); n != 2 {
		t.Fatalf("owner inbox after cancel = %d", n)
	}
	if n := f.count(t, `SELECT count(*) FROM booking_bookings WHERE email IS NOT NULL`); n != 0 {
		t.Fatal("address kept after the cancellation")
	}
	if st, _, e := f.book(t, "anna", bookBody(start, "ada@example.org")); st != http.StatusCreated {
		t.Fatalf("rebook: %d %+v", st, e)
	}
}

func TestUnconfirmedRequestExpires(t *testing.T) {
	f := setup(t)
	f.createPage(t, f.ownerC, pageInput("anna"))
	now := time.Now()
	start := f.slots(t, "anna", now, now.Add(48*time.Hour))[0]
	f.book(t, "anna", bookBody(start, "grace@example.org"))
	tok := token(t, confirmLinkRe, f.out.last(t).text)
	if _, _, err := booking.Purge(now.Add(10 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, `SELECT count(*) FROM booking_bookings`); n != 1 {
		t.Fatal("hold dropped early")
	}
	booking.Purge(now.Add(31 * time.Minute))
	if n := f.count(t, `SELECT count(*) FROM booking_bookings`); n != 0 {
		t.Fatal("expired hold kept")
	}
	if st := f.anon.Post("/api/public/booking/confirm", map[string]string{"token": tok}, nil); st != http.StatusNotFound {
		t.Fatalf("confirm after expiry: %d", st)
	}
	if !has(f.slots(t, "anna", now, now.Add(48*time.Hour)), start) {
		t.Fatal("slot not free again")
	}
	if n := f.inboxCount(t, f.owner.ID); n != 0 {
		t.Fatal("owner told of an expired request")
	}
}

func TestOptOut(t *testing.T) {
	f := setup(t)
	f.createPage(t, f.ownerC, pageInput("anna"))
	slots := f.slots(t, "anna", time.Now(), time.Now().Add(48*time.Hour))
	f.book(t, "anna", bookBody(slots[0], "Grace.Hopper+x@googlemail.com"))
	tok := token(t, optoutLinkRe, f.out.last(t).text)
	if st := f.anon.Post("/api/public/booking/optout", map[string]string{"token": tok}, nil); st != http.StatusNoContent {
		t.Fatalf("opt-out: %d", st)
	}
	if n := f.count(t, `SELECT count(*) FROM booking_optout`); n != 1 {
		t.Fatal("opt-out not stored")
	}
	if n := f.count(t, `SELECT count(*) FROM booking_optout WHERE instr(mac, 'grace') > 0`); n != 0 {
		t.Fatal("address stored")
	}
	// Another spelling of the same mailbox: told so, nothing sent or held.
	sent := len(f.out.all())
	if st, _, e := f.book(t, "anna", bookBody(slots[2], "gracehopper@gmail.com")); st != http.StatusConflict || e.Error.Code != "opted_out" {
		t.Fatalf("opted-out address: %d %+v", st, e)
	}
	if len(f.out.all()) != sent || f.count(t, `SELECT count(*) FROM booking_bookings`) != 1 {
		t.Fatal("mail or hold for an opted-out address")
	}
	if st := f.anon.Post("/api/public/booking/optout", map[string]string{"token": "short"}, nil); st != http.StatusNotFound {
		t.Fatalf("bad token: %d", st)
	}
	// The same link allows booking mail again.
	if st := f.anon.Post("/api/public/booking/optin", map[string]string{"token": tok}, nil); st != http.StatusNoContent {
		t.Fatalf("opt-in: %d", st)
	}
	if st, h, e := f.book(t, "anna", bookBody(slots[2], "gracehopper@gmail.com")); st != http.StatusCreated || !h.Held {
		t.Fatalf("after opting in again: %d %+v", st, e)
	}
}

// Review N1: bouncing request mails pause the owner's booking requests
// (never the owner's own mail), and the owner and admins are told once.
func TestBouncingRequestsPauseThePages(t *testing.T) {
	f := setup(t)
	f.env.Admin("admin@uplance.test", pw)
	f.createPage(t, f.ownerC, pageInput("anna"))
	slots := f.slots(t, "anna", time.Now(), time.Now().Add(48*time.Hour))
	f.env.App.Store.SetSetting(f.ctx, booking.SettingBouncePause, "3")
	if err := f.env.App.Store.Write(f.ctx, func(tx *store.Tx) error {
		return tx.RecordRateEvents(f.ctx, submit.BookingBounceBucket(f.owner.ID), 3)
	}); err != nil {
		t.Fatal(err)
	}
	if err := booking.UpdatePauses(time.Now()); err != nil {
		t.Fatal(err)
	}
	var pub struct{ Open bool }
	if f.anon.Get("/api/public/booking/anna", &pub); pub.Open {
		t.Fatal("paused page still open")
	}
	if st, _, e := f.book(t, "anna", bookBody(slots[0], "grace@example.org")); st != http.StatusConflict || e.Error.Code != "closed" {
		t.Fatalf("book while paused: %d %+v", st, e)
	}
	var list struct{ BouncePaused bool }
	if f.ownerC.Get("/api/booking/pages", &list); !list.BouncePaused {
		t.Fatal("owner not shown the pause")
	}
	if n := f.inboxCount(t, f.owner.ID); n != 1 {
		t.Fatalf("pause notice = %d", n)
	}
	booking.UpdatePauses(time.Now())
	if n := f.inboxCount(t, f.owner.ID); n != 1 {
		t.Fatal("pause notice sent twice")
	}
	// A day later the bounces have aged out: open again.
	if err := booking.UpdatePauses(time.Now().Add(25 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if f.anon.Get("/api/public/booking/anna", &pub); !pub.Open {
		t.Fatal("pause did not end")
	}
}

// Review L4: renaming a page counts as a page change, so renames cannot
// squat slugs.
func TestRenamesCountAsPageChanges(t *testing.T) {
	f := setup(t)
	f.env.App.Store.SetSetting(f.ctx, booking.SettingPageChanges, "3")
	p := f.createPage(t, f.ownerC, pageInput("anna-1"))
	in := pageInput("anna-2")
	if st := f.ownerC.Put("/api/booking/pages/"+itoa(p.ID), in, nil); st != http.StatusOK {
		t.Fatalf("rename 1: %d", st)
	}
	in["slug"] = "anna-3"
	if st := f.ownerC.Put("/api/booking/pages/"+itoa(p.ID), in, nil); st != http.StatusOK {
		t.Fatalf("rename 2: %d", st)
	}
	in["slug"] = "anna-4"
	var e apptest.APIError
	if st := f.ownerC.Do(http.MethodPut, "/api/booking/pages/"+itoa(p.ID), in, nil, &e); st != http.StatusTooManyRequests || e.Error.Code != "page_changes" {
		t.Fatalf("third rename: %d %+v", st, e)
	}
	// Other edits are not limited.
	in["slug"], in["title"] = "anna-3", "Neu"
	if st := f.ownerC.Put("/api/booking/pages/"+itoa(p.ID), in, nil); st != http.StatusOK {
		t.Fatalf("edit without rename: %d", st)
	}
}

func TestOwnerCancelAndAdded(t *testing.T) {
	f := setup(t)
	f.createPage(t, f.ownerC, pageInput("anna"))
	slots := f.slots(t, "anna", time.Now(), time.Now().Add(48*time.Hour))
	f.bookAndConfirm(t, "anna", slots[0], "grace@example.org")
	var pending struct{ Items []bookingDTO }
	f.ownerC.Get("/api/booking/bookings?pending=1", &pending)
	if len(pending.Items) != 1 {
		t.Fatalf("pending = %d", len(pending.Items))
	}
	id := itoa(pending.Items[0].ID)
	for _, path := range []string{"/cancel", "/added"} {
		if st := f.otherC.Post("/api/booking/bookings/"+id+path, nil, nil); st != http.StatusNotFound {
			t.Fatalf("other %s: %d", path, st)
		}
	}
	if st := f.ownerC.Post("/api/booking/bookings/"+id+"/added", nil, nil); st != http.StatusNoContent {
		t.Fatalf("added: %d", st)
	}
	if f.ownerC.Get("/api/booking/bookings?pending=1", &pending); len(pending.Items) != 0 {
		t.Fatal("still pending")
	}
	if st := f.ownerC.Post("/api/booking/bookings/"+id+"/cancel", nil, nil); st != http.StatusNoContent {
		t.Fatalf("owner cancel: %d", st)
	}
	var e apptest.APIError
	if st := f.ownerC.Do(http.MethodPost, "/api/booking/bookings/"+id+"/cancel", nil, nil, &e); st != http.StatusConflict || e.Error.Code != "already_cancelled" {
		t.Fatalf("cancel twice: %d %+v", st, e)
	}
	if m := f.out.last(t); !strings.Contains(m.text, "vom Gastgeber abgesagt") {
		t.Fatalf("visitor cancel mail missing:\n%s", m.text)
	}
	var all struct{ Items []bookingDTO }
	if f.ownerC.Get("/api/booking/bookings", &all); len(all.Items) != 1 || all.Items[0].Status != "cancelled" || all.Items[0].CancelledBy != "owner" {
		t.Fatalf("after cancel = %+v", all.Items)
	}
	// Added, then cancelled: to be taken out of the calendar.
	if f.ownerC.Get("/api/booking/bookings?removable=1", &all); len(all.Items) != 1 {
		t.Fatalf("removable = %d", len(all.Items))
	}
	if st := f.otherC.Post("/api/booking/bookings/"+id+"/removed", nil, nil); st != http.StatusNotFound {
		t.Fatalf("other removed: %d", st)
	}
	if st := f.ownerC.Post("/api/booking/bookings/"+id+"/removed", nil, nil); st != http.StatusNoContent {
		t.Fatalf("removed: %d", st)
	}
	if f.ownerC.Get("/api/booking/bookings?removable=1", &all); len(all.Items) != 0 {
		t.Fatal("still removable")
	}
}

func TestDeletingAPageCancelsItsBookingsOnce(t *testing.T) {
	f := setup(t)
	p := f.createPage(t, f.ownerC, pageInput("anna"))
	slots := f.slots(t, "anna", time.Now(), time.Now().Add(48*time.Hour))
	f.bookAndConfirm(t, "anna", slots[0], "grace@example.org")
	f.bookAndConfirm(t, "anna", slots[1], "ada@example.org")
	f.book(t, "anna", bookBody(slots[2], "linus@example.org")) // held only
	var got pageDTO
	if f.ownerC.Get("/api/booking/pages/"+itoa(p.ID), &got); got.Upcoming != 2 {
		t.Fatalf("upcoming = %d", got.Upcoming)
	}
	before := len(f.out.all())
	if st := f.ownerC.Delete("/api/booking/pages/" + itoa(p.ID)); st != http.StatusNoContent {
		t.Fatalf("delete: %d", st)
	}
	if n := len(f.out.all()) - before; n != 2 {
		t.Fatalf("cancellation mails = %d, want one per confirmed booking", n)
	}
	if n := f.count(t, `SELECT count(*) FROM booking_bookings`); n != 0 {
		t.Fatalf("%d bookings left", n)
	}
}

func TestBookingLimits(t *testing.T) {
	f := setup(t)
	f.createPage(t, f.ownerC, pageInput("anna"))
	st := f.env.App.Store
	slots := f.slots(t, "anna", time.Now(), time.Now().Add(72*time.Hour))

	// Per recipient address, stored (+tags and case do not help).
	st.SetSetting(f.ctx, booking.SettingRcptPerDay, "1")
	if code, _, e := f.book(t, "anna", bookBody(slots[0], "grace@example.org")); code != http.StatusCreated {
		t.Fatalf("first: %d %+v", code, e)
	}
	if code, _, _ := f.book(t, "anna", bookBody(slots[1], "Grace+x@Example.org")); code != http.StatusTooManyRequests {
		t.Fatalf("same recipient: %d", code)
	}
	if n := f.count(t, `SELECT count(*) FROM booking_rcpt_events`); n != 1 {
		t.Fatalf("recipient events = %d", n)
	}
	// The page cap counts confirmed bookings only: the request above does not.
	st.SetSetting(f.ctx, booking.SettingPagePerDay, "1")
	f.bookAndConfirm(t, "anna", slots[2], "ada@example.org")
	if code, _, e := f.book(t, "anna", bookBody(slots[3], "linus@example.org")); code != http.StatusTooManyRequests || e.Error.Code != "page_busy" {
		t.Fatalf("page cap: %d %+v", code, e)
	}
	st.SetSetting(f.ctx, booking.SettingPagePerDay, "50")
	// Per client network: every attempt counts (4 so far).
	st.SetSetting(f.ctx, booking.SettingClientPerHour, "5")
	if code, _, e := f.book(t, "anna", bookBody(slots[4], "ken@example.org")); code != http.StatusCreated {
		t.Fatalf("fifth attempt: %d %+v", code, e)
	}
	if code, _, _ := f.book(t, "anna", bookBody(slots[5], "dennis@example.org")); code != http.StatusTooManyRequests {
		t.Fatalf("client limit: %d", code)
	}
}

func TestOwnerShareAndDailyCap(t *testing.T) {
	f := setup(t)
	f.createPage(t, f.ownerC, pageInput("anna"))
	slots := f.slots(t, "anna", time.Now(), time.Now().Add(72*time.Hour))
	f.env.App.Store.SetSetting(f.ctx, booking.SettingOwnerPerDay, "1")
	f.bookAndConfirm(t, "anna", slots[0], "grace@example.org")
	// The owner's daily cap survives deleting the page.
	booking.SetMaxPages(f.ctx, f.env.App.Store, f.owner.TierID, 2)
	f.createPage(t, f.ownerC, pageInput("anna-2"))
	if code, _, e := f.book(t, "anna-2", bookBody(slots[1], "ada@example.org")); code != http.StatusTooManyRequests || e.Error.Code != "page_busy" {
		t.Fatalf("owner cap: %d %+v", code, e)
	}
	f.env.App.Store.SetSetting(f.ctx, booking.SettingOwnerPerDay, "50")
	f.env.App.Store.SetSetting(f.ctx, booking.SettingOwnerPerHour, "2") // 2 requests so far
	if code, _, _ := f.book(t, "anna", bookBody(slots[2], "linus@example.org")); code != http.StatusTooManyRequests {
		t.Fatalf("owner share of the hourly limit: %d", code)
	}
}

func TestOwnerSendingLimitRefusesTheRequest(t *testing.T) {
	f := setup(t)
	f.createPage(t, f.ownerC, pageInput("anna"))
	slots := f.slots(t, "anna", time.Now(), time.Now().Add(48*time.Hour))
	f.out.fail = &submit.LimitError{Limit: "day", Max: 1}
	if code, _, e := f.book(t, "anna", bookBody(slots[0], "grace@example.org")); code != http.StatusServiceUnavailable || e.Error.Code != "booking_unavailable" {
		t.Fatalf("over the owner's limit: %d %+v", code, e)
	}
	f.out.fail = submit.ErrSenderRefused // suspended, flagged, inactive
	if code, _, _ := f.book(t, "anna", bookBody(slots[1], "ada@example.org")); code != http.StatusServiceUnavailable {
		t.Fatalf("refused sender: %d", code)
	}
	if n := f.count(t, `SELECT count(*) FROM booking_bookings`); n != 0 || f.inboxCount(t, f.owner.ID) != 0 {
		t.Fatalf("stored despite the refusal: %d", n)
	}
}

func TestSuspendedOwnerAndHoneypot(t *testing.T) {
	f := setup(t)
	f.createPage(t, f.ownerC, pageInput("anna"))
	slots := f.slots(t, "anna", time.Now(), time.Now().Add(48*time.Hour))
	body := bookBody(slots[0], "grace@example.org")
	body["website"] = "https://bot.example"
	if code, _, _ := f.book(t, "anna", body); code != http.StatusCreated {
		t.Fatalf("honeypot: %d", code)
	}
	if n := f.count(t, `SELECT count(*) FROM booking_bookings`); n != 0 || len(f.out.all()) != 0 {
		t.Fatal("honeypot booking stored or mailed")
	}
	cancelTok := f.bookAndConfirm(t, "anna", slots[1], "grace@example.org")
	sent := len(f.out.all())
	suspended := store.UserSuspended
	if err := f.env.App.Store.UpdateUser(f.ctx, f.owner.ID, store.UserUpdate{Status: &suspended}); err != nil {
		t.Fatal(err)
	}
	if st := f.anon.Get("/api/public/booking/anna", nil); st != http.StatusNotFound {
		t.Fatalf("suspended owner's page: %d", st)
	}
	if code, _, _ := f.book(t, "anna", bookBody(slots[2], "ada@example.org")); code != http.StatusNotFound {
		t.Fatalf("book at a suspended owner: %d", code)
	}
	// The visitor may still cancel, but no mail goes out on the owner's behalf.
	var in info
	if st := f.anon.Post("/api/public/booking/cancel", map[string]string{"token": cancelTok}, &in); st != http.StatusOK || in.Status != "cancelled" {
		t.Fatalf("cancel at a suspended owner: %d %+v", st, in)
	}
	if len(f.out.all()) != sent {
		t.Fatal("visitor mail on behalf of a suspended owner")
	}
}

func TestFreeBusyUpload(t *testing.T) {
	f := setup(t)
	in := pageInput("anna")
	p := f.createPage(t, f.ownerC, in)
	path := "/api/booking/pages/" + itoa(p.ID) + "/busy"
	now := time.Now()
	slots := f.slots(t, "anna", now, now.Add(48*time.Hour))
	busy := map[string]any{"from": now, "until": now.Add(14 * 24 * time.Hour),
		"intervals": []map[string]time.Time{{"start": slots[0].Add(-time.Minute), "end": slots[1].Add(time.Minute)}}}
	var e apptest.APIError
	if st := f.ownerC.Do(http.MethodPut, path, busy, nil, &e); st != http.StatusConflict || e.Error.Code != "freebusy_off" {
		t.Fatalf("upload while off: %d %+v", st, e)
	}
	in["freeBusy"] = true
	f.ownerC.Put("/api/booking/pages/"+itoa(p.ID), in, nil)
	var res struct{ Count int }
	if st := f.ownerC.Put(path, busy, &res); st != http.StatusOK || res.Count != 1 {
		t.Fatalf("upload: %d %+v", st, res)
	}
	got := f.slots(t, "anna", now, now.Add(48*time.Hour))
	if !got[0].Equal(slots[2]) || has(got, slots[0]) || has(got, slots[1]) {
		t.Fatalf("first free slot %s, want %s", got[0], slots[2])
	}
	for name, body := range map[string]map[string]any{
		"reverse":   {"from": now, "until": now.Add(time.Hour), "intervals": []map[string]time.Time{{"start": now.Add(time.Hour), "end": now}}},
		"too long":  {"from": now, "until": now.Add(500 * 24 * time.Hour), "intervals": []any{}},
		"no window": {"from": now, "until": now, "intervals": []any{}},
	} {
		if st := f.ownerC.Do(http.MethodPut, path, body, nil, nil); st != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d", name, st)
		}
	}
	in["freeBusy"] = false
	var pg pageDTO
	f.ownerC.Put("/api/booking/pages/"+itoa(p.ID), in, &pg)
	if n := f.count(t, `SELECT count(*) FROM booking_busy`); n != 0 || pg.BusyUpdatedAt != nil {
		t.Fatalf("busy rows after switching off: %d", n)
	}
	if got := f.slots(t, "anna", now, now.Add(48*time.Hour)); !got[0].Equal(slots[0]) {
		t.Fatal("slot not free again")
	}
}

func TestBookingsAcrossPagesConflict(t *testing.T) {
	f := setup(t)
	booking.SetMaxPages(f.ctx, f.env.App.Store, f.owner.TierID, 2)
	f.createPage(t, f.ownerC, pageInput("anna"))
	f.createPage(t, f.ownerC, pageInput("anna-lang"))
	slots := f.slots(t, "anna", time.Now(), time.Now().Add(48*time.Hour))
	f.book(t, "anna", bookBody(slots[0], "grace@example.org"))
	if has(f.slots(t, "anna-lang", time.Now(), time.Now().Add(48*time.Hour)), slots[0]) {
		t.Fatal("a held request on one page leaves the time free on the other")
	}
}

func TestCaptcha(t *testing.T) {
	f := setup(t, apptest.WithEnv("UPLANCEMAIL_ACCOUNTS_TURNSTILE_SECRET", "s"), apptest.WithEnv("UPLANCEMAIL_ACCOUNTS_TURNSTILE_SITEKEY", "site"))
	f.createPage(t, f.ownerC, pageInput("anna"))
	var pub struct {
		CaptchaSiteKey string
		Open           bool
	}
	if f.anon.Get("/api/public/booking/anna", &pub); pub.CaptchaSiteKey != "site" || !pub.Open {
		t.Fatalf("public = %+v", pub)
	}
	slots := f.slots(t, "anna", time.Now(), time.Now().Add(48*time.Hour))
	body := bookBody(slots[0], "grace@example.org")
	if code, _, e := f.book(t, "anna", body); code != http.StatusBadRequest || e.Error.Code != "captcha_required" {
		t.Fatalf("no token: %d %+v", code, e)
	}
	body["captchaToken"] = "fail"
	if code, _, e := f.book(t, "anna", body); code != http.StatusBadRequest || e.Error.Code != "captcha_failed" {
		t.Fatalf("failed token: %d %+v", code, e)
	}
	body["captchaToken"] = "ok"
	if code, _, e := f.book(t, "anna", body); code != http.StatusCreated {
		t.Fatalf("good token: %d %+v", code, e)
	}
}

func TestReminderAndRetention(t *testing.T) {
	f := setup(t)
	f.createPage(t, f.ownerC, pageInput("anna"))
	now := time.Now()
	start := f.slots(t, "anna", now.Add(3*24*time.Hour), now.Add(4*24*time.Hour))[0]
	f.bookAndConfirm(t, "anna", start, "grace@example.org")
	sent := len(f.out.all())
	if err := booking.Remind(start.Add(-25 * time.Hour)); err != nil || len(f.out.all()) != sent {
		t.Fatalf("early reminder: %v", err)
	}
	if err := booking.Remind(start.Add(-23 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	m := f.out.last(t)
	if len(f.out.all()) != sent+1 || !strings.Contains(m.text, "erinnern") || cancelLinkRe.MatchString(m.text) || !optoutLinkRe.MatchString(m.text) {
		t.Fatalf("reminder:\n%s", m.text)
	}
	booking.Remind(start.Add(-22 * time.Hour))
	if len(f.out.all()) != sent+1 {
		t.Fatal("second reminder")
	}
	if a, _, err := booking.Purge(start); err != nil || a != 0 {
		t.Fatalf("purged too early: %d %v", a, err)
	}
	if a, b, err := booking.Purge(start.Add(31 * time.Minute)); err != nil || a != 1 || b != 0 {
		t.Fatalf("purge at the end: %d %d %v", a, b, err)
	}
	if n := f.count(t, `SELECT count(*) FROM booking_bookings WHERE email IS NOT NULL OR tz IS NOT NULL`); n != 0 {
		t.Fatal("address kept")
	}
	if _, b, err := booking.Purge(start.Add(91 * 24 * time.Hour)); err != nil || b != 1 {
		t.Fatalf("row retention: %d %v", b, err)
	}
}
