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

// fakeOutbound records queued mail; fail makes SubmitTx refuse.
type fakeOutbound struct {
	mu   sync.Mutex
	msgs []sent
	fail error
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

func (f *fakeOutbound) all() []sent {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sent(nil), f.msgs...)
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
	env        *apptest.Env
	out        *fakeOutbound
	owner      *store.User
	anon       *apptest.Client
	ownerC     *apptest.Client
	otherC     *apptest.Client
	otherUser  *store.User
	ctx        context.Context
	pageCursor int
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

type booked struct {
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	Title    string    `json:"title"`
	Location string    `json:"location"`
	Mailed   bool      `json:"mailed"`
}

func bookBody(start time.Time, email string) map[string]any {
	return map[string]any{"start": start, "name": "Grace Hopper", "email": email, "note": "Please call me Grace. Visit https://spam.example",
		"timeZone": "Europe/Berlin", "lang": "de", "captchaToken": "", "website": ""}
}

func (f *fixture) book(t *testing.T, slug string, body map[string]any) (int, booked, apptest.APIError) {
	t.Helper()
	var b booked
	var e apptest.APIError
	st := f.anon.Do(http.MethodPost, "/api/public/booking/"+slug+"/book", body, &b, &e)
	return st, b, e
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

var cancelLinkRe = regexp.MustCompile(`/book/cancel#([A-Za-z0-9_-]+)`)

func TestPagesCRUDAndAuthz(t *testing.T) {
	f := setup(t)
	// Signed out: no owner API.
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
	// Another account sees nothing of it and cannot change it.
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
	// Validation, reserved and taken slugs.
	var e apptest.APIError
	bad := pageInput("admin")
	bad["durationMin"] = 20
	if st := f.otherC.Do(http.MethodPost, "/api/booking/pages", bad, nil, &e); st != http.StatusUnprocessableEntity ||
		e.Error.Fields["slug"] != "reserved" || e.Error.Fields["durationMin"] != "invalid" {
		t.Fatalf("invalid page: %d %+v", st, e)
	}
	if st := f.otherC.Do(http.MethodPost, "/api/booking/pages", pageInput("anna-beratung"), nil, &e); st != http.StatusConflict || e.Error.Code != "slug_taken" {
		t.Fatalf("taken slug: %d %+v", st, e)
	}
	// Edit, pause.
	in := pageInput("anna-beratung")
	in["title"], in["paused"] = "Neu", true
	var got pageDTO
	if st := f.ownerC.Put(id, in, &got); st != http.StatusOK || got.Title != "Neu" || !got.Paused {
		t.Fatalf("update: %d %+v", st, got)
	}
	var pub struct {
		Title       string
		Open        bool
		HasLocation bool
		Location    string
	}
	if st := f.anon.Get("/api/public/booking/anna-beratung", &pub); st != http.StatusOK || pub.Open || pub.Title != "Neu" || !pub.HasLocation || pub.Location != "" {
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
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestPageLimitPerTier(t *testing.T) {
	f := setup(t)
	f.createPage(t, f.ownerC, pageInput("first"))
	var e apptest.APIError
	if st := f.ownerC.Do(http.MethodPost, "/api/booking/pages", pageInput("second"), nil, &e); st != http.StatusConflict || e.Error.Code != "page_limit" {
		t.Fatalf("second page on free: %d %+v", st, e)
	}
	// The tier's own limit (as /admin/tiers sets it).
	if err := booking.SetMaxPages(f.ctx, f.env.App.Store, f.owner.TierID, 2); err != nil {
		t.Fatal(err)
	}
	f.createPage(t, f.ownerC, pageInput("second"))
	if err := booking.SetMaxPages(f.ctx, f.env.App.Store, f.owner.TierID, -1); err != nil {
		t.Fatal(err)
	}
	f.createPage(t, f.ownerC, pageInput("third"))
	// A downgrade: the newest pages take no bookings.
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
	// The seeded paid tiers.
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

func TestBookAndCancelByVisitor(t *testing.T) {
	f := setup(t)
	p := f.createPage(t, f.ownerC, pageInput("anna"))
	now := time.Now()
	slots := f.slots(t, "anna", now, now.Add(72*time.Hour))
	if len(slots) < 100 {
		t.Fatalf("slots = %d", len(slots))
	}
	start := slots[3]
	st, b, e := f.book(t, "anna", bookBody(start, "grace@example.org"))
	if st != http.StatusCreated || !b.Start.Equal(start) || b.End.Sub(b.Start) != 30*time.Minute || b.Location != "https://video.example/room" || !b.Mailed {
		t.Fatalf("book: %d %+v %+v", st, b, e)
	}
	// The slot is gone, also for a second visitor.
	for _, s := range f.slots(t, "anna", now, now.Add(72*time.Hour)) {
		if s.Equal(start) {
			t.Fatal("booked slot still offered")
		}
	}
	if st, _, e := f.book(t, "anna", bookBody(start, "ada@example.org")); st != http.StatusConflict || e.Error.Code != "slot_taken" {
		t.Fatalf("double booking: %d %+v", st, e)
	}
	// Not a slot at all.
	if st, _, e := f.book(t, "anna", bookBody(start.Add(7*time.Minute), "ada@example.org")); st != http.StatusConflict || e.Error.Code != "slot_taken" {
		t.Fatalf("odd start: %d %+v", st, e)
	}

	// The confirmation: system sender, charged to the owner, null sender,
	// nothing the visitor typed.
	msgs := f.out.all()
	if len(msgs) != 1 {
		t.Fatalf("mails = %d", len(msgs))
	}
	m := msgs[0]
	if m.sub.Kind != submit.KindSystem || m.sub.UserID != f.owner.ID || m.sub.MailFrom != "" || len(m.sub.Rcpts) != 1 || m.sub.Rcpts[0] != "grace@example.org" {
		t.Fatalf("submission = %+v", m.sub)
	}
	if !strings.Contains(m.raw, "From: Uplance Mail <noreply@uplance.test>") || !strings.Contains(m.raw, "text/calendar") {
		t.Fatalf("headers:\n%s", m.raw[:400])
	}
	for _, bad := range []string{"Grace", "spam.example"} {
		if strings.Contains(m.raw, bad) {
			t.Fatalf("visitor text %q in the confirmation", bad)
		}
	}
	if !strings.Contains(m.text, "Erstgespräch") || !strings.Contains(m.text, "https://video.example/room") || !strings.Contains(m.text, "Uhr (Europe/Berlin)") {
		t.Fatalf("text:\n%s", m.text)
	}
	tok := cancelLinkRe.FindStringSubmatch(m.text)
	if tok == nil {
		t.Fatalf("no cancel link:\n%s", m.text)
	}

	// The owner's notice is sealed in their inbox.
	if n := f.inboxCount(t, f.owner.ID); n != 1 {
		t.Fatalf("owner inbox = %d", n)
	}
	var sealed bool
	f.env.App.Store.Reader().QueryRowContext(f.ctx, `SELECT bl.sealed FROM messages m JOIN blobs bl ON bl.id = m.blob_id WHERE m.user_id = ?`, f.owner.ID).Scan(&sealed)
	if !sealed {
		t.Fatal("owner notice not sealed")
	}

	// Stored: the details sealed to the owner's key, the address readable
	// until the slot is over.
	var list struct{ Items []bookingDTO }
	f.ownerC.Get("/api/booking/bookings", &list)
	if len(list.Items) != 1 || list.Items[0].PageID != p.ID || list.Items[0].Status != "confirmed" {
		t.Fatalf("bookings = %+v", list.Items)
	}
	un, err := f.env.App.Keys.UnlockPassword(f.ctx, f.owner.ID, pw)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := f.env.App.Keys.Keyring(f.ctx, f.owner.ID, un)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := kr.Open(bytes.NewReader(list.Items[0].Details), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	var d booking.Details
	if json.Unmarshal(plain, &d); d.Name != "Grace Hopper" || d.Email != "grace@example.org" || !strings.Contains(d.Note, "Grace") {
		t.Fatalf("details = %+v", d)
	}
	var email *string
	var details []byte
	f.env.App.Store.Reader().QueryRowContext(f.ctx, `SELECT email, details FROM booking_bookings`).Scan(&email, &details)
	if email == nil || *email != "grace@example.org" || bytes.Contains(details, []byte("Grace")) {
		t.Fatalf("stored email %v", email)
	}
	if f.otherC.Get("/api/booking/bookings", &list); len(list.Items) != 0 {
		t.Fatal("other account sees the booking")
	}

	// The cancel link.
	var info struct {
		Title       string
		Status      string
		Cancellable bool
	}
	if st := f.anon.Post("/api/public/booking/cancel/info", map[string]string{"token": tok[1]}, &info); st != http.StatusOK || !info.Cancellable || info.Status != "confirmed" {
		t.Fatalf("info: %d %+v", st, info)
	}
	if st := f.anon.Post("/api/public/booking/cancel/info", map[string]string{"token": "nope"}, nil); st != http.StatusNotFound {
		t.Fatalf("bad token: %d", st)
	}
	if st := f.anon.Post("/api/public/booking/cancel", map[string]string{"token": tok[1]}, &info); st != http.StatusOK || info.Status != "cancelled" {
		t.Fatalf("cancel: %d %+v", st, info)
	}
	// Again: the same answer, nothing more sent.
	if st := f.anon.Post("/api/public/booking/cancel", map[string]string{"token": tok[1]}, &info); st != http.StatusOK || info.Cancellable {
		t.Fatalf("cancel again: %d %+v", st, info)
	}
	msgs = f.out.all()
	if len(msgs) != 2 || !strings.Contains(msgs[1].text, "abgesagt") || !strings.Contains(msgs[1].raw, "method=CANCEL") {
		t.Fatalf("cancel mails = %d", len(msgs))
	}
	if n := f.inboxCount(t, f.owner.ID); n != 2 {
		t.Fatalf("owner inbox after cancel = %d", n)
	}
	email = nil
	f.env.App.Store.Reader().QueryRowContext(f.ctx, `SELECT email FROM booking_bookings`).Scan(&email)
	if email != nil {
		t.Fatal("address kept after the cancellation")
	}
	// The slot is free again.
	if st, _, e := f.book(t, "anna", bookBody(start, "ada@example.org")); st != http.StatusCreated {
		t.Fatalf("rebook: %d %+v", st, e)
	}
}

func TestOwnerCancelAndAdded(t *testing.T) {
	f := setup(t)
	f.createPage(t, f.ownerC, pageInput("anna"))
	now := time.Now()
	slots := f.slots(t, "anna", now, now.Add(48*time.Hour))
	if st, _, e := f.book(t, "anna", bookBody(slots[0], "grace@example.org")); st != http.StatusCreated {
		t.Fatalf("book: %d %+v", st, e)
	}
	var pending struct{ Items []bookingDTO }
	f.ownerC.Get("/api/booking/bookings?pending=1", &pending)
	if len(pending.Items) != 1 {
		t.Fatalf("pending = %d", len(pending.Items))
	}
	id := itoa(pending.Items[0].ID)
	// Not someone else's.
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
	msgs := f.out.all()
	if len(msgs) != 2 || !strings.Contains(msgs[1].text, "vom Gastgeber abgesagt") {
		t.Fatalf("visitor cancel mail missing (%d)", len(msgs))
	}
	var all struct{ Items []bookingDTO }
	if f.ownerC.Get("/api/booking/bookings", &all); len(all.Items) != 1 || all.Items[0].Status != "cancelled" || all.Items[0].CancelledBy != "owner" {
		t.Fatalf("after cancel = %+v", all.Items)
	}
}

func TestDeletingAPageCancelsItsBookings(t *testing.T) {
	f := setup(t)
	p := f.createPage(t, f.ownerC, pageInput("anna"))
	slots := f.slots(t, "anna", time.Now(), time.Now().Add(48*time.Hour))
	f.book(t, "anna", bookBody(slots[0], "grace@example.org"))
	f.book(t, "anna", bookBody(slots[1], "ada@example.org"))
	var got pageDTO
	if f.ownerC.Get("/api/booking/pages/"+itoa(p.ID), &got); got.Upcoming != 2 {
		t.Fatalf("upcoming = %d", got.Upcoming)
	}
	if st := f.ownerC.Delete("/api/booking/pages/" + itoa(p.ID)); st != http.StatusNoContent {
		t.Fatalf("delete: %d", st)
	}
	if n := len(f.out.all()); n != 4 {
		t.Fatalf("mails = %d, want 2 confirmations and 2 cancellations", n)
	}
	var n int
	f.env.App.Store.Reader().QueryRowContext(f.ctx, `SELECT count(*) FROM booking_bookings`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d bookings left", n)
	}
}

func TestBookingLimits(t *testing.T) {
	f := setup(t)
	f.createPage(t, f.ownerC, pageInput("anna"))
	st := f.env.App.Store
	slots := f.slots(t, "anna", time.Now(), time.Now().Add(72*time.Hour))

	// Per recipient address (+tags and case do not help).
	st.SetSetting(f.ctx, booking.SettingRcptPerDay, "1")
	if code, _, e := f.book(t, "anna", bookBody(slots[0], "grace@example.org")); code != http.StatusCreated {
		t.Fatalf("first: %d %+v", code, e)
	}
	if code, _, _ := f.book(t, "anna", bookBody(slots[1], "Grace+x@Example.org")); code != http.StatusTooManyRequests {
		t.Fatalf("same recipient: %d", code)
	}
	// Per page and day (stored bookings).
	st.SetSetting(f.ctx, booking.SettingPagePerDay, "1")
	if code, _, _ := f.book(t, "anna", bookBody(slots[2], "ada@example.org")); code != http.StatusTooManyRequests {
		t.Fatalf("page cap: %d", code)
	}
	st.SetSetting(f.ctx, booking.SettingPagePerDay, "50")
	// Per client network: every attempt counts (3 so far).
	st.SetSetting(f.ctx, booking.SettingClientPerHour, "4")
	if code, _, e := f.book(t, "anna", bookBody(slots[3], "linus@example.org")); code != http.StatusCreated {
		t.Fatalf("fourth attempt: %d %+v", code, e)
	}
	if code, _, _ := f.book(t, "anna", bookBody(slots[4], "ken@example.org")); code != http.StatusTooManyRequests {
		t.Fatalf("client limit: %d", code)
	}
}

func TestOwnerSendingLimitRefusesTheBooking(t *testing.T) {
	f := setup(t)
	f.createPage(t, f.ownerC, pageInput("anna"))
	slots := f.slots(t, "anna", time.Now(), time.Now().Add(48*time.Hour))
	f.out.fail = &submit.LimitError{Limit: "day", Max: 1}
	if code, _, e := f.book(t, "anna", bookBody(slots[0], "grace@example.org")); code != http.StatusServiceUnavailable || e.Error.Code != "booking_unavailable" {
		t.Fatalf("over the owner's limit: %d %+v", code, e)
	}
	var n int
	f.env.App.Store.Reader().QueryRowContext(f.ctx, `SELECT count(*) FROM booking_bookings`).Scan(&n)
	if n != 0 || f.inboxCount(t, f.owner.ID) != 0 {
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
	var n int
	f.env.App.Store.Reader().QueryRowContext(f.ctx, `SELECT count(*) FROM booking_bookings`).Scan(&n)
	if n != 0 || len(f.out.all()) != 0 {
		t.Fatal("honeypot booking stored or mailed")
	}
	suspended := store.UserSuspended
	if err := f.env.App.Store.UpdateUser(f.ctx, f.owner.ID, store.UserUpdate{Status: &suspended}); err != nil {
		t.Fatal(err)
	}
	if st := f.anon.Get("/api/public/booking/anna", nil); st != http.StatusNotFound {
		t.Fatalf("suspended owner's page: %d", st)
	}
	if code, _, _ := f.book(t, "anna", bookBody(slots[0], "grace@example.org")); code != http.StatusNotFound {
		t.Fatalf("book at a suspended owner: %d", code)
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
	if !got[0].Equal(slots[2]) {
		t.Fatalf("first free slot %s, want %s", got[0], slots[2])
	}
	for _, s := range got {
		if s.Equal(slots[0]) || s.Equal(slots[1]) {
			t.Fatalf("busy slot %s offered", s)
		}
	}
	// Bad input.
	for name, body := range map[string]map[string]any{
		"reverse":   {"from": now, "until": now.Add(time.Hour), "intervals": []map[string]time.Time{{"start": now.Add(time.Hour), "end": now}}},
		"too long":  {"from": now, "until": now.Add(500 * 24 * time.Hour), "intervals": []any{}},
		"no window": {"from": now, "until": now, "intervals": []any{}},
	} {
		if st := f.ownerC.Do(http.MethodPut, path, body, nil, nil); st != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d", name, st)
		}
	}
	// Switching free/busy off forgets the times.
	in["freeBusy"] = false
	var pg pageDTO
	f.ownerC.Put("/api/booking/pages/"+itoa(p.ID), in, &pg)
	var n int
	f.env.App.Store.Reader().QueryRowContext(f.ctx, `SELECT count(*) FROM booking_busy`).Scan(&n)
	if n != 0 || pg.BusyUpdatedAt != nil {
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
	if code, _, _ := f.book(t, "anna", bookBody(slots[0], "grace@example.org")); code != http.StatusCreated {
		t.Fatal("book")
	}
	for _, s := range f.slots(t, "anna-lang", time.Now(), time.Now().Add(48*time.Hour)) {
		if s.Equal(slots[0]) {
			t.Fatal("a booking on one page leaves the time free on the other")
		}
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
	slots := f.slots(t, "anna", now.Add(3*24*time.Hour), now.Add(4*24*time.Hour))
	start := slots[0]
	if code, _, e := f.book(t, "anna", bookBody(start, "grace@example.org")); code != http.StatusCreated {
		t.Fatalf("book: %d %+v", code, e)
	}
	// Not yet due.
	if err := booking.Remind(start.Add(-25 * time.Hour)); err != nil || len(f.out.all()) != 1 {
		t.Fatalf("early reminder: %v %d", err, len(f.out.all()))
	}
	if err := booking.Remind(start.Add(-23 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	msgs := f.out.all()
	if len(msgs) != 2 || !strings.Contains(msgs[1].text, "erinnern") || cancelLinkRe.MatchString(msgs[1].text) {
		t.Fatalf("reminder: %d", len(msgs))
	}
	// Once only.
	booking.Remind(start.Add(-22 * time.Hour))
	if len(f.out.all()) != 2 {
		t.Fatal("second reminder")
	}
	// The address goes when the slot is over; the row 90 days later.
	if a, _, err := booking.Purge(start); err != nil || a != 0 {
		t.Fatalf("purged too early: %d %v", a, err)
	}
	if a, b, err := booking.Purge(start.Add(31 * time.Minute)); err != nil || a != 1 || b != 0 {
		t.Fatalf("purge at the end: %d %d %v", a, b, err)
	}
	var email *string
	f.env.App.Store.Reader().QueryRowContext(f.ctx, `SELECT email FROM booking_bookings`).Scan(&email)
	if email != nil {
		t.Fatal("address kept")
	}
	if _, b, err := booking.Purge(start.Add(91 * 24 * time.Hour)); err != nil || b != 1 {
		t.Fatalf("row retention: %d %v", b, err)
	}
}
