package dav_test

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"uplancemail/internal/apptest"
)

type importResult struct {
	Imported int `json:"imported"`
	Updated  int `json:"updated"`
	Skipped  int `json:"skipped"`
	Errors   []struct {
		UID    string `json:"uid"`
		Title  string `json:"title"`
		Code   string `json:"code"`
		Reason string `json:"reason"`
	} `json:"errors"`
}

func (r importResult) codes() string {
	var c []string
	for _, e := range r.Errors {
		c = append(c, e.Code)
	}
	return strings.Join(c, ",")
}

// download GETs path with the client's session and returns the body.
func download(t *testing.T, env *apptest.Env, c *apptest.Client, path string) (int, string, http.Header) {
	t.Helper()
	resp, err := c.HTTP.Get(env.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

// occKeys lists what a calendar shows in a range, without ids.
func occKeys(t *testing.T, c *apptest.Client, calID int64) []string {
	t.Helper()
	var occs occList
	if code := c.Get("/api/calendar/events?start=2026-10-01&end=2027-01-01&tz=Europe/Berlin&calendarId="+itoa(calID), &occs); code != 200 {
		t.Fatalf("events: %d", code)
	}
	var out []string
	for _, o := range occs.Items {
		out = append(out, strings.Join([]string{o.Start, o.End, o.Title, o.RecurrenceID, strconv.FormatBool(o.AllDay),
			strconv.FormatBool(o.Recurring), strconv.FormatBool(o.Override), o.RRule, strconv.Itoa(len(o.Reminders))}, "|"))
	}
	return out
}

func TestCalendarICSRoundTrip(t *testing.T) {
	env := start(t)
	c := env.Login("ann@dav.test", pw)
	ann, _ := env.App.Store.UserByEmail(context.Background(), "ann@dav.test")
	home := "/dav/calendars/" + itoa(ann.ID) + "/"
	var cals struct {
		Items []struct {
			ID int64 `json:"id"`
		} `json:"items"`
	}
	c.Get("/api/calendar/calendars", &cals)
	def := cals.Items[0].ID

	// A weekly series with one changed and one deleted occurrence, an
	// all-day event and one with notes that need escaping.
	var series struct {
		ID int64 `json:"id"`
	}
	if code := c.Post("/api/calendar/events", map[string]any{"calendarId": def, "title": "Jour fixe", "start": "2026-10-15T10:00", "end": "2026-10-15T11:00",
		"tz": "Europe/Berlin", "rrule": "FREQ=WEEKLY;COUNT=8", "reminders": []int{15}}, &series); code != 201 {
		t.Fatalf("create series: %d", code)
	}
	var occs occList
	c.Get("/api/calendar/events?start=2026-10-01&end=2026-11-10&tz=Europe/Berlin", &occs)
	if code := c.Put("/api/calendar/events/"+itoa(series.ID), map[string]any{"title": "Verschoben", "start": "2026-10-29T14:00", "end": "2026-10-29T15:00",
		"tz": "Europe/Berlin", "scope": "this", "recurrenceId": occs.Items[2].RecurrenceID}, nil); code != 200 {
		t.Fatalf("edit this: %d", code)
	}
	if code := c.Delete("/api/calendar/events/" + itoa(series.ID) + "?scope=this&recurrenceId=" + occs.Items[1].RecurrenceID); code != 204 {
		t.Fatalf("delete this: %d", code)
	}
	c.Post("/api/calendar/events", map[string]any{"calendarId": def, "title": "Urlaub", "allDay": true, "start": "2026-12-21", "end": "2026-12-24", "tz": "Europe/Berlin"}, nil)
	c.Post("/api/calendar/events", map[string]any{"calendarId": def, "title": "Notes; with, commas", "start": "2026-11-12T09:00", "end": "2026-11-12T09:30",
		"tz": "Europe/Berlin", "notes": "line 1\nline 2; a, b \\ c", "location": "Raum 1"}, nil)
	before := occKeys(t, c, def)
	if len(before) != 9 {
		t.Fatalf("before: %v", before)
	}

	// Export: one VCALENDAR, the zone once, the exceptions kept.
	code, ics, hdr := download(t, env, c, "/api/calendar/calendars/"+itoa(def)+"/export")
	if code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/calendar") || !strings.Contains(hdr.Get("Content-Disposition"), ".ics") {
		t.Fatalf("export: %d %v", code, hdr)
	}
	if strings.Count(ics, "BEGIN:VCALENDAR") != 1 || strings.Count(ics, "END:VCALENDAR") != 1 || strings.Count(ics, "BEGIN:VTIMEZONE") != 1 ||
		strings.Count(ics, "BEGIN:VEVENT") != 4 || !strings.Contains(ics, "RECURRENCE-ID;TZID=Europe/Berlin:20261029T100000") ||
		!strings.Contains(ics, "EXDATE;TZID=Europe/Berlin:20261022T100000") || !strings.HasSuffix(ics, "END:VCALENDAR\r\n") {
		t.Fatalf("exported file:\n%s", ics)
	}
	// GET on the CalDAV collection answers with the same file.
	if code, dav, _ := raw(t, env, "GET", home+"calendar/", "ann@dav.test", pw, ""); code != 200 || dav != ics {
		t.Fatalf("DAV GET collection: %d\n%s", code, dav)
	}
	// One event: the series with its exceptions.
	code, one, _ := download(t, env, c, "/api/calendar/events/"+itoa(series.ID)+"/export")
	if code != 200 || strings.Count(one, "BEGIN:VEVENT") != 2 || !strings.Contains(one, "EXDATE") || !strings.Contains(one, "BEGIN:VTIMEZONE") {
		t.Fatalf("event export: %d\n%s", code, one)
	}
	if code, _, _ := download(t, env, env.Login("bob@dav.test", pw), "/api/calendar/events/"+itoa(series.ID)+"/export"); code != 404 {
		t.Fatalf("bob exports ann's event: %d", code)
	}

	// Import into a new calendar: the same events.
	var cp struct {
		ID int64 `json:"id"`
	}
	c.Post("/api/calendar/calendars", map[string]any{"displayName": "Copy"}, &cp)
	var res importResult
	if code := c.Post("/api/calendar/import", map[string]any{"calendarId": cp.ID, "data": ics}, &res); code != 200 ||
		res.Imported != 3 || res.Updated != 0 || res.Skipped != 0 || len(res.Errors) != 0 {
		t.Fatalf("import: %d %+v", code, res)
	}
	if after := occKeys(t, c, cp.ID); strings.Join(after, "\n") != strings.Join(before, "\n") {
		t.Fatalf("round trip differs:\n%s\n---\n%s", strings.Join(before, "\n"), strings.Join(after, "\n"))
	}
	var notes struct {
		Items []struct {
			Title    string `json:"title"`
			Notes    string `json:"notes"`
			Location string `json:"location"`
		} `json:"items"`
	}
	c.Get("/api/calendar/events?start=2026-11-12&end=2026-11-13&tz=Europe/Berlin&calendarId="+itoa(cp.ID), &notes)
	if len(notes.Items) != 2 || notes.Items[0].Title != "Notes; with, commas" || notes.Items[0].Notes != "line 1\nline 2; a, b \\ c" ||
		notes.Items[0].Location != "Raum 1" {
		t.Fatalf("escaped event: %+v", notes)
	}
	// Again: every UID is there already, so the events are updated.
	res = importResult{}
	if code := c.Post("/api/calendar/import", map[string]any{"calendarId": cp.ID, "data": ics}, &res); code != 200 || res.Imported != 0 || res.Updated != 3 {
		t.Fatalf("re-import: %d %+v", code, res)
	}
	if after := occKeys(t, c, cp.ID); len(after) != len(before) {
		t.Fatalf("re-import duplicated: %v", after)
	}
}

func TestCalendarImportLimits(t *testing.T) {
	env := start(t)
	c := env.Login("ann@dav.test", pw)
	post := func(data string, out *importResult, e *apptest.APIError) int {
		return c.Do(http.MethodPost, "/api/calendar/import", map[string]any{"data": data}, out, e)
	}
	var e apptest.APIError
	for _, bad := range []string{"", "not a calendar", "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n", "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:x\r\nEND:VCARD\r\n"} {
		e = apptest.APIError{}
		if code := post(bad, nil, &e); code != 400 || e.Error.Code != "invalid_ical" {
			t.Fatalf("malformed %q: %d %+v", bad, code, e)
		}
	}
	e = apptest.APIError{}
	if code := post(strings.Repeat("x", 10<<20+1), nil, &e); code != 413 || e.Error.Code != "too_large" {
		t.Fatalf("too large: %d %+v", code, e)
	}
	var many strings.Builder
	many.WriteString("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\n")
	for i := 0; i <= 5000; i++ {
		many.WriteString("BEGIN:VEVENT\r\nUID:e" + strconv.Itoa(i) + "\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261201T100000Z\r\nEND:VEVENT\r\n")
	}
	many.WriteString("END:VCALENDAR\r\n")
	e = apptest.APIError{}
	if code := post(many.String(), nil, &e); code != 413 || e.Error.Code != "too_many_events" {
		t.Fatalf("too many: %d %+v", code, e)
	}
	var none occList
	c.Get("/api/calendar/events?start=2026-12-01&end=2026-12-02", &none)
	if len(none.Items) != 0 {
		t.Fatalf("a refused file left events: %d", len(none.Items))
	}

	ev := func(uid, extra string) string {
		return "BEGIN:VEVENT\r\nUID:" + uid + "\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261201T100000Z\r\nDURATION:PT1H\r\n" + extra + "END:VEVENT\r\n"
	}
	file := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nMETHOD:PUBLISH\r\n" +
		ev("ok", "SUMMARY:Fine\r\n") +
		ev("long", "SUMMARY:"+strings.Repeat("a", 501)+"\r\n") +
		ev("loc", "LOCATION:"+strings.Repeat("b", 1001)+"\r\n") +
		ev("rule", "RRULE:FREQ=SOMETIMES\r\n") +
		"BEGIN:VEVENT\r\nUID:nostart\r\nDTSTAMP:20261101T000000Z\r\nSUMMARY:x\r\nEND:VEVENT\r\n" +
		ev("big", "X-BIG:"+strings.Repeat("c", 2<<20)+"\r\n") +
		"BEGIN:VEVENT\r\nDTSTAMP:20261101T000000Z\r\nRECURRENCE-ID:20261201T100000Z\r\nDTSTART:20261201T100000Z\r\nEND:VEVENT\r\n" +
		"BEGIN:VEVENT\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261202T100000Z\r\nSUMMARY:No UID\r\nEND:VEVENT\r\n" +
		"BEGIN:VJOURNAL\r\nUID:journal\r\nDTSTAMP:20261101T000000Z\r\nEND:VJOURNAL\r\n" +
		"END:VCALENDAR\r\nBEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:broken\r\n"
	var res importResult
	if code := post(file, &res, nil); code != 200 {
		t.Fatalf("mixed file: %d", code)
	}
	// "ok" and the event without a UID (it gets one) are imported; METHOD is
	// dropped (a CalDAV object has none).
	if res.Imported != 2 || res.Updated != 0 || res.Skipped != 8 ||
		res.codes() != "no_uid,unreadable,too_long_title,too_long_location,invalid_rrule,invalid_time,too_large,unsupported_component" {
		t.Fatalf("mixed file: %+v (%s)", res, res.codes())
	}
	if res.Errors[2].UID != "long" || res.Errors[2].Reason == "" {
		t.Fatalf("error detail: %+v", res.Errors[2])
	}
	var got occList
	c.Get("/api/calendar/events?start=2026-12-01&end=2026-12-03&tz=UTC", &got)
	if len(got.Items) != 2 || got.Items[0].Title != "Fine" || got.Items[1].Title != "No UID" {
		t.Fatalf("imported: %+v", got)
	}
	// Someone else's calendar is not a target.
	var cals struct {
		Items []struct {
			ID int64 `json:"id"`
		} `json:"items"`
	}
	c.Get("/api/calendar/calendars", &cals)
	b := env.Login("bob@dav.test", pw)
	if code := b.Post("/api/calendar/import", map[string]any{"calendarId": cals.Items[0].ID, "data": file}, nil); code != 404 {
		t.Fatalf("bob imports into ann's calendar: %d", code)
	}
}

func TestMoveOneOccurrenceRefused(t *testing.T) {
	env := start(t)
	c := env.Login("ann@dav.test", pw)
	var cals struct {
		Items []struct {
			ID int64 `json:"id"`
		} `json:"items"`
	}
	c.Get("/api/calendar/calendars", &cals)
	var work struct {
		ID int64 `json:"id"`
	}
	c.Post("/api/calendar/calendars", map[string]any{"displayName": "Work"}, &work)
	var made struct {
		ID int64 `json:"id"`
	}
	c.Post("/api/calendar/events", map[string]any{"calendarId": cals.Items[0].ID, "title": "Daily", "start": "2026-12-01T09:00", "end": "2026-12-01T09:30",
		"tz": "UTC", "rrule": "FREQ=DAILY"}, &made)
	var e apptest.APIError
	in := map[string]any{"calendarId": work.ID, "title": "Daily", "start": "2026-12-02T09:00", "end": "2026-12-02T09:30", "tz": "UTC",
		"scope": "this", "recurrenceId": "2026-12-02T09:00:00Z"}
	if code := c.Do(http.MethodPut, "/api/calendar/events/"+itoa(made.ID), in, nil, &e); code != 422 || e.Error.Fields["calendarId"] == "" {
		t.Fatalf("move one occurrence: %d %+v", code, e)
	}
	in["calendarId"] = cals.Items[0].ID
	if code := c.Put("/api/calendar/events/"+itoa(made.ID), in, nil); code != 200 {
		t.Fatalf("edit one occurrence in place: %d", code)
	}
	in["scope"], in["calendarId"] = "all", work.ID
	var moved struct {
		CalendarID int64 `json:"calendarId"`
	}
	if code := c.Put("/api/calendar/events/"+itoa(made.ID), in, &moved); code != 200 || moved.CalendarID != work.ID {
		t.Fatalf("move the series: %d %+v", code, moved)
	}
}

func TestContactsReimportDoesNotDuplicate(t *testing.T) {
	env := start(t)
	c := env.Login("ann@dav.test", pw)
	var books struct {
		Items []struct {
			ID    int64 `json:"id"`
			Count int   `json:"count"`
		} `json:"items"`
	}
	c.Get("/api/contacts/books", &books)
	def := books.Items[0].ID
	var other struct {
		ID int64 `json:"id"`
	}
	if code := c.Post("/api/contacts/books", map[string]any{"displayName": "Work"}, &other); code != 201 {
		t.Fatalf("book: %d", code)
	}
	c.Post("/api/contacts", map[string]any{"bookId": def, "fullName": "Ann Home", "emails": []map[string]string{{"value": "home@x.test"}}}, nil)
	c.Post("/api/contacts", map[string]any{"bookId": other.ID, "fullName": "Bob Work", "emails": []map[string]string{{"value": "bob@x.test"}}}, nil)
	code, all, _ := download(t, env, c, "/api/contacts/export")
	if code != 200 || strings.Count(all, "BEGIN:VCARD") != 2 {
		t.Fatalf("export: %d %s", code, all)
	}
	var res struct{ Created, Updated, Skipped int }
	// The export of every book, into the default book: both are updated
	// where they are.
	if code := c.Post("/api/contacts/import", map[string]any{"data": all}, &res); code != 200 || res.Created != 0 || res.Updated != 2 {
		t.Fatalf("re-import: %d %+v", code, res)
	}
	counts := func() (int, int) {
		books.Items = nil
		c.Get("/api/contacts/books", &books)
		n := map[int64]int{}
		for _, b := range books.Items {
			n[b.ID] = b.Count
		}
		return n[def], n[other.ID]
	}
	if a, b := counts(); a != 1 || b != 1 {
		t.Fatalf("after re-import: %d %d", a, b)
	}
	// Another UID with an address the target book has: that contact is updated.
	card := "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:fresh-uid\r\nFN:Ann Renamed\r\nEMAIL:HOME@x.test\r\nEND:VCARD\r\n"
	res.Created, res.Updated = 0, 0
	if code := c.Post("/api/contacts/import", map[string]any{"bookId": def, "data": card}, &res); code != 200 || res.Created != 0 || res.Updated != 1 {
		t.Fatalf("match by email: %d %+v", code, res)
	}
	if a, b := counts(); a != 1 || b != 1 {
		t.Fatalf("after email match: %d %d", a, b)
	}
	var list struct {
		Items []struct {
			FullName string `json:"fullName"`
			BookID   int64  `json:"bookId"`
		} `json:"items"`
	}
	c.Get("/api/contacts?bookId="+itoa(def), &list)
	if len(list.Items) != 1 || list.Items[0].FullName != "Ann Renamed" {
		t.Fatalf("email match result: %+v", list)
	}
	// The same address in another book is not a match: a new contact there.
	res.Created, res.Updated = 0, 0
	card = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:third\r\nFN:Bob Copy\r\nEMAIL:bob@x.test\r\nEND:VCARD\r\n"
	if code := c.Post("/api/contacts/import", map[string]any{"bookId": def, "data": card}, &res); code != 200 || res.Created != 1 {
		t.Fatalf("other book's address: %d %+v", code, res)
	}
}
