package dav_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type occurrence struct {
	ID           int64  `json:"id"`
	CalendarID   int64  `json:"calendarId"`
	ETag         string `json:"etag"`
	RecurrenceID string `json:"recurrenceId"`
	Title        string `json:"title"`
	Start        string `json:"start"`
	End          string `json:"end"`
	AllDay       bool   `json:"allDay"`
	Recurring    bool   `json:"recurring"`
	Override     bool   `json:"override"`
	RRule        string `json:"rrule"`
	Reminders    []int  `json:"reminders"`
	Invitation   bool   `json:"invitation"`
	Attendees    []struct {
		Email string `json:"email"`
	} `json:"attendees"`
}

type occList struct {
	Items []occurrence `json:"items"`
}

func TestCalendarAPI(t *testing.T) {
	env := start(t)
	c := env.Login("ann@dav.test", pw)
	ann, _ := env.App.Store.UserByEmail(context.Background(), "ann@dav.test")
	home := "/dav/calendars/" + itoa(ann.ID) + "/"

	var cals struct {
		Items []struct {
			ID          int64  `json:"id"`
			Name        string `json:"name"`
			DisplayName string `json:"displayName"`
			Color       string `json:"color"`
			URL         string `json:"url"`
		} `json:"items"`
	}
	if code := c.Get("/api/calendar/calendars", &cals); code != 200 || len(cals.Items) != 1 || !strings.Contains(cals.Items[0].URL, home) {
		t.Fatalf("calendars: %d %+v", code, cals)
	}
	def := cals.Items[0].ID
	var work struct {
		ID    int64  `json:"id"`
		Name  string `json:"name"`
		Color string `json:"color"`
	}
	if code := c.Post("/api/calendar/calendars", map[string]any{"displayName": "Work", "color": "#10b981"}, &work); code != 201 || work.Color != "#10B981FF" {
		t.Fatalf("create calendar: %d %+v", code, work)
	}
	if code := c.Patch("/api/calendar/calendars/"+itoa(work.ID), map[string]any{"displayName": "Job"}, nil); code != 200 {
		t.Fatalf("rename: %d", code)
	}
	code, body, _ := raw(t, env, "PROPFIND", home+work.Name+"/", "ann@dav.test", pw, "", "Depth", "0")
	if code != 207 || !strings.Contains(body, "Job") {
		t.Fatalf("renamed over DAV: %d %s", code, body)
	}

	// Web → DAV: a weekly 10:00 Berlin event with a reminder.
	var made struct {
		ID   int64  `json:"id"`
		UID  string `json:"uid"`
		ETag string `json:"etag"`
	}
	in := map[string]any{"calendarId": def, "title": "Jour fixe", "start": "2026-10-15T10:00", "end": "2026-10-15T11:00",
		"tz": "Europe/Berlin", "rrule": "FREQ=WEEKLY", "reminders": []int{15}, "location": "Raum 1"}
	if code := c.Post("/api/calendar/events", in, &made); code != 201 || made.ID == 0 {
		t.Fatalf("create event: %d %+v", code, made)
	}
	href := home + "calendar/" + made.UID + ".ics"
	code, ics, _ := raw(t, env, "GET", href, "ann@dav.test", pw, "")
	for _, want := range []string{"RRULE:FREQ=WEEKLY", "DTSTART;TZID=Europe/Berlin:20261015T100000", "BEGIN:VTIMEZONE", "TZID:Europe/Berlin",
		"BEGIN:VALARM", "TRIGGER:-PT15M", "LOCATION:Raum 1"} {
		if code != 200 || !strings.Contains(ics, want) {
			t.Fatalf("DAV copy lacks %q: %d %s", want, code, ics)
		}
	}
	var occs occList
	if code := c.Get("/api/calendar/events?start=2026-10-01T00:00:00Z&end=2026-11-10T00:00:00Z&tz=Europe/Berlin", &occs); code != 200 || len(occs.Items) != 4 {
		t.Fatalf("events: %d %+v", code, occs)
	}
	// After the DST change the instance is still at 10:00 Berlin (09:00 UTC).
	if o := occs.Items[3]; o.Start != "2026-11-05T09:00:00Z" || !o.Recurring || o.RecurrenceID != o.Start || o.Reminders[0] != 15 {
		t.Fatalf("instance after DST: %+v", o)
	}

	// Edit one instance ("this"), delete another.
	third := occs.Items[2]
	if code := c.Put("/api/calendar/events/"+itoa(made.ID), map[string]any{"title": "Verschoben", "start": "2026-10-29T14:00", "end": "2026-10-29T15:00",
		"tz": "Europe/Berlin", "scope": "this", "recurrenceId": third.RecurrenceID}, nil); code != 200 {
		t.Fatalf("edit this: %d", code)
	}
	if code := c.Delete("/api/calendar/events/" + itoa(made.ID) + "?scope=this&recurrenceId=" + occs.Items[1].RecurrenceID); code != 204 {
		t.Fatalf("delete this: %d", code)
	}
	_, ics, _ = raw(t, env, "GET", href, "ann@dav.test", pw, "")
	if !strings.Contains(ics, "RECURRENCE-ID;TZID=Europe/Berlin:20261029T100000") || !strings.Contains(ics, "EXDATE;TZID=Europe/Berlin:20261022T100000") ||
		!strings.Contains(ics, "SUMMARY:Verschoben") || !strings.Contains(ics, "SUMMARY:Jour fixe") {
		t.Fatalf("instance edits over DAV: %s", ics)
	}
	occs = occList{}
	c.Get("/api/calendar/events?start=2026-10-01&end=2026-11-10&tz=Europe/Berlin", &occs)
	var got []string
	for _, o := range occs.Items {
		got = append(got, o.Start+" "+o.Title)
	}
	if strings.Join(got, ", ") != "2026-10-15T08:00:00Z Jour fixe, 2026-10-29T13:00:00Z Verschoben, 2026-11-05T09:00:00Z Jour fixe" {
		t.Fatalf("after instance edits: %v", got)
	}
	// "All events" from an instance: the series moves to 11:00, the
	// exception and the deleted instance move with it.
	if code := c.Put("/api/calendar/events/"+itoa(made.ID), map[string]any{"title": "Jour fixe", "start": "2026-11-05T11:00", "end": "2026-11-05T12:00",
		"tz": "Europe/Berlin", "scope": "all", "recurrenceId": occs.Items[2].RecurrenceID}, nil); code != 200 {
		t.Fatalf("edit all: %d", code)
	}
	occs = occList{}
	c.Get("/api/calendar/events?start=2026-10-01&end=2026-11-10&tz=Europe/Berlin", &occs)
	got = nil
	for _, o := range occs.Items {
		got = append(got, o.Start+" "+o.Title)
	}
	if strings.Join(got, ", ") != "2026-10-15T09:00:00Z Jour fixe, 2026-10-29T13:00:00Z Verschoben, 2026-11-05T10:00:00Z Jour fixe" {
		t.Fatalf("after series edit: %v", got)
	}

	// DAV → web: a client's event (all-day, with a property the page does
	// not know) shows up, and a web edit keeps that property.
	put := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//phone//EN\r\nBEGIN:VEVENT\r\nUID:phone-1\r\nDTSTAMP:20261101T000000Z\r\n" +
		"DTSTART;VALUE=DATE:20261120\r\nDTEND;VALUE=DATE:20261122\r\nSUMMARY:Urlaub\r\nX-PHONE-COLOR:red\r\nCATEGORIES:Holiday\r\n" +
		"ATTENDEE;CN=Bob:mailto:bob@dav.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	if code, _, _ := raw(t, env, "PUT", home+"calendar/phone-1.ics", "ann@dav.test", pw, put); code != 201 {
		t.Fatalf("PUT: %d", code)
	}
	occs = occList{}
	c.Get("/api/calendar/events?start=2026-11-20&end=2026-11-22&tz=Europe/Berlin&calendarId="+itoa(def), &occs)
	if len(occs.Items) != 1 || !occs.Items[0].AllDay || occs.Items[0].Start != "2026-11-20" || occs.Items[0].End != "2026-11-22" ||
		len(occs.Items[0].Attendees) != 1 || occs.Items[0].Invitation {
		t.Fatalf("DAV event in API: %+v", occs)
	}
	phone := occs.Items[0]
	if code := c.Put("/api/calendar/events/"+itoa(phone.ID), map[string]any{"title": "Urlaub!", "allDay": true, "start": "2026-11-20", "end": "2026-11-22",
		"tz": "Europe/Berlin", "etag": phone.ETag, "calendarId": work.ID}, nil); code != 200 {
		t.Fatalf("edit + move: %d", code)
	}
	code, ics, _ = raw(t, env, "GET", home+work.Name+"/phone-1.ics", "ann@dav.test", pw, "")
	if code != 200 || !strings.Contains(ics, "X-PHONE-COLOR:red") || !strings.Contains(ics, "SUMMARY:Urlaub!") ||
		!strings.Contains(ics, "DTSTART;VALUE=DATE:20261120") || !strings.Contains(ics, "CATEGORIES:Holiday") || !strings.Contains(ics, "ATTENDEE") {
		t.Fatalf("round trip lost data: %d %s", code, ics)
	}
	// A stale etag is refused.
	if code := c.Put("/api/calendar/events/"+itoa(phone.ID), map[string]any{"title": "x", "allDay": true, "start": "2026-11-20", "tz": "UTC", "etag": phone.ETag}, nil); code != 409 {
		t.Fatalf("stale etag: %d", code)
	}

	// Invitations are read-only.
	inv := strings.Replace(event("inv-1", "Meeting", "20261110T120000Z"), "SUMMARY:", "ORGANIZER;CN=Carl:mailto:carl@else.test\r\nSUMMARY:", 1)
	raw(t, env, "PUT", home+"calendar/inv-1.ics", "ann@dav.test", pw, inv)
	occs = occList{}
	c.Get("/api/calendar/events?start=2026-11-10T11:00:00Z&end=2026-11-10T14:00:00Z&tz=UTC", &occs)
	if len(occs.Items) != 1 || !occs.Items[0].Invitation {
		t.Fatalf("invitation: %+v", occs)
	}
	if code := c.Put("/api/calendar/events/"+itoa(occs.Items[0].ID), map[string]any{"title": "x", "start": "2026-11-10T12:00", "tz": "UTC"}, nil); code != 409 {
		t.Fatalf("edit invitation: %d", code)
	}

	// Validation.
	if code := c.Post("/api/calendar/events", map[string]any{"title": "x", "start": "2026-11-10T12:00", "end": "2026-11-10T11:00", "tz": "UTC"}, nil); code != 422 {
		t.Fatalf("end before start: %d", code)
	}
	if code := c.Post("/api/calendar/events", map[string]any{"title": "x", "start": "2026-11-10T12:00", "tz": "UTC", "rrule": "FREQ=SECONDLY"}, nil); code != 422 {
		t.Fatalf("secondly: %d", code)
	}
	if code := c.Get("/api/calendar/events?start=2026-01-01&end=2028-01-01", nil); code != 400 {
		t.Fatalf("long range: %d", code)
	}
	// A UID of the client's own (a booking keeps the UID of its .ics files).
	var withUID struct{ UID string }
	if code := c.Post("/api/calendar/events", map[string]any{"title": "Booked", "start": "2026-11-12T12:00", "end": "2026-11-12T12:30",
		"tz": "UTC", "uid": "ab12@uplance.test"}, &withUID); code != 201 || withUID.UID != "ab12@uplance.test" {
		t.Fatalf("own uid: %d %+v", code, withUID)
	}
	if code := c.Post("/api/calendar/events", map[string]any{"title": "Again", "start": "2026-11-12T12:00", "end": "2026-11-12T12:30",
		"tz": "UTC", "uid": "ab12@uplance.test"}, nil); code != 409 {
		t.Fatalf("same uid again: %d", code)
	}
	if code := c.Post("/api/calendar/events", map[string]any{"title": "x", "start": "2026-11-12T12:00", "tz": "UTC", "uid": "a b/c"}, nil); code != 422 {
		t.Fatalf("bad uid: %d", code)
	}

	// Another user sees none of it: 404 everywhere.
	b := env.Login("bob@dav.test", pw)
	if code := b.Get("/api/calendar/events?start=2026-10-01&end=2026-11-10&calendarId="+itoa(def), nil); code != 404 {
		t.Fatalf("bob list: %d", code)
	}
	if code := b.Put("/api/calendar/events/"+itoa(made.ID), map[string]any{"title": "x", "start": "2026-11-10T12:00", "tz": "UTC"}, nil); code != 404 {
		t.Fatalf("bob PUT: %d", code)
	}
	if code := b.Delete("/api/calendar/events/" + itoa(made.ID)); code != 404 {
		t.Fatalf("bob DELETE event: %d", code)
	}
	if code := b.Patch("/api/calendar/calendars/"+itoa(work.ID), map[string]any{"displayName": "mine"}, nil); code != 404 {
		t.Fatalf("bob PATCH calendar: %d", code)
	}
	if code := b.Delete("/api/calendar/calendars/" + itoa(work.ID)); code != 404 {
		t.Fatalf("bob DELETE calendar: %d", code)
	}
	if code := b.Post("/api/calendar/events", map[string]any{"calendarId": def, "title": "x", "start": "2026-11-10T12:00", "tz": "UTC"}, nil); code != 404 {
		t.Fatalf("bob create in ann's calendar: %d", code)
	}
	var bobOccs occList
	if code := b.Get("/api/calendar/events?start=2026-10-01&end=2026-12-01", &bobOccs); code != 200 || len(bobOccs.Items) != 0 {
		t.Fatalf("bob sees: %d %+v", code, bobOccs)
	}

	// Deletes: the whole series, then a calendar.
	if code := c.Delete("/api/calendar/events/" + itoa(made.ID)); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	if code, _, _ := raw(t, env, "GET", href, "ann@dav.test", pw, ""); code != 404 {
		t.Fatalf("deleted event over DAV: %d", code)
	}
	if code := c.Delete("/api/calendar/calendars/" + itoa(work.ID)); code != 204 {
		t.Fatalf("delete calendar: %d", code)
	}
}

const pngDot = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="

func TestContactsGroupsPhotoMerge(t *testing.T) {
	env := start(t)
	c := env.Login("ann@dav.test", pw)
	ann, _ := env.App.Store.UserByEmail(context.Background(), "ann@dav.test")
	book := "/dav/addressbooks/" + itoa(ann.ID) + "/contacts/"

	// A vCard 4.0 from a phone: data: photo, a category list, an unknown property.
	card := "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:p-1\r\nFN:Paula Phone\r\nEMAIL:paula@dav.test\r\nCATEGORIES:Family,Work\r\n" +
		"PHOTO:data:image/png;base64," + pngDot + "\r\nX-PHONE:keep\r\nEND:VCARD\r\n"
	if code, _, _ := raw(t, env, "PUT", book+"p-1.vcf", "ann@dav.test", pw, card); code != 201 {
		t.Fatalf("PUT: %d", code)
	}
	var page struct {
		Items []contact `json:"items"`
	}
	if code := c.Get("/api/contacts", &page); code != 200 || len(page.Items) != 1 || !page.Items[0].HasPhoto ||
		strings.Join(page.Items[0].Categories, ",") != "Family,Work" {
		t.Fatalf("list: %d %+v", code, page)
	}
	paula := page.Items[0].ID
	req, _ := http.NewRequest("GET", env.URL+"/api/contacts/photo/"+itoa(paula), nil)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	img, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "image/png" || len(img) < 60 {
		t.Fatalf("photo: %d %s %d", resp.StatusCode, resp.Header.Get("Content-Type"), len(img))
	}
	// A web edit that does not send categories keeps them, and the photo
	// and the unknown property survive byte for byte.
	if code := c.Put("/api/contacts/"+itoa(paula), map[string]any{"fullName": "Paula P.", "emails": []map[string]string{{"value": "paula@dav.test"}}}, nil); code != 200 {
		t.Fatalf("update: %d", code)
	}
	_, got, _ := raw(t, env, "GET", book+"p-1.vcf", "ann@dav.test", pw, "")
	if !strings.Contains(got, "PHOTO:data:image/png;base64,"+pngDot) || !strings.Contains(got, "X-PHONE:keep") ||
		!strings.Contains(got, "CATEGORIES:Family\r\n") || !strings.Contains(got, "CATEGORIES:Work\r\n") || !strings.Contains(got, "FN:Paula P.") {
		t.Fatalf("round trip: %s", got)
	}
	var groups struct {
		Items []struct {
			Name  string `json:"name"`
			Count int    `json:"count"`
		} `json:"items"`
	}
	if code := c.Get("/api/contacts/groups", &groups); code != 200 || len(groups.Items) != 2 || groups.Items[0].Name != "Family" {
		t.Fatalf("groups: %d %+v", code, groups)
	}
	// Set groups from the web; filter by group.
	var made contact
	c.Post("/api/contacts", map[string]any{"fullName": "Paula Work", "categories": []string{"Work"},
		"emails": []map[string]string{{"value": "PAULA@dav.test"}}, "phones": []map[string]string{{"value": "+49 1"}}}, &made)
	if code := c.Get("/api/contacts?group=work", &page); code != 200 || len(page.Items) != 2 {
		t.Fatalf("group filter: %d %+v", code, page)
	}
	if code := c.Get("/api/contacts?group=family", &page); code != 200 || len(page.Items) != 1 {
		t.Fatalf("group filter family: %d %+v", code, page)
	}

	// Photo upload: size and type are checked.
	if code := c.Put("/api/contacts/photo/"+itoa(made.ID), map[string]any{"data": "aGVsbG8="}, nil); code != 422 {
		t.Fatalf("not an image: %d", code)
	}
	var withPhoto contact
	if code := c.Put("/api/contacts/photo/"+itoa(made.ID), map[string]any{"data": "data:image/png;base64," + pngDot}, &withPhoto); code != 200 || !withPhoto.HasPhoto {
		t.Fatalf("set photo: %d %+v", code, withPhoto)
	}
	_, got, _ = raw(t, env, "GET", book+made.UID+".vcf", "ann@dav.test", pw, "")
	if !strings.Contains(got, "PHOTO;ENCODING=b;TYPE=PNG:"+pngDot) {
		t.Fatalf("3.0 photo: %s", got)
	}

	// Duplicates by email (case-insensitive), then merge.
	var dups struct {
		Items []struct {
			Email string  `json:"email"`
			IDs   []int64 `json:"ids"`
		} `json:"items"`
	}
	if code := c.Get("/api/contacts/duplicates", &dups); code != 200 || len(dups.Items) != 1 || len(dups.Items[0].IDs) != 2 {
		t.Fatalf("duplicates: %d %+v", code, dups)
	}
	var merged contact
	if code := c.Post("/api/contacts/merge", map[string]any{"ids": []int64{paula, made.ID}}, &merged); code != 200 ||
		len(merged.Phones) != 1 || len(merged.Emails) != 1 || merged.FullName != "Paula P." {
		t.Fatalf("merge: %d %+v", code, merged)
	}
	if code := c.Get("/api/contacts/"+itoa(made.ID), nil); code != 404 {
		t.Fatalf("merged-away contact: %d", code)
	}
	_, got, _ = raw(t, env, "GET", book+"p-1.vcf", "ann@dav.test", pw, "")
	if !strings.Contains(got, "X-PHONE:keep") || !strings.Contains(got, "TEL") {
		t.Fatalf("merged card: %s", got)
	}

	// Bob reaches none of it.
	b := env.Login("bob@dav.test", pw)
	if code := b.Get("/api/contacts/photo/"+itoa(paula), nil); code != 404 {
		t.Fatalf("bob photo: %d", code)
	}
	if code := b.Post("/api/contacts/merge", map[string]any{"ids": []int64{paula, paula + 1}}, nil); code != 404 {
		t.Fatalf("bob merge: %d", code)
	}
	if code := b.Get("/api/contacts/groups", &groups); code != 200 || len(groups.Items) != 0 {
		t.Fatalf("bob groups: %d %+v", code, groups)
	}
}
