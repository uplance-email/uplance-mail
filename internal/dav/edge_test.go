package dav_test

import (
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
)

// Edge cases from QA: recurring events that began long ago, DST gaps, time
// zones and repeat rules the API refuses, and contact fields with limits,
// invalid dates and control characters.

type eventList struct {
	Items      []occurrence `json:"items"`
	Truncated  bool         `json:"truncated"`
	Incomplete []int64      `json:"incomplete"`
}

// Four daily events since 1950 and a weekly one: none of them loses
// occurrences in November 2026 (they used to share one step budget).
func TestOldSeriesKeepTheirOccurrences(t *testing.T) {
	env := start(t)
	c := env.Login("ann@dav.test", pw)
	for i := range 4 {
		in := map[string]any{"title": "Daily " + string(rune('A'+i)), "start": "1950-01-01T09:00", "end": "1950-01-01T09:30",
			"tz": "Europe/Berlin", "rrule": "FREQ=DAILY"}
		if code := c.Post("/api/calendar/events", in, nil); code != 201 {
			t.Fatalf("create daily: %d", code)
		}
	}
	if code := c.Post("/api/calendar/events", map[string]any{"title": "Weekly", "start": "2026-01-05T10:00", "end": "2026-01-05T11:00",
		"tz": "Europe/Berlin", "rrule": "FREQ=WEEKLY"}, nil); code != 201 {
		t.Fatalf("create weekly: %d", code)
	}
	t0 := time.Now()
	var l eventList
	if code := c.Get("/api/calendar/events?start=2026-11-01&end=2026-12-01&tz=Europe/Berlin", &l); code != 200 {
		t.Fatalf("events: %d", code)
	}
	n := map[string]int{}
	for _, o := range l.Items {
		n[o.Title]++
	}
	if n["Daily A"] != 30 || n["Daily B"] != 30 || n["Daily C"] != 30 || n["Daily D"] != 30 || n["Weekly"] != 5 || l.Truncated || len(l.Incomplete) != 0 {
		t.Fatalf("occurrences %v, truncated %v %v", n, l.Truncated, l.Incomplete)
	}
	if d := time.Since(t0); d > 3*time.Second {
		t.Fatalf("the query took %s", d)
	}
}

func TestEventInputEdgeCases(t *testing.T) {
	env := start(t)
	c := env.Login("ann@dav.test", pw)
	_, calendar := paths(t, env)

	// 02:30 does not exist in Berlin on 28 March 2027: read as 03:30 CEST
	// (RFC 5545), and the hour-long event stays an hour long.
	var made struct {
		ID  int64  `json:"id"`
		UID string `json:"uid"`
	}
	if code := c.Post("/api/calendar/events", map[string]any{"title": "Gap", "start": "2027-03-28T02:30", "end": "2027-03-28T03:30",
		"tz": "Europe/Berlin"}, &made); code != 201 {
		t.Fatalf("create in the gap: %d", code)
	}
	var l eventList
	c.Get("/api/calendar/events?start=2027-03-28&end=2027-03-29&tz=Europe/Berlin", &l)
	if len(l.Items) != 1 {
		t.Fatalf("gap event: %+v", l.Items)
	}
	s, _ := time.Parse(time.RFC3339, l.Items[0].Start)
	e, _ := time.Parse(time.RFC3339, l.Items[0].End)
	if !s.Equal(time.Date(2027, 3, 28, 1, 30, 0, 0, time.UTC)) || e.Sub(s) != time.Hour {
		t.Fatalf("gap event %s..%s", l.Items[0].Start, l.Items[0].End)
	}

	// Only IANA names (or UTC): "Local" would store TZID=Local.
	for _, tz := range []string{"Local", "local", "Mars/Olympus"} {
		var ae apptest.APIError
		if code := c.Do("POST", "/api/calendar/events", map[string]any{"title": "x", "start": "2026-12-01T10:00", "tz": tz}, nil, &ae); code != 400 ||
			ae.Error.Code != "invalid_tz" {
			t.Fatalf("tz %q: %d %+v", tz, code, ae)
		}
	}

	// Invalid repeat rules: 422 with an error on rrule.
	for _, r := range []string{"FREQ=DAILY;INTERVAL=0", "FREQ=DAILY;INTERVAL=-2", "FREQ=WEEKLY;INTERVAL=x", "FREQ=DAILY;COUNT=0",
		"FREQ=MONTHLY;BYMONTH=13", "FREQ=DAILY;COUNT=3;UNTIL=20270101T000000Z", "INTERVAL=2", "FREQ=DAILY;FREQ=WEEKLY",
		"FREQ=DAILY;X-FOO=1", "FREQ=HOURLY", "FREQ=DAILY;DTSTART=20260101T000000Z"} {
		var ae apptest.APIError
		code := c.Do("POST", "/api/calendar/events", map[string]any{"title": "x", "start": "2026-12-01T10:00", "tz": "UTC", "rrule": r}, nil, &ae)
		if code != 422 || ae.Error.Fields["rrule"] == "" || ae.Error.Fields["rrule"] == "This repeat rule is not supported." {
			t.Fatalf("rrule %q: %d %+v", r, code, ae)
		}
	}
	var ae apptest.APIError
	if c.Do("POST", "/api/calendar/events", map[string]any{"title": "x", "start": "2026-12-01T10:00", "tz": "UTC", "rrule": "FREQ=DAILY;INTERVAL=0"}, nil, &ae); !strings.Contains(ae.Error.Fields["rrule"], "INTERVAL") {
		t.Fatalf("INTERVAL message: %q", ae.Error.Fields["rrule"])
	}

	// Line breaks in the title and location cannot end the property line;
	// the notes keep theirs, escaped; ; , and \ are escaped.
	if code := c.Post("/api/calendar/events", map[string]any{"title": "x\r\nEND:VEVENT\rBEGIN:VTODO", "location": "a;b,c\\d\r\nX",
		"notes": "one\r\ntwo\rthree;\x00", "start": "2026-12-01T10:00", "tz": "UTC"}, &made); code != 201 {
		t.Fatalf("create with line breaks: %d", code)
	}
	code, ics, _ := raw(t, env, "GET", calendar+made.UID+".ics", "ann@dav.test", pw, "")
	if code != 200 || strings.Count(ics, "\r\nEND:VEVENT\r\n") != 1 || strings.Contains(ics, "\r\nBEGIN:VTODO") ||
		!strings.Contains(ics, "SUMMARY:x  END:VEVENT BEGIN:VTODO\r\n") || !strings.Contains(ics, `LOCATION:a\;b\,c\\d  X`) ||
		!strings.Contains(ics, `DESCRIPTION:one\ntwo\nthree\;`) {
		t.Fatalf("stored event: %d %q", code, ics)
	}
}

func TestContactInputEdgeCases(t *testing.T) {
	env := start(t)
	c := env.Login("ann@dav.test", pw)
	book, _ := paths(t, env)
	fail := func(in map[string]any, field string) {
		t.Helper()
		var ae apptest.APIError
		if code := c.Do("POST", "/api/contacts", in, nil, &ae); code != 422 || ae.Error.Fields[field] == "" {
			t.Fatalf("%v: %d %+v, want an error on %s", in, code, ae, field)
		}
		for k := range ae.Error.Fields {
			if k != field {
				t.Fatalf("%v: unexpected error on %s: %+v", in, k, ae)
			}
		}
	}
	fail(map[string]any{"fullName": strings.Repeat("x", 100000)}, "fullName")
	fail(map[string]any{"fullName": "x", "givenName": strings.Repeat("é", 1001)}, "givenName")
	fail(map[string]any{"fullName": "x", "org": strings.Repeat("o", 1001)}, "org")
	fail(map[string]any{"fullName": "x", "emails": []map[string]string{{"value": strings.Repeat("a", 250) + "@b.cd"}}}, "emails")
	many := func(v string) []map[string]string {
		var l []map[string]string
		for range 101 {
			l = append(l, map[string]string{"value": v})
		}
		return l
	}
	fail(map[string]any{"fullName": "x", "emails": many("a@b.c")}, "emails")
	fail(map[string]any{"fullName": "x", "phones": many("1")}, "phones")
	fail(map[string]any{"fullName": "x", "urls": make([]string, 101)}, "urls")
	for _, b := range []string{"2026-02-30", "2026-13-01", "--02-30", "yesterday", "2026-1-1"} {
		fail(map[string]any{"fullName": "x", "birthday": b}, "birthday")
	}
	for in, want := range map[string]string{"--02-29": "--02-29", "--1224": "--12-24", "19900102": "1990-01-02", "1990-01-02T00:00:00Z": "1990-01-02"} {
		var got struct {
			Birthday string `json:"birthday"`
		}
		if code := c.Post("/api/contacts", map[string]any{"fullName": "B " + in, "birthday": in}, &got); code != 201 || got.Birthday != want {
			t.Fatalf("birthday %q: %d %q", in, code, got.Birthday)
		}
	}
	if code := c.Post("/api/contacts", map[string]any{"fullName": strings.Repeat("x", 1000), "emails": many("a@b.c")[:100]}, nil); code != 201 {
		t.Fatalf("at the limits: %d", code)
	}

	// A CR in the name cannot end the FN line; the note keeps its lines;
	// semicolons in text properties are escaped and read back.
	var made contact
	if code := c.Post("/api/contacts", map[string]any{"fullName": "x\r\nEND:VCARD;y", "title": "a;b", "note": "one\r\ntwo\rthree"}, &made); code != 201 {
		t.Fatalf("create: %d", code)
	}
	code, vcf, _ := raw(t, env, "GET", book+made.UID+".vcf", "ann@dav.test", pw, "")
	if code != 200 || strings.Count(vcf, "\r\nEND:VCARD\r\n") != 1 || strings.ContainsRune(strings.ReplaceAll(vcf, "\r\n", ""), '\r') ||
		!strings.Contains(vcf, "FN:x  END:VCARD\\;y\r\n") || !strings.Contains(vcf, "TITLE:a\\;b\r\n") || !strings.Contains(vcf, `NOTE:one\ntwo\nthree`) {
		t.Fatalf("stored card: %d %q", code, vcf)
	}
	var got struct {
		FullName string `json:"fullName"`
		Title    string `json:"title"`
		Note     string `json:"note"`
	}
	if c.Get("/api/contacts/"+itoa(made.ID), &got); got.FullName != "x  END:VCARD;y" || got.Title != "a;b" || got.Note != "one\ntwo\nthree" {
		t.Fatalf("read back: %+v", got)
	}

	// CardDAV PUT: the same limits.
	put := func(name, body string) int {
		code, _, _ := raw(t, env, "PUT", book+name, "ann@dav.test", pw, body, "Content-Type", "text/vcard")
		return code
	}
	card := func(lines string) string {
		return "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:p\r\nFN:P\r\n" + lines + "END:VCARD\r\n"
	}
	if code := put("p1.vcf", card("TITLE:"+strings.Repeat("t", 1001)+"\r\n")); code != 400 {
		t.Fatalf("long TITLE: %d", code)
	}
	if code := put("p2.vcf", card("EMAIL:"+strings.Repeat("a", 250)+"@b.cd\r\n")); code != 400 {
		t.Fatalf("long EMAIL: %d", code)
	}
	if code := put("p3.vcf", card(strings.Repeat("TEL:1\r\n", 101))); code != 400 {
		t.Fatalf("101 TEL: %d", code)
	}
	if code := put("p4.vcf", card("TITLE:"+strings.Repeat("t", 1000)+"\r\n"+strings.Repeat("TEL:1\r\n", 100))); code != 201 {
		t.Fatalf("at the limits: %d", code)
	}
}
