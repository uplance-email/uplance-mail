package davcore

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The golden files pin the JSON API: each holds a function, its input and
// the answer the server's Go build gives. web/scripts/dav-check.mjs loads the
// WebAssembly build in Node and compares its answers with the same files, so
// the browser and the server read and write contacts and calendars alike.
//
//	go test ./internal/dav/davcore -run TestGolden -update   rewrites them

var update = flag.Bool("update", false, "rewrite testdata/golden")

const goldenDir = "testdata/golden"

// crlf turns a readable test text into what clients send.
func crlf(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }

const goldenNow = "2026-11-27T10:00:00Z"

var goldenCard = crlf(`BEGIN:VCARD
VERSION:3.0
UID:card-1
FN:Anna Example
N:Example;Anna;;;
EMAIL;TYPE=work:anna@example.test
EMAIL;TYPE=home:anna@home.test
TEL;TYPE=cell:+49 30 1234
ORG:Example GmbH;Sales
TITLE:Head of Sales\; EMEA
BDAY:19900102
NOTE:Met at the fair\nCall back in spring
ADR;TYPE=work:;;Street 1;Berlin;;10115;Germany
URL:https://example.test/?a=1\,2
CATEGORIES:Friends,Work
X-CUSTOM:keep me
END:VCARD
`)

var goldenCard4 = crlf(`BEGIN:VCARD
VERSION:4.0
UID:card-2
FN:Bert Other
EMAIL:bert@other.test
PHOTO:data:image/png;base64,iVBORw0KGgoAAAAN
END:VCARD
`)

var goldenSeries = crlf(`BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//t//EN
BEGIN:VEVENT
UID:standup
DTSTAMP:20261001T000000Z
DTSTART;TZID=Europe/Berlin:19900104T093000
DTEND;TZID=Europe/Berlin:19900104T100000
RRULE:FREQ=WEEKLY;BYDAY=MO,TH
EXDATE;TZID=Europe/Berlin:20261102T093000
SUMMARY:Standup
ORGANIZER;CN=Anna:mailto:anna@example.test
ATTENDEE;PARTSTAT=ACCEPTED;CN=Bert:mailto:bert@other.test
BEGIN:VALARM
ACTION:DISPLAY
TRIGGER:-PT15M
DESCRIPTION:Standup
END:VALARM
END:VEVENT
BEGIN:VEVENT
UID:standup
DTSTAMP:20261001T000000Z
RECURRENCE-ID;TZID=Europe/Berlin:20261105T093000
DTSTART;TZID=Europe/Berlin:20261105T150000
DTEND;TZID=Europe/Berlin:20261105T153000
SUMMARY:Standup (moved)
END:VEVENT
END:VCALENDAR
`)

var goldenAllDay = crlf(`BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//t//EN
BEGIN:VEVENT
UID:trip
DTSTAMP:20261001T000000Z
DTSTART;VALUE=DATE:20261024
DTEND;VALUE=DATE:20261027
SUMMARY:Trip
LOCATION:Lisbon
END:VEVENT
END:VCALENDAR
`)

var goldenICS = crlf(`BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//Other//EN
BEGIN:VTIMEZONE
TZID:Europe/Berlin
BEGIN:STANDARD
DTSTART:19701025T030000
TZOFFSETFROM:+0200
TZOFFSETTO:+0100
RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU
END:STANDARD
BEGIN:DAYLIGHT
DTSTART:19700329T020000
TZOFFSETFROM:+0100
TZOFFSETTO:+0200
RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU
END:DAYLIGHT
END:VTIMEZONE
BEGIN:VEVENT
UID:a
DTSTAMP:20261001T000000Z
DTSTART;TZID=Europe/Berlin:20261126T100000
DTEND;TZID=Europe/Berlin:20261126T110000
SUMMARY:Review
END:VEVENT
BEGIN:VTODO
UID:b
DTSTAMP:20261001T000000Z
SUMMARY:A task
END:VTODO
BEGIN:VEVENT
UID:c
DTSTAMP:20261001T000000Z
DTSTART:20261127T120000Z
RRULE:FREQ=FOO
SUMMARY:Broken rule
END:VEVENT
END:VCALENDAR
`)

type goldenCase struct {
	name string
	fn   string
	in   any
}

func goldenCases() []goldenCase {
	str := func(s string) *string { return &s }
	ints := func(v ...int) *[]int { return &v }
	return []goldenCase{
		{"version", "version", map[string]any{}},
		{"vcard_parse", "parseVCard", map[string]any{"data": goldenCard + goldenCard4}},
		{"vcard_parse_invalid", "parseVCard", map[string]any{"data": "hello"}},
		{"vcard_build_new", "buildVCard", map[string]any{"uid": "new-1", "now": goldenNow, "fields": Fields{
			FullName: "Clara; Test", GivenName: "Clara", FamilyName: "Test", Emails: []TypedValue{{Type: "work", Value: "clara@example.test"}},
			Phones: []TypedValue{{Type: "cell", Value: "+1 555 0100"}}, Org: "ACME", Birthday: "--0229", Note: "line one\r\nline two",
			Addresses: []Address{{Type: "home", Street: "Main St 1", City: "Springfield", Country: "US"}}, URLs: []string{"https://x.test/?a,b"},
			Categories: []string{"Family", "family", "VIP"}}}},
		{"vcard_build_patch", "buildVCard", map[string]any{"data": goldenCard, "now": goldenNow, "fields": Fields{
			FullName: "Anna Changed", GivenName: "Anna", FamilyName: "Changed", Emails: []TypedValue{{Value: "anna@example.test"}}}}},
		{"vcard_build_photo", "buildVCard", map[string]any{"data": goldenCard, "now": goldenNow,
			"photo": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUg=="}},
		{"vcard_build_invalid", "buildVCard", map[string]any{"uid": "x", "now": goldenNow, "fields": Fields{
			Emails: []TypedValue{{Value: "not an address"}}, Birthday: "2026-02-30"}}},
		{"vcard_merge", "mergeVCards", map[string]any{"cards": []string{goldenCard4, goldenCard}, "now": goldenNow}},
		{"vcard_split", "splitVCards", map[string]any{"data": goldenCard + crlf("BEGIN:VCARD\nUID:no-version\nFN:Dora\nEND:VCARD\n") +
			crlf("BEGIN:VCARD\nVERSION:3.0\nUID:long\nFN:"+strings.Repeat("x", 1001)+"\nEND:VCARD\n")}},
		{"vcard_join", "joinVCards", map[string]any{"objects": []string{goldenCard, strings.TrimRight(goldenCard4, "\r\n")}}},
		{"ical_validate", "validateICal", map[string]any{"data": goldenSeries, "components": []string{"VEVENT", "VTODO"}}},
		{"ical_validate_component", "validateICal", map[string]any{"data": goldenSeries, "components": []string{"VTODO"}}},
		{"events_expand", "expandEvents", map[string]any{"start": "2026-11-01", "end": "2026-11-15", "tz": "Europe/Berlin",
			"me": "bert@other.test", "objects": []map[string]any{
				{"id": 1, "calendarId": 7, "uid": "standup", "etag": "e1", "data": goldenSeries},
				{"id": 2, "calendarId": 7, "uid": "trip", "etag": "e2", "data": goldenAllDay},
			}}},
		{"events_expand_range", "expandEvents", map[string]any{"start": "2026-01-01", "end": "2028-01-01", "tz": "UTC", "objects": []any{}}},
		{"event_create", "createEvent", map[string]any{"uid": "ev-1", "now": goldenNow, "input": EventInput{
			Title: "Planning", Location: "Room 1", Notes: "Agenda\nfirst", Start: "2026-11-26T10:00", End: "2026-11-26T11:30",
			TZ: "Europe/Berlin", RRule: str("FREQ=WEEKLY;COUNT=4"), Reminders: ints(10, 1440)}}},
		{"event_create_allday", "createEvent", map[string]any{"uid": "ev-2", "now": goldenNow, "input": EventInput{
			Title: "Holiday", AllDay: true, Start: "2026-12-24", End: "2026-12-27", TZ: "Europe/Berlin"}}},
		{"event_create_dst_gap", "createEvent", map[string]any{"uid": "ev-3", "now": goldenNow, "input": EventInput{
			Title: "Early", Start: "2027-03-28T02:30", End: "2027-03-28T03:00", TZ: "Europe/Berlin"}}},
		{"event_update_this", "updateEvent", map[string]any{"data": goldenSeries, "me": "anna@example.test", "calendarId": 7, "now": goldenNow,
			"input": EventInput{Title: "Standup (long)", Start: "2026-11-09T09:30", End: "2026-11-09T10:30", TZ: "Europe/Berlin",
				Scope: "this", RecurrenceID: "2026-11-09T08:30:00Z"}}},
		{"event_update_all", "updateEvent", map[string]any{"data": goldenSeries, "me": "anna@example.test", "calendarId": 7, "now": goldenNow,
			"input": EventInput{Title: "Standup", Start: "2026-11-10T09:00", End: "2026-11-10T09:30", TZ: "Europe/Berlin",
				Scope: "all", RecurrenceID: "2026-11-09T08:30:00Z", Reminders: ints()}}},
		{"event_update_invitation", "updateEvent", map[string]any{"data": goldenSeries, "me": "bert@other.test", "calendarId": 7, "now": goldenNow,
			"input": EventInput{Title: "Mine now", Start: "2026-11-09T09:30", End: "2026-11-09T10:30", TZ: "Europe/Berlin"}}},
		{"event_update_invalid", "updateEvent", map[string]any{"data": goldenAllDay, "me": "anna@example.test", "now": goldenNow,
			"input": EventInput{Title: "x", Start: "nope", TZ: "Europe/Berlin", RRule: str("FREQ=SECONDLY")}}},
		{"event_delete_instance", "deleteInstance", map[string]any{"data": goldenSeries, "recurrenceId": "2026-11-05T08:30:00Z",
			"tz": "Europe/Berlin", "now": goldenNow}},
		{"event_delete_single", "deleteInstance", map[string]any{"data": goldenAllDay, "recurrenceId": "2026-10-24", "tz": "Europe/Berlin"}},
		{"ics_split", "splitICS", map[string]any{"data": goldenICS, "components": []string{"VEVENT"}}},
		{"ics_split_invalid", "splitICS", map[string]any{"data": "not a calendar"}},
		{"ics_join", "joinICS", map[string]any{"displayName": "Work", "objects": []string{goldenSeries, goldenAllDay, "broken"}}},
		{"unknown_function", "nope", map[string]any{}},
	}
}

// goldenFile is one file of testdata/golden.
type goldenFile struct {
	Fn     string          `json:"fn"`
	Input  json.RawMessage `json:"input"`
	Output json.RawMessage `json:"output"`
}

func compactJSON(t *testing.T, b []byte) string {
	t.Helper()
	var buf bytes.Buffer
	if err := json.Compact(&buf, b); err != nil {
		t.Fatalf("not JSON: %v: %s", err, b)
	}
	return buf.String()
}

func TestGolden(t *testing.T) {
	cases := goldenCases()
	if *update {
		if err := os.MkdirAll(goldenDir, 0o755); err != nil {
			t.Fatal(err)
		}
		old, _ := filepath.Glob(filepath.Join(goldenDir, "*.json"))
		for _, f := range old {
			_ = os.Remove(f)
		}
	}
	for _, c := range cases {
		in, err := json.Marshal(c.in)
		if err != nil {
			t.Fatal(err)
		}
		out := Call(c.fn, in)
		path := filepath.Join(goldenDir, c.name+".json")
		if *update {
			b, err := json.MarshalIndent(goldenFile{Fn: c.fn, Input: in, Output: out}, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v (run with -update)", c.name, err)
		}
		var g goldenFile
		if err := json.Unmarshal(raw, &g); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if g.Fn != c.fn || compactJSON(t, g.Input) != compactJSON(t, in) {
			t.Errorf("%s: the golden file's call differs from the case (run with -update)", c.name)
			continue
		}
		if got, want := compactJSON(t, out), compactJSON(t, g.Output); got != want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, want)
		}
	}
	files, _ := filepath.Glob(filepath.Join(goldenDir, "*.json"))
	if !*update && len(files) != len(cases) {
		t.Errorf("%d golden files for %d cases (run with -update)", len(files), len(cases))
	}
}

// What the golden files say, checked by hand once: the answers are
// meaningful, not only stable.
func TestGoldenAnswers(t *testing.T) {
	call := func(fn string, in any) map[string]any {
		t.Helper()
		b, _ := json.Marshal(in)
		var a map[string]any
		if err := json.Unmarshal(Call(fn, b), &a); err != nil {
			t.Fatal(err)
		}
		return a
	}
	for _, c := range goldenCases() {
		a := call(c.fn, c.in)
		ok, _ := a["ok"].(bool)
		res, _ := a["result"].(map[string]any)
		e, _ := a["error"].(map[string]any)
		switch c.name {
		case "vcard_parse":
			cards := res["cards"].([]any)
			first := cards[0].(map[string]any)
			sum := first["summary"].(map[string]any)
			if len(cards) != 2 || first["uid"] != "card-1" || sum["title"] != "Head of Sales; EMEA" || sum["hasPhoto"] != false ||
				!cards[1].(map[string]any)["summary"].(map[string]any)["hasPhoto"].(bool) {
				t.Errorf("%s: %v", c.name, res)
			}
		case "ical_validate_component", "event_update_invitation", "ics_split_invalid", "unknown_function",
			"events_expand_range":
			if ok || e["code"] == "" {
				t.Errorf("%s: want an error, got %v", c.name, a)
			}
		case "vcard_parse_invalid": // not a vCard: nothing in it
			if !ok || len(res["cards"].([]any)) != 0 {
				t.Errorf("%s: %v", c.name, a)
			}
		case "vcard_build_invalid", "event_update_invalid":
			if ok || e["code"] != "invalid" || len(e["fields"].(map[string]any)) < 2 {
				t.Errorf("%s: %v", c.name, a)
			}
		case "vcard_build_patch":
			if d := res["data"].(string); !strings.Contains(d, "X-CUSTOM:keep me") || !strings.Contains(d, "FN:Anna Changed") ||
				!strings.Contains(d, "REV:20261127T100000Z") {
				t.Errorf("%s: %s", c.name, d)
			}
		case "events_expand":
			items := res["items"].([]any)
			// Mondays and Thursdays 2-14 Nov: 2 is excluded, 5 moved; plus the trip (24-27 Oct) is outside.
			var got []string
			for _, it := range items {
				m := it.(map[string]any)
				got = append(got, m["start"].(string)+" "+m["title"].(string))
			}
			want := "2026-11-05T14:00:00Z Standup (moved), 2026-11-09T08:30:00Z Standup, 2026-11-12T08:30:00Z Standup"
			if strings.Join(got, ", ") != want {
				t.Errorf("%s: %v", c.name, got)
			}
		case "event_create":
			if d := res["data"].(string); !strings.Contains(d, "BEGIN:VTIMEZONE") || !strings.Contains(d, "DTSTART;TZID=Europe/Berlin:20261126T100000") ||
				!strings.Contains(d, "RRULE:FREQ=WEEKLY;COUNT=4") || !strings.Contains(d, "TRIGGER:-P1D") {
				t.Errorf("%s: %s", c.name, d)
			}
		case "event_create_dst_gap":
			if d := res["data"].(string); !strings.Contains(d, "DTSTART;TZID=Europe/Berlin:20270328T033000") {
				t.Errorf("%s: %s", c.name, d)
			}
		case "event_update_this":
			if d := res["data"].(string); !strings.Contains(d, "RECURRENCE-ID;TZID=Europe/Berlin:20261109T093000") ||
				!strings.Contains(d, "SUMMARY:Standup (long)") {
				t.Errorf("%s: %s", c.name, d)
			}
		case "event_delete_instance":
			if d := res["data"].(string); strings.Contains(d, "Standup (moved)") || !strings.Contains(d, "20261105T093000") {
				t.Errorf("%s: %s", c.name, d)
			}
		case "event_delete_single":
			if res["deleteAll"] != true {
				t.Errorf("%s: %v", c.name, res)
			}
		case "ics_split":
			objs := res["objects"].([]any)
			if len(objs) != 1 || res["skipped"].(float64) != 2 ||
				!strings.Contains(objs[0].(map[string]any)["data"].(string), "BEGIN:VTIMEZONE") {
				t.Errorf("%s: %v", c.name, res)
			}
		case "ics_join":
			if d := res["data"].(string); strings.Count(d, "BEGIN:VCALENDAR") != 1 || strings.Count(d, "BEGIN:VEVENT") != 3 ||
				!strings.Contains(d, "X-WR-CALNAME;VALUE=TEXT:Work") {
				t.Errorf("%s: %s", c.name, d)
			}
		default:
			if !ok {
				t.Errorf("%s: %v", c.name, a)
			}
		}
	}
}
