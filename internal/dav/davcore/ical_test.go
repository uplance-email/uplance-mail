package davcore

import (
	"strings"
	"testing"
	"time"
)

func expandText(t *testing.T, ics string, from, to time.Time, loc *time.Location) []Occ {
	t.Helper()
	cal, err := DecodeCal([]byte(strings.ReplaceAll(ics, "\n", "\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	walk := NewRecurBudget(time.Now().Add(MaxRecurTime))
	out, err := Expand(cal, from, to, loc, walk)
	if err != nil {
		t.Fatal(err)
	}
	SortOccs(out)
	return out
}

const calHead = "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//t//EN\n"

// A weekly 10:00 Berlin meeting stays at 10:00 local time across the end of
// daylight saving time (25 October 2026): 08:00 UTC before, 09:00 after.
func TestExpandAcrossDST(t *testing.T) {
	berlin, _ := time.LoadLocation("Europe/Berlin")
	ics := calHead + "BEGIN:VEVENT\nUID:w\nDTSTAMP:20261001T000000Z\nDTSTART;TZID=Europe/Berlin:20261015T100000\n" +
		"DTEND;TZID=Europe/Berlin:20261015T110000\nRRULE:FREQ=WEEKLY;COUNT=4\nEXDATE;TZID=Europe/Berlin:20261029T100000\nSUMMARY:Weekly\nEND:VEVENT\nEND:VCALENDAR\n"
	out := expandText(t, ics, time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), time.UTC)
	var got []string
	for _, o := range out {
		got = append(got, o.start.UTC().Format("01-02T15:04")+"/"+o.end.Sub(o.start).String())
		if l := o.start.In(berlin); l.Hour() != 10 {
			t.Errorf("local hour %v", l)
		}
	}
	want := "10-15T08:00/1h0m0s 10-22T08:00/1h0m0s 11-05T09:00/1h0m0s"
	if strings.Join(got, " ") != want {
		t.Fatalf("got %v, want %s", got, want)
	}
}

// All-day events are whole days in the viewer's zone, also on the day the
// clocks change, and a daily all-day series yields one date per day.
func TestExpandAllDay(t *testing.T) {
	berlin, _ := time.LoadLocation("Europe/Berlin")
	ics := calHead + "BEGIN:VEVENT\nUID:a\nDTSTAMP:20261001T000000Z\nDTSTART;VALUE=DATE:20261024\nDTEND;VALUE=DATE:20261025\n" +
		"RRULE:FREQ=DAILY;UNTIL=20261026\nSUMMARY:Trip\nEND:VEVENT\nEND:VCALENDAR\n"
	out := expandText(t, ics, time.Date(2026, 10, 20, 0, 0, 0, 0, berlin), time.Date(2026, 10, 30, 0, 0, 0, 0, berlin), berlin)
	var got []string
	for _, o := range out {
		if !o.allDay {
			t.Fatal("not all-day")
		}
		got = append(got, o.start.Format(apiDateLayout)+".."+o.end.Format(apiDateLayout))
	}
	if strings.Join(got, " ") != "2026-10-24..2026-10-25 2026-10-25..2026-10-26 2026-10-26..2026-10-27" {
		t.Fatalf("got %v", got)
	}
	// A single all-day event without DTEND lasts one day; one outside the
	// range is not listed.
	ics = calHead + "BEGIN:VEVENT\nUID:b\nDTSTAMP:20261001T000000Z\nDTSTART;VALUE=DATE:20261025\nSUMMARY:x\nEND:VEVENT\nEND:VCALENDAR\n"
	if out := expandText(t, ics, time.Date(2026, 10, 25, 0, 0, 0, 0, berlin), time.Date(2026, 10, 26, 0, 0, 0, 0, berlin), berlin); len(out) != 1 ||
		out[0].end.Format(apiDateLayout) != "2026-10-26" {
		t.Fatalf("single: %+v", out)
	}
	if out := expandText(t, ics, time.Date(2026, 10, 26, 0, 0, 0, 0, berlin), time.Date(2026, 10, 27, 0, 0, 0, 0, berlin), berlin); len(out) != 0 {
		t.Fatalf("outside: %+v", out)
	}
}

// Overrides replace their instance, cancelled ones hide it, comma lists of
// EXDATE work, and sub-daily rules only show their first instance.
func TestExpandOverridesAndLimits(t *testing.T) {
	ics := calHead + "BEGIN:VEVENT\nUID:o\nDTSTAMP:20261001T000000Z\nDTSTART:20261102T090000Z\nDURATION:PT30M\n" +
		"RRULE:FREQ=DAILY\nEXDATE:20261104T090000Z,20261105T090000Z\nSUMMARY:Standup\nEND:VEVENT\n" +
		"BEGIN:VEVENT\nUID:o\nDTSTAMP:20261001T000000Z\nRECURRENCE-ID:20261103T090000Z\nDTSTART:20261103T150000Z\nDTEND:20261103T153000Z\nSUMMARY:Moved\nEND:VEVENT\n" +
		"BEGIN:VEVENT\nUID:o\nDTSTAMP:20261001T000000Z\nRECURRENCE-ID:20261106T090000Z\nDTSTART:20261106T090000Z\nSTATUS:CANCELLED\nEND:VEVENT\nEND:VCALENDAR\n"
	out := expandText(t, ics, time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC), time.Date(2026, 11, 8, 0, 0, 0, 0, time.UTC), time.UTC)
	var got []string
	for _, o := range out {
		s, _ := o.comp.Props.Text("SUMMARY")
		got = append(got, o.start.Format("02T15:04")+" "+s)
	}
	if strings.Join(got, ", ") != "02T09:00 Standup, 03T15:00 Moved, 07T09:00 Standup" {
		t.Fatalf("got %v", got)
	}
	ics = calHead + "BEGIN:VEVENT\nUID:s\nDTSTAMP:20261001T000000Z\nDTSTART:20261102T090000Z\nRRULE:FREQ=SECONDLY;INTERVAL=2;BYSECOND=1\nEND:VEVENT\nEND:VCALENDAR\n"
	if out := expandText(t, ics, time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 11, 8, 0, 0, 0, 0, time.UTC), time.UTC); len(out) != 1 {
		t.Fatalf("secondly: %d", len(out))
	}
}

func TestVTimezone(t *testing.T) {
	berlin, _ := time.LoadLocation("Europe/Berlin")
	tz := VTimezone(berlin, 2026)
	if len(tz.Children) != 2 {
		t.Fatalf("children %d", len(tz.Children))
	}
	var rules []string
	for _, c := range tz.Children {
		rules = append(rules, c.Name+" "+c.Props.Get("DTSTART").Value+" "+c.Props.Get("RRULE").Value+" "+c.Props.Get("TZOFFSETTO").Value)
	}
	s := strings.Join(rules, " | ")
	if !strings.Contains(s, "DAYLIGHT 20260329T020000 FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU +0200") ||
		!strings.Contains(s, "STANDARD 20261025T030000 FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU +0100") {
		t.Fatalf("rules: %s", s)
	}
	tokyo, _ := time.LoadLocation("Asia/Tokyo")
	if tz := VTimezone(tokyo, 2026); len(tz.Children) != 1 || tz.Children[0].Props.Get("TZOFFSETTO").Value != "+0900" {
		t.Fatalf("tokyo: %+v", tz.Children)
	}
}

func TestUnescapeURIs(t *testing.T) {
	in := "BEGIN:VCARD\r\nPHOTO:data:image/png;base64\\,AAAA\r\nNOTE:a\\, b\r\nitem1.URL:https://x/?a=1\\,2\r\nEND:VCARD\r\n"
	got := string(UnescapeURIs([]byte(in)))
	if !strings.Contains(got, "PHOTO:data:image/png;base64,AAAA") || !strings.Contains(got, `NOTE:a\, b`) ||
		!strings.Contains(got, "item1.URL:https://x/?a=1,2") {
		t.Fatal(got)
	}
}
