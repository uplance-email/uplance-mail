package davcore

import (
	"strings"
	"testing"
	"time"

	"github.com/teambition/rrule-go"
)

// bruteForce lists the instances of rule from dtstart that overlap [from, to)
// by stepping through all of them, as expand did before skipTo.
func bruteForce(t *testing.T, rule string, dtstart time.Time, length time.Duration, from, to time.Time) []string {
	t.Helper()
	opt, err := rrule.StrToROption(rule)
	if err != nil {
		t.Fatal(err)
	}
	opt.Dtstart = dtstart
	r, err := rrule.NewRRule(*opt)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	next := r.Iterator()
	for {
		x, ok := next()
		if !ok || !x.Before(to) {
			return out
		}
		if Overlaps(x, x.Add(length), from, to) {
			out = append(out, x.UTC().Format(time.RFC3339))
		}
	}
}

func starts(o []Occ) []string {
	var out []string
	for _, x := range o {
		out = append(out, x.start.UTC().Format(time.RFC3339))
	}
	return out
}

// expandRule expands one VEVENT and reports how many steps it took.
func expandRule(t *testing.T, rule, dtstart string, from, to time.Time, extra string) ([]Occ, int, bool) {
	t.Helper()
	ics := calHead + "BEGIN:VEVENT\nUID:r\nDTSTAMP:20261001T000000Z\nDTSTART;TZID=Europe/Berlin:" + dtstart + "\nDURATION:PT1H\n" +
		"RRULE:" + rule + "\n" + extra + "SUMMARY:r\nEND:VEVENT\nEND:VCALENDAR\n"
	cal, err := DecodeCal([]byte(strings.ReplaceAll(ics, "\n", "\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	walk := NewRecurBudget(time.Now().Add(MaxRecurTime))
	out, err := Expand(cal, from, to, time.UTC, walk)
	if err != nil {
		t.Fatal(err)
	}
	SortOccs(out)
	return out, MaxRecurWalk - walk.Steps, walk.Cut
}

// Rules that began long ago give the same instances as stepping through all
// of them, with a few steps: simple rules (with and without COUNT, on the
// 31st, on 29 February), BY rules, BYSETPOS and UNTIL.
func TestSkipToMatchesBruteForce(t *testing.T) {
	berlin, _ := time.LoadLocation("Europe/Berlin")
	from, to := time.Date(2026, 11, 1, 0, 0, 0, 0, berlin), time.Date(2026, 12, 1, 0, 0, 0, 0, berlin)
	far, farTo := time.Date(2028, 1, 1, 0, 0, 0, 0, berlin), time.Date(2029, 1, 1, 0, 0, 0, 0, berlin)
	for _, c := range []struct {
		rule, start string
		from, to    time.Time
		cheap       bool // no walk from DTSTART
	}{
		{"FREQ=DAILY", "19500101T093000", from, to, true},
		{"FREQ=DAILY;INTERVAL=3", "19500101T093000", from, to, true},
		{"FREQ=WEEKLY;INTERVAL=2", "19500104T100000", from, to, true},
		{"FREQ=MONTHLY", "19500131T100000", far, farTo, true},
		{"FREQ=MONTHLY;INTERVAL=5", "19500131T100000", far, farTo, true},
		{"FREQ=YEARLY", "19520229T100000", far, farTo, true},
		{"FREQ=DAILY;COUNT=28000", "19500101T093000", from, to, true},
		{"FREQ=DAILY;COUNT=27720", "19500101T093000", from, to, true},
		{"FREQ=WEEKLY;INTERVAL=3;COUNT=1400", "19500104T100000", from, to, true},
		{"FREQ=MONTHLY;COUNT=600", "19500131T100000", time.Date(2008, 1, 1, 0, 0, 0, 0, berlin), time.Date(2009, 1, 1, 0, 0, 0, 0, berlin), true},
		{"FREQ=MONTHLY;COUNT=448", "19500131T100000", time.Date(2008, 1, 1, 0, 0, 0, 0, berlin), time.Date(2009, 1, 1, 0, 0, 0, 0, berlin), true},
		{"FREQ=YEARLY;COUNT=20", "19520229T100000", far, farTo, true},
		{"FREQ=YEARLY;COUNT=19", "19520229T100000", far, farTo, true},
		{"FREQ=DAILY;UNTIL=20261115T000000Z", "19500101T093000", from, to, true},
		{"FREQ=WEEKLY;BYDAY=MO,WE,FR", "19500102T080000", from, to, true},
		{"FREQ=WEEKLY;INTERVAL=2;BYDAY=TU,TH;WKST=SU", "19500103T080000", from, to, true},
		{"FREQ=MONTHLY;BYDAY=-1FR", "19500127T170000", from, to, true},
		{"FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1", "19500131T170000", from, to, true},
		{"FREQ=YEARLY;BYMONTH=11;BYDAY=4TH", "19501123T120000", from, to, true},
		{"FREQ=DAILY;BYHOUR=8,20", "19500101T080000", from, to, true},
		{"FREQ=WEEKLY;BYDAY=MO,TH;COUNT=8000", "19500102T080000", from, to, false},
	} {
		start, _ := time.ParseInLocation(localLayout, c.start, berlin)
		want := bruteForce(t, c.rule, start, time.Hour, c.from, c.to)
		got, steps, cut := expandRule(t, c.rule, c.start, c.from, c.to, "")
		if strings.Join(starts(got), " ") != strings.Join(want, " ") {
			t.Errorf("%s from %s:\n got %v\nwant %v", c.rule, c.start, starts(got), want)
		}
		if cut || c.cheap && steps > 3*len(want)+200 {
			t.Errorf("%s: %d steps for %d instances (cut %v)", c.rule, steps, len(want), cut)
		}
	}
}

// The QA repro: four daily events since 1950 and a weekly one each keep all
// their occurrences in November 2026, in a few steps each.
func TestOldDailyEventsDoNotHideOthers(t *testing.T) {
	from, to := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	t0 := time.Now()
	for i := 0; i < 200; i++ {
		got, steps, cut := expandRule(t, "FREQ=DAILY", "19500101T090000", from, to, "")
		if len(got) != 30 || cut || steps > 100 {
			t.Fatalf("daily since 1950: %d occurrences in %d steps (cut %v)", len(got), steps, cut)
		}
	}
	if got, _, _ := expandRule(t, "FREQ=WEEKLY", "20250106T090000", from, to, ""); len(got) != 5 {
		t.Fatalf("weekly: %d", len(got))
	}
	if d := time.Since(t0); d > 2*time.Second {
		t.Fatalf("200 daily-since-1950 expansions took %s", d)
	}
}

// Wall-clock times stay put across DST for a series that began in 1990; a
// COUNT series from 1950 ends where it should; EXDATE, RDATE and overrides
// still apply after the fast-forward.
func TestSkipToKeepsDSTOverridesAndCount(t *testing.T) {
	berlin, _ := time.LoadLocation("Europe/Berlin")
	got, _, _ := expandRule(t, "FREQ=WEEKLY", "19900104T100000", time.Date(2026, 10, 15, 0, 0, 0, 0, berlin), time.Date(2026, 11, 10, 0, 0, 0, 0, berlin), "")
	if len(got) != 4 {
		t.Fatalf("weekly: %v", starts(got))
	}
	for _, o := range got {
		if l := o.start.In(berlin); l.Hour() != 10 || l.Weekday() != time.Thursday {
			t.Errorf("not Thursday 10:00 local: %v", l)
		}
	}

	// 1950-01-01 + 27759 days = 2026-01-01: the last instance of COUNT=27760.
	from, to := time.Date(2025, 12, 30, 0, 0, 0, 0, berlin), time.Date(2026, 1, 5, 0, 0, 0, 0, berlin)
	if got, _, _ := expandRule(t, "FREQ=DAILY;COUNT=27760", "19500101T090000", from, to, ""); len(got) != 3 ||
		got[2].start.In(berlin).Format(apiDateLayout) != "2026-01-01" {
		t.Fatalf("COUNT from 1950: %v", starts(got))
	}

	ics := calHead + "BEGIN:VEVENT\nUID:o\nDTSTAMP:20261001T000000Z\nDTSTART;TZID=Europe/Berlin:19500101T090000\nDURATION:PT30M\n" +
		"RRULE:FREQ=DAILY\nEXDATE;TZID=Europe/Berlin:20261104T090000,20261105T090000\nRDATE;TZID=Europe/Berlin:20261106T180000\nSUMMARY:Standup\nEND:VEVENT\n" +
		"BEGIN:VEVENT\nUID:o\nDTSTAMP:20261001T000000Z\nRECURRENCE-ID;TZID=Europe/Berlin:20261103T090000\nDTSTART;TZID=Europe/Berlin:20261103T150000\n" +
		"DTEND;TZID=Europe/Berlin:20261103T153000\nSUMMARY:Moved\nEND:VEVENT\nEND:VCALENDAR\n"
	out := expandText(t, ics, time.Date(2026, 11, 2, 0, 0, 0, 0, berlin), time.Date(2026, 11, 7, 0, 0, 0, 0, berlin), berlin)
	var s []string
	for _, o := range out {
		sum, _ := o.comp.Props.Text("SUMMARY")
		s = append(s, o.start.In(berlin).Format("02T15:04")+" "+sum)
	}
	if strings.Join(s, ", ") != "02T09:00 Standup, 03T15:00 Moved, 06T09:00 Standup, 06T18:00 Standup" {
		t.Fatalf("got %v", s)
	}
}

// A spent budget is reported (cut), not hidden; the occurrences found so far
// are kept.
func TestRecurBudgetCut(t *testing.T) {
	ics := calHead + "BEGIN:VEVENT\nUID:c\nDTSTAMP:20261001T000000Z\nDTSTART:19000101T090000Z\nRRULE:FREQ=WEEKLY;BYDAY=MO,TH;COUNT=100000\nSUMMARY:x\nEND:VEVENT\nEND:VCALENDAR\n"
	cal, err := DecodeCal([]byte(strings.ReplaceAll(ics, "\n", "\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	walk := &RecurBudget{Steps: 1000, Until: time.Now().Add(time.Minute)}
	if out, _ := Expand(cal, time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), time.UTC, walk); len(out) != 0 || !walk.Cut {
		t.Fatalf("out %d cut %v", len(out), walk.Cut)
	}
	walk = NewRecurBudget(time.Now().Add(time.Minute))
	if out, _ := Expand(cal, time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), time.UTC, walk); len(out) != 9 || walk.Cut {
		t.Fatalf("own budget: out %d cut %v", len(out), walk.Cut)
	}
}

// CalDAV time ranges: a series from 1950 is found in 2026 in a few steps,
// an occurrence that began before the range but reaches into it counts, and
// a COUNT series that ended does not.
// York but 03:30 CEST in Berlin.
func TestInZoneGap(t *testing.T) {
	for _, c := range []struct{ zone, wall, want string }{
		{"Europe/Berlin", "2027-03-28T02:30", "2027-03-28T03:30:00+02:00"},
		{"America/New_York", "2027-03-14T02:30", "2027-03-14T03:30:00-04:00"},
		{"Australia/Lord_Howe", "2026-10-04T02:15", "2026-10-04T02:45:00+11:00"},
		{"Europe/Berlin", "2026-10-25T02:30", ""}, // the hour that repeats: either is fine
		{"Europe/Berlin", "2026-11-26T10:00", "2026-11-26T10:00:00+01:00"},
	} {
		loc, _ := time.LoadLocation(c.zone)
		w, err := WallClock(c.wall)
		if err != nil {
			t.Fatal(err)
		}
		got := InZone(w, loc)
		if c.want == "" {
			if got.Format("15:04") != "02:30" {
				t.Errorf("%s %s: %s", c.zone, c.wall, got)
			}
		} else if got.Format(time.RFC3339) != c.want {
			t.Errorf("%s %s: %s, want %s", c.zone, c.wall, got.Format(time.RFC3339), c.want)
		}
	}
}
