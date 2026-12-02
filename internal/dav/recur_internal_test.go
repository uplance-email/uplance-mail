package dav

import (
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-ical"
	"github.com/emersion/go-webdav/caldav"

	"uplancemail/internal/dav/davcore"
)

const calHead = "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//t//EN\n"

// CalDAV time ranges: a series from 1950 is found in 2026 in a few steps,
// an occurrence that began before the range but reaches into it counts, and
// a COUNT series that ended does not.
func TestInRangeOldSeries(t *testing.T) {
	match := func(ics string, from, to time.Time) (bool, int) {
		t.Helper()
		walk := davcore.NewRecurBudget(time.Now().Add(time.Minute))
		f := caldav.CompFilter{Name: ical.CompCalendar, Comps: []caldav.CompFilter{{Name: ical.CompEvent, Start: from, End: to}}}
		ok := matchCal(f, []byte(strings.ReplaceAll(ics, "\n", "\r\n")), walk)
		return ok, davcore.MaxRecurWalk - walk.Steps
	}
	ev := func(start, end, rule string) string {
		return calHead + "BEGIN:VEVENT\nUID:i\nDTSTAMP:20261001T000000Z\nDTSTART:" + start + "\nDTEND:" + end + "\nRRULE:" + rule + "\nSUMMARY:x\nEND:VEVENT\nEND:VCALENDAR\n"
	}
	from, to := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC), time.Date(2026, 11, 10, 13, 0, 0, 0, time.UTC)
	if ok, steps := match(ev("19500101T110000Z", "19500101T123000Z", "FREQ=DAILY"), from, to); !ok || steps > 10 {
		t.Fatalf("daily since 1950: %v in %d steps", ok, steps)
	}
	if ok, _ := match(ev("19500101T090000Z", "19500101T100000Z", "FREQ=DAILY"), from, to); ok {
		t.Fatal("an instance outside the range matched")
	}
	if ok, _ := match(ev("19500101T110000Z", "19500101T123000Z", "FREQ=DAILY;COUNT=1000"), from, to); ok {
		t.Fatal("an ended COUNT series matched")
	}
}

// A wall-clock time skipped by DST is read with the offset from before the
// change (RFC 5545), in every zone: time.Date alone gives 01:30 EST in New
