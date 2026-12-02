package booking

import (
	"strings"
	"testing"
	"time"
)

func mustLoc(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

func utc(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func starts(ts []time.Time) string {
	out := make([]string, len(ts))
	for i, t := range ts {
		out[i] = t.UTC().Format("01-02 15:04")
	}
	return strings.Join(out, ",")
}

// weekdays is a window on every day of the week.
func everyDay(start, end int) []Window {
	var ws []Window
	for d := 0; d < 7; d++ {
		ws = append(ws, Window{Day: d, Start: start, End: end})
	}
	return ws
}

func TestSlotsBasicInZone(t *testing.T) {
	berlin := mustLoc(t, "Europe/Berlin")
	r := Rules{Loc: berlin, Duration: time.Hour, HorizonDays: 30, Windows: []Window{{Day: 1, Start: 9 * 60, End: 12 * 60}}}
	now := utc("2026-01-04T12:00:00Z") // a Sunday
	got := Slots(r, now, now, now.Add(7*24*time.Hour), nil, nil)
	// Monday 5 January, 09:00 to 12:00 CET = 08:00 to 11:00 UTC.
	if s := starts(got); s != "01-05 08:00,01-05 09:00,01-05 10:00" {
		t.Fatalf("slots = %s", s)
	}
	// The same rules in New York give other instants.
	r.Loc = mustLoc(t, "America/New_York")
	if s := starts(Slots(r, now, now, now.Add(7*24*time.Hour), nil, nil)); s != "01-05 14:00,01-05 15:00,01-05 16:00" {
		t.Fatalf("New York slots = %s", s)
	}
}

func TestSlotsStepIsDuration(t *testing.T) {
	r := Rules{Loc: time.UTC, Duration: 45 * time.Minute, HorizonDays: 30, Windows: []Window{{Day: 1, Start: 9 * 60, End: 11 * 60}}}
	now := utc("2026-01-04T12:00:00Z")
	// 09:00, 09:45; 10:30 would end at 11:15, after the window.
	if s := starts(Slots(r, now, now, now.Add(48*time.Hour), nil, nil)); s != "01-05 09:00,01-05 09:45" {
		t.Fatalf("slots = %s", s)
	}
}

func TestSlotsSpringForward(t *testing.T) {
	berlin := mustLoc(t, "Europe/Berlin")
	// Sunday 29 March 2026: 02:00 CET jumps to 03:00 CEST.
	r := Rules{Loc: berlin, Duration: time.Hour, HorizonDays: 30, Windows: []Window{
		{Day: 0, Start: 60, End: 5 * 60},      // 01:00 to 05:00 on the Sunday of the change
		{Day: 1, Start: 9 * 60, End: 10 * 60}, // Monday after: summer time
		{Day: 6, Start: 9 * 60, End: 10 * 60}, // Saturday before: winter time
	}}
	now := utc("2026-03-27T00:00:00Z")
	got := starts(Slots(r, now, now, now.Add(4*24*time.Hour), nil, nil))
	// Saturday 09:00 CET = 08:00Z; Sunday 01:00 CET = 00:00Z, 02:00 does not
	// exist, 03:00 CEST = 01:00Z, 04:00 CEST = 02:00Z; Monday 09:00 CEST = 07:00Z.
	if got != "03-28 08:00,03-29 00:00,03-29 01:00,03-29 02:00,03-30 07:00" {
		t.Fatalf("slots = %s", got)
	}
}

func TestSlotsFallBack(t *testing.T) {
	berlin := mustLoc(t, "Europe/Berlin")
	// Sunday 25 October 2026: 03:00 CEST goes back to 02:00 CET.
	r := Rules{Loc: berlin, Duration: time.Hour, HorizonDays: 30, Windows: []Window{
		{Day: 0, Start: 60, End: 4 * 60},
		{Day: 1, Start: 9 * 60, End: 10 * 60},
	}}
	now := utc("2026-10-24T00:00:00Z")
	got := Slots(r, now, now, now.Add(3*24*time.Hour), nil, nil)
	if len(got) != 4 {
		t.Fatalf("slots = %s", starts(got))
	}
	// 01:00 CEST = 23:00Z the day before; 03:00 CET = 02:00Z; the repeated
	// 02:00 gives one slot; Monday 09:00 CET = 08:00Z.
	if g := starts(got); !strings.HasPrefix(g, "10-24 23:00,") || !strings.HasSuffix(g, ",10-25 02:00,10-26 08:00") {
		t.Fatalf("slots = %s", g)
	}
	for i := 1; i < len(got); i++ {
		if !got[i-1].Before(got[i]) {
			t.Fatalf("not ascending: %s", starts(got))
		}
	}
}

func TestSlotsWindowToMidnight(t *testing.T) {
	r := Rules{Loc: time.UTC, Duration: 30 * time.Minute, HorizonDays: 30, Windows: []Window{{Day: 1, Start: 23 * 60, End: 1440}}}
	now := utc("2026-01-04T12:00:00Z")
	if s := starts(Slots(r, now, now, now.Add(3*24*time.Hour), nil, nil)); s != "01-05 23:00,01-05 23:30" {
		t.Fatalf("slots = %s", s)
	}
}

func TestSlotsBuffersAndConflicts(t *testing.T) {
	r := Rules{Loc: time.UTC, Duration: time.Hour, HorizonDays: 30, Windows: []Window{{Day: 1, Start: 8 * 60, End: 13 * 60}},
		BufferBefore: 15 * time.Minute, BufferAfter: 15 * time.Minute}
	now := utc("2026-01-04T12:00:00Z")
	busy := []Interval{{utc("2026-01-05T10:00:00Z"), utc("2026-01-05T10:30:00Z")}}
	got := starts(Slots(r, now, now, now.Add(48*time.Hour), busy, nil))
	// 08:00 free; 09:00 ends 10:00 + 15 min buffer, into the busy time;
	// 10:00 overlaps; 11:00 starts 10:45 with its buffer: free; 12:00 free.
	if got != "01-05 08:00,01-05 11:00,01-05 12:00" {
		t.Fatalf("slots = %s", got)
	}
	// An existing booking blocks with the buffers too.
	booked := []Interval{{utc("2026-01-05T12:00:00Z"), utc("2026-01-05T13:00:00Z")}}
	if got := starts(Slots(r, now, now, now.Add(48*time.Hour), busy, booked)); got != "01-05 08:00" {
		t.Fatalf("with a booking: %s", got)
	}
	// Overlapping busy intervals are merged.
	busy = append(busy, Interval{utc("2026-01-05T07:00:00Z"), utc("2026-01-05T08:20:00Z")}, Interval{utc("2026-01-05T08:10:00Z"), utc("2026-01-05T08:30:00Z")})
	if got := starts(Slots(r, now, now, now.Add(48*time.Hour), busy, nil)); got != "01-05 11:00,01-05 12:00" {
		t.Fatalf("merged busy: %s", got)
	}
}

func TestSlotsNoticeAndHorizon(t *testing.T) {
	r := Rules{Loc: time.UTC, Duration: time.Hour, HorizonDays: 1, Windows: everyDay(9*60, 12*60), Notice: 2 * time.Hour}
	now := utc("2026-01-05T08:30:00Z")
	// Notice: nothing before 10:30 today; horizon: nothing from 08:30 tomorrow.
	if got := starts(Slots(r, now, now, now.Add(10*24*time.Hour), nil, nil)); got != "01-05 11:00" {
		t.Fatalf("slots = %s", got)
	}
	r.HorizonDays, r.Notice = 2, 0
	if got := starts(Slots(r, now, now, now.Add(10*24*time.Hour), nil, nil)); got != "01-05 09:00,01-05 10:00,01-05 11:00,01-06 09:00,01-06 10:00,01-06 11:00" {
		t.Fatalf("two days: %s", got)
	}
	// The requested range limits too.
	if got := starts(Slots(r, now, utc("2026-01-06T10:00:00Z"), utc("2026-01-06T11:00:00Z"), nil, nil)); got != "01-06 10:00" {
		t.Fatalf("range: %s", got)
	}
}

func TestSlotsMaxPerDay(t *testing.T) {
	berlin := mustLoc(t, "Europe/Berlin")
	r := Rules{Loc: berlin, Duration: time.Hour, HorizonDays: 30, Windows: everyDay(9*60, 12*60), MaxPerDay: 1}
	now := utc("2026-01-04T20:00:00Z")
	booked := []Interval{{utc("2026-01-05T08:00:00Z"), utc("2026-01-05T09:00:00Z")}} // Monday 09:00 Berlin
	got := Slots(r, now, now, utc("2026-01-07T00:00:00Z"), nil, booked)
	// Monday is full; Tuesday has three.
	if s := starts(got); s != "01-06 08:00,01-06 09:00,01-06 10:00" {
		t.Fatalf("slots = %s", s)
	}
	r.MaxPerDay = 2
	if s := starts(Slots(r, now, now, utc("2026-01-06T00:00:00Z"), nil, booked)); s != "01-05 09:00,01-05 10:00" {
		t.Fatalf("cap 2: %s", s)
	}
	// The cap counts the local day: a booking at 23:30 UTC on Monday is
	// Tuesday in Berlin.
	late := []Interval{{utc("2026-01-05T23:30:00Z"), utc("2026-01-06T00:30:00Z")}}
	r.MaxPerDay = 1
	if s := starts(Slots(r, now, now, utc("2026-01-07T00:00:00Z"), nil, late)); s != "01-05 08:00,01-05 09:00,01-05 10:00" {
		t.Fatalf("local day: %s", s)
	}
}

func TestSlotFree(t *testing.T) {
	r := Rules{Loc: time.UTC, Duration: 30 * time.Minute, HorizonDays: 30, Windows: everyDay(9*60, 10*60)}
	now := utc("2026-01-05T00:00:00Z")
	if !SlotFree(r, now, utc("2026-01-05T09:30:00Z"), nil, nil) {
		t.Fatal("09:30 is a slot")
	}
	for _, s := range []string{"2026-01-05T09:15:00Z", "2026-01-05T10:00:00Z", "2026-01-04T09:00:00Z", "2026-03-05T09:00:00Z"} {
		if SlotFree(r, now, utc(s), nil, nil) {
			t.Fatalf("%s is not a slot", s)
		}
	}
	booked := []Interval{{utc("2026-01-05T09:30:00Z"), utc("2026-01-05T10:00:00Z")}}
	if SlotFree(r, now, utc("2026-01-05T09:30:00Z"), nil, booked) {
		t.Fatal("a booked slot is not free")
	}
}

func TestMergeIntervals(t *testing.T) {
	in := []Interval{
		{utc("2026-01-05T12:00:00Z"), utc("2026-01-05T13:00:00Z")},
		{utc("2026-01-05T09:00:00Z"), utc("2026-01-05T10:00:00Z")},
		{utc("2026-01-05T10:00:00Z"), utc("2026-01-05T10:30:00Z")}, // touching
		{utc("2026-01-05T12:30:00Z"), utc("2026-01-05T12:45:00Z")}, // inside
		{utc("2026-01-05T15:00:00Z"), utc("2026-01-05T15:00:00Z")}, // empty
	}
	got := MergeIntervals(in)
	if len(got) != 2 || !got[0].End.Equal(utc("2026-01-05T10:30:00Z")) || !got[1].End.Equal(utc("2026-01-05T13:00:00Z")) {
		t.Fatalf("merged = %v", got)
	}
}

func TestValidation(t *testing.T) {
	for s, ok := range map[string]bool{"anna": true, "anna-schmidt-30": true, "ab": false, "Anna": false, "-anna": false,
		"an--na": false, "anna-": false, "admin": false, "cancel": false, strings.Repeat("a", 41): false, "a_b": false} {
		if ValidSlug(s) != ok {
			t.Errorf("ValidSlug(%q) = %v", s, !ok)
		}
	}
	for name, c := range map[string]struct {
		ws   []Window
		want string
	}{
		"ok":       {[]Window{{1, 540, 720}, {1, 780, 1020}}, ""},
		"overlap":  {[]Window{{1, 540, 720}, {1, 700, 1020}}, "overlap"},
		"reverse":  {[]Window{{1, 720, 540}}, "invalid"},
		"day":      {[]Window{{7, 0, 60}}, "invalid"},
		"minutes":  {[]Window{{1, 541, 600}}, "invalid"},
		"past24h":  {[]Window{{1, 0, 1445}}, "invalid"},
		"too many": {[]Window{{2, 0, 5}, {2, 10, 15}, {2, 20, 25}, {2, 30, 35}, {2, 40, 45}, {2, 50, 55}, {2, 60, 65}}, "too_many"},
	} {
		if got := validWindows(c.ws); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	in := PageInput{Slug: " Anna ", Title: " Call\x00 me ", DurationMin: 20, TimeZone: "Mars/Base", HorizonDays: 0,
		BufferBeforeMin: 7, MaxPerDay: 51}
	f := in.normalize()
	for _, k := range []string{"durationMin", "timeZone", "horizonDays", "bufferBeforeMin", "maxPerDay"} {
		if f[k] == "" {
			t.Errorf("%s accepted", k)
		}
	}
	if f["slug"] != "" || in.Slug != "anna" || in.Title != "Call me" {
		t.Errorf("normalized: %q %q %v", in.Slug, in.Title, f)
	}
}

func TestICSAndTexts(t *testing.T) {
	ev := event{uid: "x@uplance.test", start: utc("2026-03-03T13:00:00Z"), end: utc("2026-03-03T13:30:00Z"),
		summary: "Beratung; kurz, gut", location: "Hauptstraße 1\nBerlin", description: strings.Repeat("ä", 60)}
	ics := string(ev.ics(utc("2026-03-01T00:00:00Z")))
	for _, want := range []string{"METHOD:PUBLISH\r\n", "DTSTART:20260303T130000Z\r\n", "SUMMARY:Beratung\\; kurz\\, gut\r\n",
		"LOCATION:Hauptstraße 1\\nBerlin\r\n", "STATUS:CONFIRMED\r\n"} {
		if !strings.Contains(ics, want) {
			t.Errorf("ics lacks %q:\n%s", want, ics)
		}
	}
	for _, l := range strings.Split(ics, "\r\n") {
		if len(l) > 75 {
			t.Errorf("line longer than 75 octets: %q", l)
		}
	}
	ev.cancelled = true
	if c := string(ev.ics(time.Now())); !strings.Contains(c, "METHOD:CANCEL") || !strings.Contains(c, "SEQUENCE:1") || !strings.Contains(c, "STATUS:CANCELLED") {
		t.Errorf("cancel ics:\n%s", c)
	}
	if w := when(utc("2026-03-03T13:00:00Z"), utc("2026-03-03T13:30:00Z"), "Europe/Berlin", langDE); w != "Dienstag, 3. März 2026, 14:00–14:30 Uhr (Europe/Berlin)" {
		t.Errorf("de: %s", w)
	}
	if w := when(utc("2026-07-03T13:00:00Z"), utc("2026-07-03T13:30:00Z"), "Europe/Berlin", langEN); w != "Friday, 3 July 2026, 15:00–15:30 (Europe/Berlin)" {
		t.Errorf("en: %s", w)
	}
}

// The operator's own sales booking page (docs/BILLING.md, "Custom plans")
// uses one of these words: they must stay free.
func TestSalesSlugsNotReserved(t *testing.T) {
	for _, s := range []string{"beratung", "sales", "consultation", "termin"} {
		if reservedSlugs[s] || !ValidSlug(s) {
			t.Errorf("slug %q must not be reserved", s)
		}
	}
}
