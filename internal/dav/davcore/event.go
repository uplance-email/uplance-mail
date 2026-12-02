package davcore

// Events as the web app's Calendar page edits them. Times: timed events go
// out as RFC 3339 instants; all-day events as dates with an exclusive end.
// Input times are wall-clock times ("2026-11-26T10:00") in the browser's
// time zone tz, which then becomes the event's TZID (with a VTIMEZONE).
// Fields the page does not edit are kept as they were.

import (
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/emersion/go-ical"
)

// Limits of the event fields, in characters.
const (
	MaxEventTitle    = 500   // an event's title (SUMMARY)
	MaxEventLocation = 1000  // its location
	MaxEventNotes    = 20000 // its notes (DESCRIPTION)
)

var (
	// ErrBadZone: tz is not an IANA time zone name.
	ErrBadZone = errors.New("dav: unknown time zone")
	// ErrBadRange: an event query's start and end are not dates or times,
	// or not in order.
	ErrBadRange = errors.New("dav: invalid range")
	// ErrRangeTooLong: an event query spans more than maxRangeDays.
	ErrRangeTooLong = errors.New("dav: the range is too long")
	// ErrBadRecurrence: a recurrenceId that does not fit the series.
	ErrBadRecurrence = errors.New("dav: invalid recurrenceId")
	// ErrInvitation: the event is organised by someone else; it can only be
	// deleted.
	ErrInvitation = errors.New("dav: invitations from others can only be deleted")
)

// Person is an ORGANIZER or ATTENDEE.
type Person struct {
	Email  string `json:"email"`
	Name   string `json:"name"`
	Status string `json:"status,omitempty"` // PARTSTAT
}

// Occurrence is one occurrence of an event as the Calendar page shows it.
type Occurrence struct {
	ID           int64    `json:"id"`
	CalendarID   int64    `json:"calendarId"`
	UID          string   `json:"uid"`
	ETag         string   `json:"etag"`
	RecurrenceID string   `json:"recurrenceId,omitempty"`
	Title        string   `json:"title"`
	Location     string   `json:"location"`
	Notes        string   `json:"notes"`
	Start        string   `json:"start"`
	End          string   `json:"end"`
	AllDay       bool     `json:"allDay"`
	TZ           string   `json:"tz,omitempty"`
	Recurring    bool     `json:"recurring"`
	Override     bool     `json:"override"`
	RRule        string   `json:"rrule"`
	Reminders    []int    `json:"reminders"`
	Status       string   `json:"status,omitempty"`
	Organizer    *Person  `json:"organizer,omitempty"`
	Attendees    []Person `json:"attendees"`
	Invitation   bool     `json:"invitation"`
}

// EventInput is an event as the Calendar page sends it.
type EventInput struct {
	CalendarID   int64   `json:"calendarId"`
	Title        string  `json:"title"`
	Location     string  `json:"location"`
	Notes        string  `json:"notes"`
	AllDay       bool    `json:"allDay"`
	Start        string  `json:"start"`
	End          string  `json:"end"`
	TZ           string  `json:"tz"`
	RRule        *string `json:"rrule"`     // nil: keep
	Reminders    *[]int  `json:"reminders"` // nil: keep
	Scope        string  `json:"scope"`     // "all" (default) or "this"
	RecurrenceID string  `json:"recurrenceId"`
	ETag         string  `json:"etag"`
}

// Parsed is a validated EventInput.
type Parsed struct {
	EventInput
	loc        *time.Location
	start, end time.Time
	rrule      *string
	reminders  *[]int
}

// Loc is the input's time zone.
func (p *Parsed) Loc() *time.Location { return p.loc }

// ZoneParam reads a tz parameter: an IANA name, "" or "UTC". The error is
// ErrBadZone.
func ZoneParam(s string) (*time.Location, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "UTC" {
		return time.UTC, nil
	}
	// Only IANA names: "Local" would be the server's zone, and become a
	// TZID no client knows.
	if len(s) > 100 || strings.EqualFold(s, "Local") {
		return nil, ErrBadZone
	}
	l, err := time.LoadLocation(s)
	if err != nil || l.String() != s {
		return nil, ErrBadZone
	}
	return l, nil
}

// ParseWhen reads an API time: a date, a wall-clock time in loc, or an
// RFC 3339 instant.
func ParseWhen(s string, loc *time.Location, allDay bool) (time.Time, error) {
	s = strings.TrimSpace(s)
	if allDay {
		if len(s) > 10 {
			s = s[:10]
		}
		return time.ParseInLocation(apiDateLayout, s, loc)
	}
	if w, err := WallClock(s); err == nil {
		return InZone(w, loc), nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return t, err
	}
	return t.In(loc), nil
}

// WallClock reads a wall-clock API time ("2026-11-26T10:00") as if in UTC.
func WallClock(s string) (time.Time, error) {
	var err error
	for _, l := range []string{apiLocalLayout, apiLocalSeconds} {
		var t time.Time
		if t, err = time.Parse(l, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, err
}

// InZone is the wall-clock time w (read as UTC) in loc. A time that does not
// exist there, skipped when the clocks went forward, is read with the UTC
// offset from before the change, as RFC 5545 (3.3.5) says: 02:30 in Berlin
// on 28 March 2027 is 03:30 CEST. (time.Date picks either side, depending on
// the zone.)
func InZone(w time.Time, loc *time.Location) time.Time {
	t := time.Date(w.Year(), w.Month(), w.Day(), w.Hour(), w.Minute(), w.Second(), 0, loc)
	if t.Hour() == w.Hour() && t.Minute() == w.Minute() && t.Day() == w.Day() {
		return t
	}
	_, before := w.Add(-24 * time.Hour).In(loc).Zone()
	return w.Add(-time.Duration(before) * time.Second).In(loc)
}

// ParseRange reads the range of an event query: dates or times in loc,
// start before end, at most maxRangeDays apart (else ErrBadRange or
// ErrRangeTooLong).
func ParseRange(start, end string, loc *time.Location) (from, to time.Time, err error) {
	from, err1 := ParseWhen(start, loc, len(start) == 10)
	to, err2 := ParseWhen(end, loc, len(end) == 10)
	if err1 != nil || err2 != nil || !to.After(from) {
		return from, to, ErrBadRange
	}
	if to.Sub(from) > maxRangeDays*24*time.Hour {
		return from, to, ErrRangeTooLong
	}
	return from, to, nil
}

// Validate checks an event input. The error is ErrBadZone for a bad tz,
// else FieldErrors.
func (in *EventInput) Validate() (*Parsed, error) {
	p := &Parsed{EventInput: *in}
	bad := map[string]string{}
	p.Title, p.Location = Clean(in.Title, MaxEventTitle), Clean(in.Location, MaxEventLocation)
	p.Notes = strings.TrimSpace(MultiLine(in.Notes))
	if utf8.RuneCountInString(p.Notes) > MaxEventNotes {
		bad["notes"] = "The notes are too long."
	}
	loc, err := ZoneParam(in.TZ)
	if err != nil {
		return nil, err
	}
	p.loc = loc
	if p.start, err = ParseWhen(in.Start, loc, in.AllDay); err != nil {
		bad["start"] = "Enter a valid start."
	}
	if p.end, err = ParseWhen(in.End, loc, in.AllDay); err != nil {
		if in.AllDay {
			p.end = p.start.AddDate(0, 0, 1)
		} else {
			p.end = p.start.Add(time.Hour)
		}
	}
	if !in.AllDay {
		// A start skipped by a DST change moves forward by the gap (InZone);
		// the end moves with it, so the event keeps the length it was given.
		ws, err1 := WallClock(strings.TrimSpace(in.Start))
		we, err2 := WallClock(strings.TrimSpace(in.End))
		if err1 == nil && err2 == nil && we.After(ws) && p.start.Format(apiLocalSeconds) != ws.Format(apiLocalSeconds) {
			p.end = p.start.Add(we.Sub(ws))
		}
	}
	if in.AllDay && !p.end.After(p.start) {
		p.end = p.start.AddDate(0, 0, 1)
	}
	if p.end.Before(p.start) {
		bad["end"] = "The end is before the start."
	} else if p.end.Sub(p.start) > 366*24*time.Hour {
		bad["end"] = "An event can last at most a year."
	}
	if in.RRule != nil {
		r, err := ValidRRule(*in.RRule)
		if err != nil {
			bad["rrule"] = err.Error()
		}
		p.rrule = &r
	}
	if in.Reminders != nil {
		if len(*in.Reminders) > 5 {
			bad["reminders"] = "At most five reminders."
		}
		for _, m := range *in.Reminders {
			if m < 0 || m > 4*7*24*60 {
				bad["reminders"] = "Reminders are 0 minutes to 4 weeks before."
			}
		}
		p.reminders = in.Reminders
	}
	switch in.Scope {
	case "", "all", "this":
	default:
		bad["scope"] = `scope is "all" or "this".`
	}
	if err := fieldErrors(bad); err != nil {
		return nil, err
	}
	return p, nil
}

// ---------------------------------------------------------------- reading

func instString(t time.Time, allDay bool) string {
	if allDay {
		return t.Format(apiDateLayout)
	}
	return t.UTC().Format(time.RFC3339)
}

func person(p *ical.Prop) Person {
	return Person{Email: mailAddr(p.Value), Name: p.Params.Get(ical.ParamCommonName), Status: p.Params.Get(ical.ParamParticipationStatus)}
}

// ObjectRef names the stored object an occurrence belongs to.
type ObjectRef struct {
	ID         int64  `json:"id"`
	CalendarID int64  `json:"calendarId"`
	UID        string `json:"uid"`
	ETag       string `json:"etag"`
}

// OccurrenceOf describes one occurrence of the object o. me is the signed-in
// address (an event organised by someone else is an invitation, shown
// read-only).
func OccurrenceOf(o ObjectRef, master *ical.Component, x Occ, me string) Occurrence {
	c := x.comp
	text := func(name string) string { s, _ := c.Props.Text(name); return s }
	d := Occurrence{ID: o.ID, CalendarID: o.CalendarID, UID: o.UID, ETag: o.ETag, Title: text(ical.PropSummary),
		Location: text(ical.PropLocation), Notes: text(ical.PropDescription), AllDay: x.allDay, Recurring: x.recurring,
		Override: x.override, Reminders: reminders(c), Status: strings.ToUpper(text(ical.PropStatus)), Attendees: []Person{},
		Start: instString(x.start, x.allDay), End: instString(x.end, x.allDay)}
	if x.recurring {
		d.RecurrenceID = instString(x.recurID, x.allDay)
	}
	if master != nil {
		if p := master.Props.Get(ical.PropRecurrenceRule); p != nil {
			d.RRule = p.Value
		}
	}
	if sp := c.Props.Get(ical.PropDateTimeStart); sp != nil {
		d.TZ = sp.Params.Get(ical.ParamTimezoneID)
	}
	if p := c.Props.Get(ical.PropOrganizer); p != nil {
		org := person(p)
		org.Status = ""
		d.Organizer = &org
		d.Invitation = org.Email != "" && !strings.EqualFold(org.Email, me)
	}
	for _, p := range c.Props[ical.PropAttendee] {
		d.Attendees = append(d.Attendees, person(&p))
	}
	return d
}

// Occurrences lists the occurrences of one stored event object in [from,
// to), in order. walk.Cut reports that some may be missing.
func Occurrences(o ObjectRef, cal *ical.Calendar, from, to time.Time, loc *time.Location, walk *RecurBudget, me string) []Occurrence {
	occs, _ := SafeExpand(cal, from, to, loc, walk)
	master := MasterOf(cal)
	SortOccs(occs)
	out := make([]Occurrence, 0, len(occs))
	for _, x := range occs {
		out = append(out, OccurrenceOf(o, master, x, me))
	}
	return out
}

// MasterOf is the VEVENT without RECURRENCE-ID, else the first VEVENT.
func MasterOf(cal *ical.Calendar) *ical.Component {
	var first *ical.Component
	for _, c := range cal.Children {
		if c.Name != ical.CompEvent {
			continue
		}
		if c.Props.Get(ical.PropRecurrenceID) == nil {
			return c
		}
		if first == nil {
			first = c
		}
	}
	return first
}

// SortOccurrences orders occurrences of several events by start (all-day
// ones at midnight UTC of their date).
func SortOccurrences(d []Occurrence) {
	key := func(x Occurrence) string {
		if x.AllDay {
			return x.Start + "T00:00:00Z"
		}
		return x.Start
	}
	sort.SliceStable(d, func(i, j int) bool { return key(d[i]) < key(d[j]) })
}

// ---------------------------------------------------------------- writing

// applyText sets or removes a text property.
func applyText(c *ical.Component, name, v string) {
	if v == "" {
		c.Props.Del(name)
		return
	}
	c.Props.SetText(name, v)
}

// stamp records a change: DTSTAMP and LAST-MODIFIED now, SEQUENCE + 1.
func stamp(c *ical.Component, now time.Time) {
	now = now.UTC()
	c.Props.SetDateTime(ical.PropDateTimeStamp, now)
	c.Props.SetDateTime(ical.PropLastModified, now)
	seq := 0
	if p := c.Props.Get(ical.PropSequence); p != nil {
		seq, _ = strconv.Atoi(strings.TrimSpace(p.Value))
	}
	c.Props.Set(&ical.Prop{Name: ical.PropSequence, Params: ical.Params{}, Value: strconv.Itoa(seq + 1)})
}

// applyEvent writes the edited fields into one VEVENT. times is false when
// the start and end stay as they were.
func applyEvent(cal *ical.Calendar, c *ical.Component, p *Parsed, times bool, now time.Time) {
	applyText(c, ical.PropSummary, p.Title)
	applyText(c, ical.PropLocation, p.Location)
	applyText(c, ical.PropDescription, p.Notes)
	if times {
		c.Props.Del(ical.PropDuration)
		start, end := p.start, p.end
		if !p.AllDay {
			ensureTimezone(cal, p.loc, start.Year())
		}
		setWhen(c, ical.PropDateTimeStart, start, p.AllDay)
		setWhen(c, ical.PropDateTimeEnd, end, p.AllDay)
	}
	if p.reminders != nil {
		setReminders(c, *p.reminders, p.Title)
	}
	stamp(c, now)
}

// NewEvent makes the calendar object of a new event.
func NewEvent(uid string, p *Parsed, now time.Time) *ical.Calendar {
	cal := ical.NewCalendar()
	cal.Props.SetText(ical.PropVersion, "2.0")
	cal.Props.SetText(ical.PropProductID, icsProdID)
	ev := ical.NewComponent(ical.CompEvent)
	ev.Props.SetText(ical.PropUID, uid)
	ev.Props.SetDateTime(ical.PropCreated, now.UTC())
	ev.Props.Set(&ical.Prop{Name: ical.PropSequence, Params: ical.Params{}, Value: "-1"}) // stamp makes it 0
	cal.Children = append(cal.Children, ev)
	applyEvent(cal, ev, p, true, now)
	if p.rrule != nil && *p.rrule != "" {
		ev.Props.Set(&ical.Prop{Name: ical.PropRecurrenceRule, Params: ical.Params{}, Value: *p.rrule})
	}
	return cal
}

// instanceOf finds the override for the instance rid among cal's VEVENTs.
func instanceOf(cal *ical.Calendar, rid time.Time, allDay bool, loc *time.Location) *ical.Component {
	for _, c := range cal.Children {
		rp := c.Props.Get(ical.PropRecurrenceID)
		if c.Name != ical.CompEvent || rp == nil {
			continue
		}
		if t, err := PropTime(rp, rp.Value, loc); err == nil && instKey(t, IsDate(rp)) == instKey(rid, allDay) {
			return c
		}
	}
	return nil
}

// recurID reads an API recurrenceId against the master's DTSTART.
func recurID(s string, master *ical.Component, loc *time.Location) (time.Time, bool, error) {
	sp := master.Props.Get(ical.PropDateTimeStart)
	if sp == nil {
		return time.Time{}, false, ErrInvalidData
	}
	allDay := IsDate(sp)
	if allDay {
		t, err := time.ParseInLocation(apiDateLayout, strings.TrimSpace(s), loc)
		return t, true, err
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(s))
	return t, false, err
}

// UpdateEvent applies an edit of the event cal, which lives in calendar
// calendarID; me is the signed-in address. Scope "this" with a recurrenceId
// edits one occurrence of a series (as an override), else the whole event.
// Errors: ErrInvalidData (the object cannot be read), ErrInvitation,
// ErrBadRecurrence, FieldErrors.
func UpdateEvent(cal *ical.Calendar, p *Parsed, me string, calendarID int64, now time.Time) error {
	master := MasterOf(cal)
	if master == nil {
		return ErrInvalidData
	}
	if org := master.Props.Get(ical.PropOrganizer); org != nil {
		if e := mailAddr(org.Value); e != "" && !strings.EqualFold(e, me) {
			return ErrInvitation
		}
	}
	recurring := master.Props.Get(ical.PropRecurrenceRule) != nil || master.Props.Get(ical.PropRecurrenceID) != nil
	target := master
	var rid time.Time
	var ridAllDay, haveRid bool
	if recurring && p.RecurrenceID != "" {
		var err error
		if rid, ridAllDay, err = recurID(p.RecurrenceID, master, p.loc); err != nil {
			return ErrBadRecurrence
		}
		haveRid = true
	}
	// One occurrence cannot live in another calendar than its series (a
	// series is one calendar object): the whole series moves, or nothing.
	if p.Scope == "this" && haveRid && master.Props.Get(ical.PropRecurrenceRule) != nil && p.CalendarID != 0 && p.CalendarID != calendarID {
		return FieldErrors{"calendarId": "A single occurrence cannot be moved to another calendar; move the whole series instead."}
	}
	// The instance as it is now: what "unchanged times" is measured against.
	curStart, curEnd, curAllDay, err := Span(master, p.loc)
	if err != nil {
		return err
	}
	if haveRid {
		if ov := instanceOf(cal, rid, ridAllDay, p.loc); ov != nil {
			curStart, curEnd, curAllDay, _ = Span(ov, p.loc)
			if p.Scope == "this" {
				target = ov
			}
		} else {
			l := LengthOf(curStart, curEnd, curAllDay)
			curStart, curEnd = rid, l.After(rid)
		}
	}
	times := !(curAllDay == p.AllDay && curStart.Equal(p.start) && curEnd.Equal(p.end))
	if p.Scope == "this" && haveRid && master.Props.Get(ical.PropRecurrenceRule) != nil {
		if target == master {
			ov := cloneComp(master)
			for _, k := range []string{ical.PropRecurrenceRule, ical.PropRecurrenceDates, ical.PropExceptionDates} {
				ov.Props.Del(k)
			}
			ref := master.Props.Get(ical.PropDateTimeStart)
			rp := whenLike(ref, ical.PropRecurrenceID, rid)
			st := whenLike(ref, ical.PropDateTimeStart, curStart)
			en := whenLike(ref, ical.PropDateTimeEnd, curEnd)
			ov.Props.Del(ical.PropDuration)
			ov.Props.Set(&rp)
			ov.Props.Set(&st)
			ov.Props.Set(&en)
			cal.Children = append(cal.Children, ov)
			target = ov
		}
		applyEvent(cal, target, p, times, now)
		return nil
	}
	if haveRid && times {
		// "All events" edited from one instance: move the series by the
		// same number of days, to the new time of day.
		shiftSeries(cal, master, rid, p)
	}
	applyEvent(cal, master, p, times && !haveRid, now)
	if p.rrule != nil {
		if *p.rrule == "" {
			master.Props.Del(ical.PropRecurrenceRule)
		} else {
			master.Props.Set(&ical.Prop{Name: ical.PropRecurrenceRule, Params: ical.Params{}, Value: *p.rrule})
		}
	}
	return nil
}

// shiftSeries moves a series edited from the instance rid: every start
// (DTSTART, EXDATE, RECURRENCE-ID) moves by the same number of days and to
// the new time of day, so exceptions keep pointing at their instances.
func shiftSeries(cal *ical.Calendar, master *ical.Component, rid time.Time, p *Parsed) {
	loc := p.loc
	ns := p.start.In(loc)
	o := rid.In(loc)
	days := CivilDays(o, ns)
	move := func(t time.Time) time.Time {
		t = t.In(loc)
		if p.AllDay {
			return time.Date(t.Year(), t.Month(), t.Day()+days, 0, 0, 0, 0, loc)
		}
		return time.Date(t.Year(), t.Month(), t.Day()+days, ns.Hour(), ns.Minute(), ns.Second(), 0, loc)
	}
	ms, _, _, err := Span(master, loc)
	if err != nil {
		return
	}
	l := LengthOf(p.start, p.end, p.AllDay)
	newStart := move(ms)
	master.Props.Del(ical.PropDuration)
	if !p.AllDay {
		ensureTimezone(cal, loc, newStart.Year())
	}
	setWhen(master, ical.PropDateTimeStart, newStart, p.AllDay)
	setWhen(master, ical.PropDateTimeEnd, l.After(newStart), p.AllDay)
	ref := master.Props.Get(ical.PropDateTimeStart)
	var ex []ical.Prop
	for _, e := range master.Props[ical.PropExceptionDates] {
		ts, err := PropTimes(&e, loc)
		if err != nil {
			continue
		}
		for _, t := range ts {
			ex = append(ex, whenLike(ref, ical.PropExceptionDates, move(t)))
		}
	}
	if len(ex) > 0 {
		master.Props[ical.PropExceptionDates] = ex
	}
	for _, c := range cal.Children {
		rp := c.Props.Get(ical.PropRecurrenceID)
		if c.Name != ical.CompEvent || rp == nil {
			continue
		}
		if t, err := PropTime(rp, rp.Value, loc); err == nil {
			np := whenLike(ref, ical.PropRecurrenceID, move(t))
			c.Props.Set(&np)
		}
	}
}

// IsSeries reports whether the event cal repeats (its master has an RRULE):
// only then can one occurrence be deleted on its own.
func IsSeries(cal *ical.Calendar) bool {
	master := MasterOf(cal)
	return master != nil && master.Props.Get(ical.PropRecurrenceRule) != nil
}

// DeleteInstance removes the occurrence recurrenceID from the series cal:
// its override goes, and an EXDATE hides it. The error is ErrBadRecurrence.
func DeleteInstance(cal *ical.Calendar, recurrenceID string, loc *time.Location, now time.Time) error {
	master := MasterOf(cal)
	if master == nil {
		return ErrInvalidData
	}
	rid, allDay, err := recurID(recurrenceID, master, loc)
	if err != nil {
		return ErrBadRecurrence
	}
	if ov := instanceOf(cal, rid, allDay, loc); ov != nil {
		kept := cal.Children[:0]
		for _, ch := range cal.Children {
			if ch != ov {
				kept = append(kept, ch)
			}
		}
		cal.Children = kept
	}
	ex := whenLike(master.Props.Get(ical.PropDateTimeStart), ical.PropExceptionDates, rid)
	master.Props.Add(&ex)
	stamp(master, now)
	return nil
}
