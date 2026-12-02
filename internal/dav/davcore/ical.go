//lint:file-ignore ST1005 the repeat-rule errors are shown to the user as sentences

package davcore

// iCalendar: expanding recurring events into occurrences for display,
// writing the few properties the web app edits into an object while keeping
// every other property and component as it was, and VTIMEZONE generation.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // browser time zones (IANA names) on every platform, also in WebAssembly

	"github.com/emersion/go-ical"
	"github.com/teambition/rrule-go"
)

const (
	dateLayout      = "20060102"
	localLayout     = "20060102T150405"
	utcLayout       = "20060102T150405Z"
	maxOccurrences  = 1000 // per event and query
	maxRangeDays    = 400  // longest range one event query may ask for
	apiDateLayout   = "2006-01-02"
	apiLocalLayout  = "2006-01-02T15:04"
	apiLocalSeconds = "2006-01-02T15:04:05"
)

// MaxRecurWalk is how many occurrences of one recurring component a query
// may step through, and MaxRecurTime how long one request may spend on all
// of them (one step can take a while: a rule whose BY parts rarely match is
// stepped through period by period up to the year 9999). Rules start near
// the queried range (skipTo), so only rules with very many instances in it,
// or COUNT rules with BY parts that began long ago, come near the limits.
// Past either, CalDAV counts the component as inside the time range (the
// client gets too much rather than too little) and the JSON API reports the
// event as incomplete; both log it.
const (
	MaxRecurWalk = 100000
	MaxRecurTime = 5 * time.Second
)

// RecurBudget is what one component has left of MaxRecurWalk, and of the
// request's MaxRecurTime.
type RecurBudget struct {
	Steps int
	Until time.Time
	Cut   bool // the budget ran out, or maxOccurrences was reached
}

// NewRecurBudget is a full budget for one component of a request that
// must be done by deadline.
func NewRecurBudget(deadline time.Time) *RecurBudget {
	return &RecurBudget{Steps: MaxRecurWalk, Until: deadline}
}

// Step takes one step from the budget; false once it is spent.
func (b *RecurBudget) Step() bool {
	if b.Steps <= 0 || !time.Now().Before(b.Until) {
		b.Cut = true
		return false
	}
	b.Steps--
	return true
}

// Occ is one occurrence of an event in a queried range.
type Occ struct {
	comp      *ical.Component // the master VEVENT or the override for this instance
	start     time.Time
	end       time.Time
	allDay    bool
	recurring bool      // part of a series (master with a rule, or an override)
	override  bool      // comp has a RECURRENCE-ID
	recurID   time.Time // original start of the instance (zero when not recurring)
}

// DecodeCal reads one VCALENDAR.
func DecodeCal(data []byte) (*ical.Calendar, error) {
	if err := CheckNesting(data); err != nil {
		return nil, err
	}
	cal, err := ical.NewDecoder(bytes.NewReader(data)).Decode()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidData, err)
	}
	return cal, nil
}

// EncodeCal writes cal with every raw line break escaped (safeProps).
func EncodeCal(cal *ical.Calendar) ([]byte, error) {
	safeProps(cal.Component)
	var b bytes.Buffer
	if err := ical.NewEncoder(&b).Encode(cal); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidData, err)
	}
	return b.Bytes(), nil
}

// ValidateObject checks a calendar object resource (RFC 4791 section 4.1):
// no METHOD, one component type besides VTIMEZONE, one UID. It returns the
// component type and the UID. It is caldav.ValidateCalendarObject (go-webdav),
// here so that the browser build does not pull in an HTTP client.
func ValidateObject(cal *ical.Calendar) (comp, uid string, err error) {
	if prop := cal.Props.Get(ical.PropMethod); prop != nil {
		return "", "", fmt.Errorf("calendar resource must not specify METHOD property")
	}
	for _, c := range cal.Children {
		if c.Name != ical.CompTimezone {
			if comp == "" {
				comp = c.Name
			}
			if comp != c.Name {
				return "", "", fmt.Errorf("conflicting event types in calendar: %s, %s", comp, c.Name)
			}
		}
		cuid, err := c.Props.Text(ical.PropUID)
		if err != nil {
			return "", "", fmt.Errorf("error checking component UID: %v", err)
		}
		if uid == "" {
			uid = cuid
		}
		if cuid != "" && uid != cuid {
			return "", "", fmt.Errorf("conflicting UID values in calendar: %s, %s", uid, cuid)
		}
	}
	return comp, uid, nil
}

// safeProps keeps line breaks and other control characters out of the raw
// property values of c and its children. Prop.Value is the escaped form:
// SetText turns LF into \n and escapes \ ; and , but leaves a CR as it is,
// which go-ical then refuses to encode (and other writers would emit as a
// line end). A raw line break becomes \n, other control characters but tab
// are dropped; in parameters, both become spaces.
func safeProps(c *ical.Component) {
	for name, ps := range c.Props {
		for i := range ps {
			p := &ps[i]
			v := strings.ReplaceAll(MultiLine(p.Value), "\n", `\n`)
			p.Value = v
			for k, vs := range p.Params {
				for j := range vs {
					vs[j] = OneLine(vs[j])
				}
				p.Params[k] = vs
			}
		}
		c.Props[name] = ps
	}
	for _, child := range c.Children {
		safeProps(child)
	}
}

// IsDate reports whether a DTSTART-like property holds a date (all-day).
func IsDate(p *ical.Prop) bool {
	if p == nil {
		return false
	}
	if v := p.Params.Get(ical.ParamValue); v != "" {
		return strings.EqualFold(v, string(ical.ValueDate))
	}
	return len(p.Value) == len(dateLayout)
}

// PropTime parses one date or date-time value of p (floating times and dates
// in loc).
func PropTime(p *ical.Prop, value string, loc *time.Location) (time.Time, error) {
	value = strings.TrimSpace(value)
	switch {
	case len(value) == len(dateLayout):
		return time.ParseInLocation(dateLayout, value, loc)
	case strings.HasSuffix(value, "Z"):
		return time.ParseInLocation(utcLayout, value, time.UTC)
	}
	if tzid := p.Params.Get(ical.ParamTimezoneID); tzid != "" {
		if l, err := LoadZone(tzid); err == nil {
			loc = l
		}
	}
	return time.ParseInLocation(localLayout, value, loc)
}

// LoadZone resolves a TZID. Besides IANA names it accepts the common
// "/mozilla.org/.../Europe/Berlin" style prefixes.
func LoadZone(tzid string) (*time.Location, error) {
	tzid = strings.Trim(tzid, `"`)
	if strings.EqualFold(tzid, "Local") { // the server's zone: means nothing to anyone else
		return nil, fmt.Errorf("unknown time zone %q", tzid)
	}
	if l, err := time.LoadLocation(tzid); err == nil {
		return l, nil
	}
	parts := strings.Split(tzid, "/")
	for i := 1; i < len(parts)-1; i++ {
		if l, err := time.LoadLocation(strings.Join(parts[i:], "/")); err == nil {
			return l, nil
		}
	}
	return nil, fmt.Errorf("unknown time zone %q", tzid)
}

// PropTimes parses every value of a list property (EXDATE, RDATE).
func PropTimes(p *ical.Prop, loc *time.Location) ([]time.Time, error) {
	var out []time.Time
	for _, v := range strings.Split(p.Value, ",") {
		if strings.Contains(v, "/") { // PERIOD values are not supported
			continue
		}
		t, err := PropTime(p, v, loc)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}

// Span is the start, end and all-day flag of one VEVENT.
func Span(c *ical.Component, loc *time.Location) (start, end time.Time, allDay bool, err error) {
	sp := c.Props.Get(ical.PropDateTimeStart)
	if sp == nil {
		return start, end, false, fmt.Errorf("%w: DTSTART missing", ErrInvalidData)
	}
	allDay = IsDate(sp)
	if start, err = PropTime(sp, sp.Value, loc); err != nil {
		return
	}
	switch ep, dp := c.Props.Get(ical.PropDateTimeEnd), c.Props.Get(ical.PropDuration); {
	case ep != nil:
		end, err = PropTime(ep, ep.Value, loc)
	case dp != nil:
		var d time.Duration
		if d, err = dp.Duration(); err == nil {
			if allDay {
				end = start.AddDate(0, 0, int(d/(24*time.Hour)))
			} else {
				end = start.Add(d)
			}
		}
	case allDay:
		end = start.AddDate(0, 0, 1)
	default:
		end = start
	}
	if err == nil && end.Before(start) {
		end = start
	}
	return
}

// Length is the duration of an occurrence: whole days for all-day events (so
// DST changes do not make them 23 or 25 hours long), else the exact length.
type Length struct {
	days int
	d    time.Duration
}

// LengthOf is the length of an occurrence from start to end.
func LengthOf(start, end time.Time, allDay bool) Length {
	if allDay {
		y1, m1, d1 := start.Date()
		y2, m2, d2 := end.Date()
		days := int(time.Date(y2, m2, d2, 0, 0, 0, 0, time.UTC).Sub(time.Date(y1, m1, d1, 0, 0, 0, 0, time.UTC)).Hours() / 24)
		return Length{days: max(days, 1)}
	}
	return Length{d: end.Sub(start)}
}

// After is the end of an occurrence that starts at t.
func (l Length) After(t time.Time) time.Time {
	if l.days > 0 {
		return t.AddDate(0, 0, l.days)
	}
	return t.Add(l.d)
}

// Before is the earliest start of an occurrence that may still reach t.
func (l Length) Before(t time.Time) time.Time {
	if l.days > 0 {
		return t.AddDate(0, 0, -l.days)
	}
	return t.Add(-l.d)
}

// Overlaps reports whether [start, end) overlaps [from, to); an instant
// (end not after start) counts when it lies inside.
func Overlaps(start, end, from, to time.Time) bool {
	if !end.After(start) {
		return !start.Before(from) && start.Before(to)
	}
	return start.Before(to) && end.After(from)
}

// Recurrence builds the rule set of a master VEVENT (nil when it has no
// RRULE). Instances that start before notBefore are not needed: the rule is
// fast-forwarded to shortly before it (skipTo), so a series that began
// decades ago is not stepped through instance by instance. EXDATE and RDATE
// lists are read here and not by go-ical, which fails on comma-separated
// values.
func Recurrence(c *ical.Component, start, notBefore time.Time, loc *time.Location) (*rrule.Set, rrule.Frequency, error) {
	rp := c.Props.Get(ical.PropRecurrenceRule)
	if rp == nil {
		return nil, 0, nil
	}
	opt, err := rrule.StrToROption(rp.Value)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", ErrInvalidData, err)
	}
	opt.Dtstart = start
	if _, err := rrule.NewRRule(*opt); err != nil {
		return nil, 0, fmt.Errorf("%w: %v", ErrInvalidData, err)
	}
	set := &rrule.Set{}
	// set.DTStart is not called: it would rebuild the rule from DTSTART.
	if o, used := skipTo(*opt, notBefore); !used {
		r, err := rrule.NewRRule(o)
		if err != nil {
			return nil, 0, fmt.Errorf("%w: %v", ErrInvalidData, err)
		}
		set.RRule(r)
	}
	for _, p := range c.Props[ical.PropExceptionDates] {
		ts, err := PropTimes(&p, loc)
		if err != nil {
			continue
		}
		for _, t := range ts {
			set.ExDate(t)
		}
	}
	for _, p := range c.Props[ical.PropRecurrenceDates] {
		ts, err := PropTimes(&p, loc)
		if err != nil {
			continue
		}
		for _, t := range ts {
			set.RDate(t)
		}
	}
	return set, opt.Freq, nil
}

var rruleWeekdays = [...]rrule.Weekday{rrule.SU, rrule.MO, rrule.TU, rrule.WE, rrule.TH, rrule.FR, rrule.SA}

// skipTo moves the start of a DAILY to YEARLY rule (opt.Dtstart is DTSTART)
// forward by whole intervals to a period that begins at least one interval
// before notBefore. The instances from there on stay the same:
//   - the BY parts rrule-go derives from DTSTART (the day of the month, the
//     weekday, the time of day) are written out first, and the new start is
//     the first day of its period at midnight, local time, so the periods
//     keep their alignment and wall-clock times stay put across DST;
//   - a COUNT is reduced by the instances skipped. That number is only known
//     in closed form for rules without BY parts; other COUNT rules are not
//     moved and are walked from DTSTART.
//
// used reports a COUNT that runs out before the new start.
func skipTo(opt rrule.ROption, notBefore time.Time) (_ rrule.ROption, used bool) {
	start := opt.Dtstart
	if !start.Before(notBefore) {
		return opt, false
	}
	byParts := len(opt.Bysetpos) + len(opt.Bymonth) + len(opt.Bymonthday) + len(opt.Byyearday) + len(opt.Byweekno) +
		len(opt.Byweekday) + len(opt.Byhour) + len(opt.Byminute) + len(opt.Bysecond) + len(opt.Byeaster)
	if opt.Count > 0 && byParts > 0 {
		return opt, false
	}
	n := max(opt.Interval, 1)
	loc := start.Location()
	sy, sm, sd := start.Date()
	nb := notBefore.In(loc)
	ty, tm := nb.Year(), nb.Month()
	var units int // whole frequency units from the start's period to notBefore's
	switch opt.Freq {
	case rrule.DAILY:
		units = CivilDays(start, nb)
	case rrule.WEEKLY:
		units = CivilDays(start, nb) / 7
	case rrule.MONTHLY:
		units = (ty-sy)*12 + int(tm-sm)
	case rrule.YEARLY:
		units = ty - sy
	default:
		return opt, false
	}
	k := units/n - 1 // intervals skipped; one is kept as a margin
	if k <= 0 {
		return opt, false
	}
	if len(opt.Byweekno)+len(opt.Byyearday)+len(opt.Bymonthday)+len(opt.Byweekday)+len(opt.Byeaster) == 0 {
		switch opt.Freq {
		case rrule.YEARLY:
			if len(opt.Bymonth) == 0 {
				opt.Bymonth = []int{int(sm)}
			}
			opt.Bymonthday = []int{sd}
		case rrule.MONTHLY:
			opt.Bymonthday = []int{sd}
		case rrule.WEEKLY:
			opt.Byweekday = []rrule.Weekday{rruleWeekdays[start.Weekday()]}
		}
	}
	if len(opt.Byhour) == 0 {
		opt.Byhour = []int{start.Hour()}
	}
	if len(opt.Byminute) == 0 {
		opt.Byminute = []int{start.Minute()}
	}
	if len(opt.Bysecond) == 0 {
		opt.Bysecond = []int{start.Second()}
	}
	if opt.Count > 0 {
		if opt.Count -= skippedInstances(opt.Freq, start, k, n); opt.Count <= 0 {
			return opt, true
		}
	}
	skip := k * n
	switch opt.Freq {
	case rrule.DAILY:
		opt.Dtstart = time.Date(sy, sm, sd+skip, 0, 0, 0, 0, loc)
	case rrule.WEEKLY:
		opt.Dtstart = time.Date(sy, sm, sd+7*skip, 0, 0, 0, 0, loc)
	case rrule.MONTHLY:
		opt.Dtstart = time.Date(sy, sm+time.Month(skip), 1, 0, 0, 0, 0, loc)
	case rrule.YEARLY:
		opt.Dtstart = time.Date(sy+skip, 1, 1, 0, 0, 0, 0, loc)
	}
	return opt, false
}

// skippedInstances counts the instances of a rule without BY parts in its
// first k intervals of n units: one per interval, except that a monthly rule
// on the 29th to 31st skips the months without that day, and a yearly rule
// on 29 February the years without it.
func skippedInstances(freq rrule.Frequency, start time.Time, k, n int) int {
	y, m, d := start.Date()
	switch {
	case freq == rrule.MONTHLY && d > 28:
		c := 0
		for j := 0; j < k; j++ {
			if daysIn(y, m+time.Month(j*n)) >= d {
				c++
			}
		}
		return c
	case freq == rrule.YEARLY && m == time.February && d == 29:
		c := 0
		for j := 0; j < k; j++ {
			if daysIn(y+j*n, time.February) == 29 {
				c++
			}
		}
		return c
	}
	return k
}

// daysIn is the number of days of a month (m may be past December).
func daysIn(y int, m time.Month) int {
	return time.Date(y, m+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

// CivilDays counts the calendar days from a's date to b's.
func CivilDays(a, b time.Time) int {
	da := time.Date(a.Year(), a.Month(), a.Day(), 0, 0, 0, 0, time.UTC)
	db := time.Date(b.Year(), b.Month(), b.Day(), 0, 0, 0, 0, time.UTC)
	return int((db.Unix() - da.Unix()) / 86400) // not Sub: a Duration ends after 292 years
}

// instKey identifies an instance by its original start: the date for all-day
// series, the instant otherwise.
func instKey(t time.Time, allDay bool) string {
	if allDay {
		return t.Format(apiDateLayout)
	}
	return strconv.FormatInt(t.Unix(), 10)
}

// Expand lists the occurrences of the VEVENTs of cal that overlap [from, to).
// Floating times and dates are read in loc.
func Expand(cal *ical.Calendar, from, to time.Time, loc *time.Location, walk *RecurBudget) ([]Occ, error) {
	var master *ical.Component
	var overrides []*ical.Component
	for _, c := range cal.Children {
		if c.Name != ical.CompEvent {
			continue
		}
		if c.Props.Get(ical.PropRecurrenceID) != nil {
			overrides = append(overrides, c)
		} else if master == nil {
			master = c
		}
	}
	var out []Occ
	overridden := map[string]bool{}
	for _, c := range overrides {
		rp := c.Props.Get(ical.PropRecurrenceID)
		rid, err := PropTime(rp, rp.Value, loc)
		if err != nil {
			continue
		}
		overridden[instKey(rid, IsDate(rp))] = true
		if st, _ := c.Props.Text(ical.PropStatus); strings.EqualFold(st, "CANCELLED") {
			continue
		}
		s, e, allDay, err := Span(c, loc)
		if err != nil {
			continue
		}
		if Overlaps(s, e, from, to) {
			out = append(out, Occ{comp: c, start: s, end: e, allDay: allDay, recurring: true, override: true, recurID: rid})
		}
	}
	if master == nil {
		return out, nil
	}
	start, end, allDay, err := Span(master, loc)
	if err != nil {
		return out, err
	}
	l := LengthOf(start, end, allDay)
	set, freq, err := Recurrence(master, start, l.Before(from), loc)
	if err != nil {
		return out, err
	}
	if set == nil {
		if Overlaps(start, end, from, to) {
			out = append(out, Occ{comp: master, start: start, end: end, allDay: allDay})
		}
		return out, nil
	}
	if freq == rrule.HOURLY || freq == rrule.MINUTELY || freq == rrule.SECONDLY {
		// rrule-go can loop on such rules within a single step (see the
		// CalDAV time range test in internal/dav). Only the first instance
		// is shown.
		if Overlaps(start, end, from, to) && !overridden[instKey(start, allDay)] {
			out = append(out, Occ{comp: master, start: start, end: end, allDay: allDay, recurring: true, recurID: start})
		}
		return out, nil
	}
	next := set.Iterator()
	for n := 0; walk.Step(); {
		t, ok := next()
		if !ok || !t.Before(to) {
			break
		}
		e := l.After(t)
		if overridden[instKey(t, allDay)] || !Overlaps(t, e, from, to) {
			continue
		}
		if n == maxOccurrences {
			walk.Cut = true
			break
		}
		out = append(out, Occ{comp: master, start: t, end: e, allDay: allDay, recurring: true, recurID: t})
		n++
	}
	return out, nil
}

// SafeExpand is Expand that survives a panic inside rrule-go on hostile data.
func SafeExpand(cal *ical.Calendar, from, to time.Time, loc *time.Location, walk *RecurBudget) (o []Occ, err error) {
	defer func() {
		if recover() != nil {
			o, err = nil, ErrInvalidData
		}
	}()
	return Expand(cal, from, to, loc, walk)
}

// SortOccs orders occurrences by start.
func SortOccs(o []Occ) {
	sort.SliceStable(o, func(i, j int) bool { return o[i].start.Before(o[j].start) })
}

// ---------------------------------------------------------------- writing

// setWhen writes a DTSTART/DTEND/RECURRENCE-ID/EXDATE-like property: a date
// for all-day events, UTC for UTC, else the local time with its TZID.
func setWhen(c *ical.Component, name string, t time.Time, allDay bool) {
	p := ical.NewProp(name)
	switch {
	case allDay:
		p.SetValueType(ical.ValueDate)
		p.Value = t.Format(dateLayout)
	case t.Location() == time.UTC:
		p.Value = t.UTC().Format(utcLayout)
	default:
		p.Params.Set(ical.ParamTimezoneID, t.Location().String())
		p.Value = t.Format(localLayout)
	}
	c.Props.Set(p)
}

// whenLike formats t the way ref (the master's DTSTART) is written, which is
// what RECURRENCE-ID and EXDATE values must match.
func whenLike(ref *ical.Prop, name string, t time.Time) ical.Prop {
	p := ical.NewProp(name)
	switch {
	case IsDate(ref):
		p.SetValueType(ical.ValueDate)
		p.Value = t.Format(dateLayout)
	case strings.HasSuffix(ref.Value, "Z"):
		p.Value = t.UTC().Format(utcLayout)
	case ref.Params.Get(ical.ParamTimezoneID) != "":
		tzid := ref.Params.Get(ical.ParamTimezoneID)
		if l, err := LoadZone(tzid); err == nil {
			t = t.In(l)
		}
		p.Params.Set(ical.ParamTimezoneID, tzid)
		p.Value = t.Format(localLayout)
	default:
		p.Value = t.Format(localLayout)
	}
	return *p
}

// ensureTimezone adds a VTIMEZONE for loc to cal unless one with its TZID is
// already there. year picks the transitions written as the zone's rules.
func ensureTimezone(cal *ical.Calendar, loc *time.Location, year int) {
	if loc == time.UTC || loc.String() == "Local" {
		return
	}
	for _, c := range cal.Children {
		if c.Name == ical.CompTimezone {
			if id, _ := c.Props.Text(ical.PropTimezoneID); id == loc.String() {
				return
			}
		}
	}
	tz := VTimezone(loc, year)
	// VTIMEZONEs go first, as most clients write them.
	cal.Children = append([]*ical.Component{tz}, cal.Children...)
}

func offsetStr(sec int) string {
	sign := "+"
	if sec < 0 {
		sign, sec = "-", -sec
	}
	return fmt.Sprintf("%s%02d%02d", sign, sec/3600, sec/60%60)
}

// VTimezone describes loc as an RFC 5545 VTIMEZONE: one STANDARD and one
// DAYLIGHT sub-component with yearly rules taken from the transitions in
// year, or a single STANDARD for zones without daylight saving time.
func VTimezone(loc *time.Location, year int) *ical.Component {
	tz := ical.NewComponent(ical.CompTimezone)
	tz.Props.SetText(ical.PropTimezoneID, loc.String())
	type trans struct {
		at       time.Time
		from, to int
		name     string
	}
	var ts []trans
	day := time.Date(year, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 366 && day.Year() == year; i++ {
		next := day.Add(24 * time.Hour)
		_, o1 := day.In(loc).Zone()
		_, o2 := next.In(loc).Zone()
		if o1 != o2 {
			lo, hi := day, next
			for hi.Sub(lo) > time.Minute {
				mid := lo.Add(hi.Sub(lo) / 2)
				if _, o := mid.In(loc).Zone(); o == o1 {
					lo = mid
				} else {
					hi = mid
				}
			}
			name, _ := hi.In(loc).Zone()
			ts = append(ts, trans{at: hi.Truncate(time.Minute), from: o1, to: o2, name: name})
		}
		day = next
	}
	sub := func(kind string, from, to int, name string, start time.Time, rule string) {
		c := ical.NewComponent(kind)
		c.Props.Set(&ical.Prop{Name: ical.PropDateTimeStart, Params: ical.Params{}, Value: start.Format(localLayout)})
		c.Props.Set(&ical.Prop{Name: ical.PropTimezoneOffsetFrom, Params: ical.Params{}, Value: offsetStr(from)})
		c.Props.Set(&ical.Prop{Name: ical.PropTimezoneOffsetTo, Params: ical.Params{}, Value: offsetStr(to)})
		if name != "" && !strings.HasPrefix(name, "+") && !strings.HasPrefix(name, "-") {
			c.Props.SetText(ical.PropTimezoneName, name)
		}
		if rule != "" {
			c.Props.Set(&ical.Prop{Name: ical.PropRecurrenceRule, Params: ical.Params{}, Value: rule})
		}
		tz.Children = append(tz.Children, c)
	}
	if len(ts) != 2 {
		name, off := time.Date(year, 1, 1, 12, 0, 0, 0, loc).Zone()
		sub(ical.CompTimezoneStandard, off, off, name, time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC), "")
		return tz
	}
	days := []string{"SU", "MO", "TU", "WE", "TH", "FR", "SA"}
	for _, t := range ts {
		wall := t.at.Add(time.Duration(t.from) * time.Second).UTC() // local time before the change
		n := (wall.Day()-1)/7 + 1
		if wall.Day()+7 > time.Date(wall.Year(), wall.Month()+1, 0, 0, 0, 0, 0, time.UTC).Day() {
			n = -1
		}
		rule := fmt.Sprintf("FREQ=YEARLY;BYMONTH=%d;BYDAY=%d%s", int(wall.Month()), n, days[wall.Weekday()])
		kind := ical.CompTimezoneStandard
		if t.to > t.from {
			kind = ical.CompTimezoneDaylight
		}
		sub(kind, t.from, t.to, t.name, wall, rule)
	}
	return tz
}

// cloneComp deep-copies a component (an override starts as a copy of the
// master).
func cloneComp(c *ical.Component) *ical.Component {
	n := ical.NewComponent(c.Name)
	for k, ps := range c.Props {
		cp := make([]ical.Prop, len(ps))
		for i, p := range ps {
			cp[i] = ical.Prop{Name: p.Name, Value: p.Value, Params: ical.Params{}}
			for pk, pv := range p.Params {
				cp[i].Params[pk] = append([]string(nil), pv...)
			}
		}
		n.Props[k] = cp
	}
	for _, ch := range c.Children {
		n.Children = append(n.Children, cloneComp(ch))
	}
	return n
}

// reminders are the VALARMs of an event, as minutes before its start (only
// alarms relative to the start; others are kept but not shown).
func reminders(c *ical.Component) []int {
	out := []int{}
	for _, a := range c.Children {
		if a.Name != ical.CompAlarm {
			continue
		}
		tp := a.Props.Get(ical.PropTrigger)
		if tp == nil || strings.EqualFold(tp.Params.Get(ical.ParamValue), "DATE-TIME") ||
			strings.EqualFold(tp.Params.Get("RELATED"), "END") {
			continue
		}
		d, err := tp.Duration()
		if err != nil || d > 0 {
			continue
		}
		out = append(out, int(-d/time.Minute))
	}
	sort.Ints(out)
	return out
}

// setReminders replaces the event's alarms with display alarms minutes
// before its start.
func setReminders(c *ical.Component, mins []int, title string) {
	kept := c.Children[:0]
	for _, ch := range c.Children {
		if ch.Name != ical.CompAlarm {
			kept = append(kept, ch)
		}
	}
	c.Children = kept
	for _, m := range mins {
		a := ical.NewComponent(ical.CompAlarm)
		a.Props.SetText(ical.PropAction, "DISPLAY")
		a.Props.Set(&ical.Prop{Name: ical.PropTrigger, Params: ical.Params{}, Value: triggerValue(m)})
		a.Props.SetText(ical.PropDescription, title)
		c.Children = append(c.Children, a)
	}
}

func triggerValue(mins int) string {
	switch {
	case mins == 0:
		return "PT0S"
	case mins%(24*60) == 0:
		return "-P" + strconv.Itoa(mins/(24*60)) + "D"
	default:
		return "-PT" + strconv.Itoa(mins) + "M"
	}
}

// ValidRRule accepts the rules the web app writes: daily or slower, made of
// RFC 5545 rule parts with values in range. Its errors are meant for the
// user.
func ValidRRule(s string) (string, error) {
	s = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(s)), "RRULE:")
	if s == "" {
		return "", nil
	}
	if len(s) > 500 {
		return "", errors.New("The repeat rule is too long.")
	}
	seen := map[string]bool{}
	for _, part := range strings.Split(s, ";") {
		k, v, ok := strings.Cut(part, "=")
		if !ok || v == "" {
			return "", fmt.Errorf("The repeat rule part %q has no value.", part)
		}
		if seen[k] {
			return "", fmt.Errorf("The repeat rule has %s twice.", k)
		}
		seen[k] = true
		switch k {
		case "FREQ", "UNTIL", "WKST", "BYSECOND", "BYMINUTE", "BYHOUR", "BYDAY", "BYMONTHDAY", "BYYEARDAY", "BYWEEKNO", "BYMONTH", "BYSETPOS":
		case "INTERVAL", "COUNT":
			if n, err := strconv.Atoi(v); err != nil || n < 1 {
				return "", fmt.Errorf("%s must be a whole number of at least 1.", k)
			} else if k == "INTERVAL" && n > 1000 {
				return "", errors.New("INTERVAL can be at most 1000.")
			}
		default:
			return "", fmt.Errorf("The repeat rule part %s is not supported.", k)
		}
	}
	if !seen["FREQ"] {
		return "", errors.New("The repeat rule needs a FREQ.")
	}
	if seen["COUNT"] && seen["UNTIL"] {
		return "", errors.New("A repeat rule cannot have both COUNT and UNTIL.")
	}
	opt, err := rrule.StrToROption(s)
	if err != nil {
		return "", fmt.Errorf("The repeat rule is not valid: %v.", err)
	}
	switch opt.Freq {
	case rrule.DAILY, rrule.WEEKLY, rrule.MONTHLY, rrule.YEARLY:
	default:
		return "", errors.New("Events repeat daily, weekly, monthly or yearly.")
	}
	if _, err := rrule.NewRRule(*opt); err != nil {
		return "", fmt.Errorf("The repeat rule is not valid: %v.", err)
	}
	return s, nil
}

// mailAddr strips "mailto:" from an ORGANIZER/ATTENDEE value.
func mailAddr(v string) string {
	if len(v) >= 7 && strings.EqualFold(v[:7], "mailto:") {
		v = v[7:]
	}
	return strings.TrimSpace(v)
}

// ParseICal is the check of a calendar object a CalDAV client PUTs (RFC 4791
// section 4.1: one VCALENDAR, one component type, one UID, no METHOD) for a
// calendar that accepts comps (all when empty). It returns the component
// type, the UID and the parsed calendar.
func ParseICal(data []byte, comps []string) (comp, uid string, cal *ical.Calendar, err error) {
	if err := CheckNesting(data); err != nil {
		return "", "", nil, err
	}
	dec := ical.NewDecoder(bytes.NewReader(data))
	cal, err = dec.Decode()
	if err != nil {
		return "", "", nil, fmt.Errorf("%w: %v", ErrInvalidData, err)
	}
	if _, err := dec.Decode(); !errors.Is(err, io.EOF) {
		return "", "", nil, fmt.Errorf("%w: expected exactly one VCALENDAR", ErrInvalidData)
	}
	comp, uid, err = ValidateObject(cal)
	if err != nil {
		return "", "", nil, fmt.Errorf("%w: %v", ErrInvalidData, err)
	}
	if comp == "" || strings.TrimSpace(uid) == "" {
		return "", "", nil, fmt.Errorf("%w: a component with a UID is required", ErrInvalidData)
	}
	if len(comps) > 0 {
		ok := false
		for _, c := range comps {
			ok = ok || c == comp
		}
		if !ok {
			return "", "", nil, ErrComponent
		}
	}
	return comp, uid, cal, nil
}
