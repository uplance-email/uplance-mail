package booking

import (
	"sort"
	"time"
)

// Window is one bookable stretch of a weekday, in minutes after local
// midnight of the page's time zone (End may be 1440: up to midnight).
type Window struct {
	Day   int `json:"day"` // time.Weekday: Sunday 0 … Saturday 6
	Start int `json:"start"`
	End   int `json:"end"`
}

// Interval is a stretch of time [Start, End).
type Interval struct {
	Start, End time.Time
}

func (iv Interval) overlaps(start, end time.Time) bool {
	return iv.Start.Before(end) && start.Before(iv.End)
}

// Rules are what the slot computation needs of a page.
type Rules struct {
	Loc          *time.Location
	Duration     time.Duration
	BufferBefore time.Duration
	BufferAfter  time.Duration
	Notice       time.Duration // minimum time between now and a slot's start
	HorizonDays  int           // how far ahead a slot may start
	MaxPerDay    int           // confirmed bookings per local day; 0 = no cap
	Windows      []Window
}

// Slots returns the free slot starts within [from, to), ascending.
//
// Slots start at each window's start and then every Duration of wall-clock
// time, and must end (in elapsed time) by the window's end. Wall-clock times
// a DST change skips do not exist and give no slot; a repeated hour gives
// one. A slot is free when it starts at least Notice after now and less
// than HorizonDays after now; the slot widened by its buffers overlaps
// neither a busy interval nor a booking; and its local day has fewer than
// MaxPerDay bookings.
func Slots(r Rules, now, from, to time.Time, busy, booked []Interval) []time.Time {
	if r.Loc == nil || r.Duration <= 0 || !from.Before(to) {
		return nil
	}
	earliest := now.Add(r.Notice)
	latest := now.AddDate(0, 0, r.HorizonDays)
	if from.Before(earliest) {
		from = earliest
	}
	if to.After(latest) {
		to = latest
	}
	if !from.Before(to) {
		return nil
	}
	blocked := MergeIntervals(append(append([]Interval(nil), busy...), booked...))
	perDay := map[civilDate]int{}
	if r.MaxPerDay > 0 {
		for _, b := range booked {
			perDay[dateOf(b.Start.In(r.Loc))]++
		}
	}
	byDay := [7][]Window{}
	for _, w := range r.Windows {
		if w.Day >= 0 && w.Day < 7 {
			byDay[w.Day] = append(byDay[w.Day], w)
		}
	}
	step := int(r.Duration / time.Minute)
	var out []time.Time
	// Every local day that can hold a slot in [from, to): from the day
	// before from's local date (a window can run past midnight only up to
	// 1440, so one day back is enough for safety with odd offsets).
	d := dateOf(from.In(r.Loc)).add(-1)
	last := dateOf(to.In(r.Loc))
	for ; !last.before(d); d = d.add(1) {
		if r.MaxPerDay > 0 && perDay[d] >= r.MaxPerDay {
			continue
		}
		wd := d.weekday()
		ws := append([]Window(nil), byDay[wd]...)
		sort.Slice(ws, func(i, j int) bool { return ws[i].Start < ws[j].Start })
		for _, w := range ws {
			wEnd := d.at(w.End, r.Loc)
			for m := w.Start; m+step <= w.End; m += step {
				start := d.at(m, r.Loc)
				if !d.wallIs(start, m, r.Loc) {
					continue // skipped by a DST change
				}
				end := start.Add(r.Duration)
				if end.After(wEnd) || start.Before(from) || !start.Before(to) {
					continue
				}
				if conflicts(blocked, start.Add(-r.BufferBefore), end.Add(r.BufferAfter)) {
					continue
				}
				if n := len(out); n > 0 && !out[n-1].Before(start) {
					continue // overlapping windows of the same day
				}
				out = append(out, start)
			}
		}
	}
	return out
}

// conflicts reports whether [start, end) overlaps any of the merged
// (sorted, disjoint) intervals: only the last one starting before end can.
func conflicts(merged []Interval, start, end time.Time) bool {
	i := sort.Search(len(merged), func(i int) bool { return !merged[i].Start.Before(end) })
	return i > 0 && merged[i-1].overlaps(start, end)
}

// SlotFree reports whether start is one of the free slots.
func SlotFree(r Rules, now, start time.Time, busy, booked []Interval) bool {
	for _, s := range Slots(r, now, start, start.Add(time.Minute), busy, booked) {
		if s.Equal(start) {
			return true
		}
	}
	return false
}

// MergeIntervals sorts and joins overlapping or touching intervals; empty
// ones are dropped.
func MergeIntervals(in []Interval) []Interval {
	list := make([]Interval, 0, len(in))
	for _, iv := range in {
		if iv.Start.Before(iv.End) {
			list = append(list, iv)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Start.Before(list[j].Start) })
	out := list[:0]
	for _, iv := range list {
		if n := len(out); n > 0 && !out[n-1].End.Before(iv.Start) {
			if iv.End.After(out[n-1].End) {
				out[n-1].End = iv.End
			}
			continue
		}
		out = append(out, iv)
	}
	return out
}

// civilDate is a calendar day without a zone.
type civilDate struct {
	y int
	m time.Month
	d int
}

func dateOf(t time.Time) civilDate {
	y, m, d := t.Date()
	return civilDate{y, m, d}
}

func (c civilDate) add(days int) civilDate {
	return dateOf(time.Date(c.y, c.m, c.d+days, 12, 0, 0, 0, time.UTC))
}

func (c civilDate) before(o civilDate) bool {
	if c.y != o.y {
		return c.y < o.y
	}
	if c.m != o.m {
		return c.m < o.m
	}
	return c.d < o.d
}

func (c civilDate) weekday() int {
	return int(time.Date(c.y, c.m, c.d, 12, 0, 0, 0, time.UTC).Weekday())
}

// at is minute m after the day's local midnight, as wall-clock time.
func (c civilDate) at(m int, loc *time.Location) time.Time {
	return time.Date(c.y, c.m, c.d, 0, m, 0, 0, loc)
}

// wallIs reports whether t shows minute m of day c on the local clock (false
// when DST skipped that time).
func (c civilDate) wallIs(t time.Time, m int, loc *time.Location) bool {
	lt := t.In(loc)
	if dateOf(lt) != c {
		return m == 1440 && dateOf(lt) == c.add(1) && lt.Hour() == 0 && lt.Minute() == 0
	}
	return lt.Hour()*60+lt.Minute() == m
}
