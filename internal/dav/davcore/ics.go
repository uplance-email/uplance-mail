package davcore

// Calendar files: a whole calendar as one .ics file (export), and an .ics
// file split into calendar objects (import). Each UID becomes one calendar
// object: the master with its overrides and the VTIMEZONEs they use.

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/emersion/go-ical"
	"github.com/teambition/rrule-go"
)

const (
	MaxCalImportBytes  = 10 << 20 // an .ics file (the JSON body around it may be a little larger)
	MaxCalImportEvents = 5000     // events (UIDs) in one import
	maxImportErrors    = 100      // errors listed in one answer; the rest are counted
	icsProdID          = "-//Uplance Mail//Calendar//EN"
)

// ErrImportTooMany: the file has more than MaxCalImportEvents events.
var ErrImportTooMany = errors.New("dav: too many events in the file")

// ICSParts encodes cal and splits it into the VCALENDAR's first lines (BEGIN
// and its properties) and its components, without the closing END line.
// Property values hold no raw line breaks (safeProps), so the first line
// that begins with "BEGIN:" after the first is the first component.
func ICSParts(cal *ical.Calendar) (head, body []byte, err error) {
	data, err := EncodeCal(cal)
	if err != nil {
		return nil, nil, err
	}
	data = data[:len(data)-len("END:VCALENDAR\r\n")]
	i := strings.Index(string(data), "\r\nBEGIN:")
	if i < 0 {
		return data, nil, nil
	}
	return data[:i+2], data[i+2:], nil
}

// ICSFileName is a download name from a calendar's or event's name.
func ICSFileName(name, def string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		switch {
		case r == ' ' || r == '-' || r == '_':
			b.WriteByte('-')
		case r < 0x80 && (r >= 'a' && r <= 'z' || r >= '0' && r <= '9'), r >= 0x80 && r != 0xFFFD:
			b.WriteRune(r)
		}
		if b.Len() > 80 {
			break
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		s = def
	}
	return s + ".ics"
}

// ---------------------------------------------------------------- export

// ExportTail ends an exported calendar.
const ExportTail = "END:VCALENDAR\r\n"

// ExportHead is the start of a calendar exported as one VCALENDAR.
func ExportHead(displayName string) ([]byte, error) {
	head := ical.NewCalendar()
	head.Props.SetText(ical.PropVersion, "2.0")
	head.Props.SetText(ical.PropProductID, icsProdID)
	head.Props.SetText(ical.PropCalendarScale, "GREGORIAN")
	if displayName != "" {
		head.Props.SetText("X-WR-CALNAME", displayName)
	}
	head.Children = []*ical.Component{ical.NewComponent("X-PLACEHOLDER")}
	h, _, err := ICSParts(head)
	return h, err
}

// ExportBody is the components of one stored object for an exported
// calendar, without the VTIMEZONEs already written (zones, which it
// updates). nil when there is nothing to write: an object stored before the
// checks it would now fail is left out.
func ExportBody(data []byte, zones map[string]bool) []byte {
	cal, err := DecodeCal(data)
	if err != nil {
		return nil
	}
	var kept []*ical.Component
	for _, ch := range cal.Children {
		if ch.Name == ical.CompTimezone {
			id, _ := ch.Props.Text(ical.PropTimezoneID)
			if zones[id] {
				continue
			}
			zones[id] = true
		}
		kept = append(kept, ch)
	}
	if len(kept) == 0 {
		return nil
	}
	cal.Props = ical.Props{}
	cal.Props.SetText(ical.PropVersion, "2.0")
	cal.Props.SetText(ical.PropProductID, icsProdID)
	cal.Children = kept
	_, body, err := ICSParts(cal)
	if err != nil {
		return nil
	}
	return body
}

// JoinICS writes stored objects as one VCALENDAR.
func JoinICS(w io.Writer, displayName string, objects [][]byte) error {
	h, err := ExportHead(displayName)
	if err != nil {
		return err
	}
	if _, err := w.Write(h); err != nil {
		return err
	}
	zones := map[string]bool{}
	for _, o := range objects {
		if _, err := w.Write(ExportBody(o, zones)); err != nil {
			return err
		}
	}
	_, err = io.WriteString(w, ExportTail)
	return err
}

// ---------------------------------------------------------------- import

// ImportError is one event of an imported file that was not stored.
type ImportError struct {
	UID    string `json:"uid,omitempty"`
	Title  string `json:"title,omitempty"`
	Code   string `json:"code"`   // for the web app to say in the user's language
	Reason string `json:"reason"` // the same in English
}

// ImportResult counts what an import did.
type ImportResult struct {
	Imported   int           `json:"imported"`
	Updated    int           `json:"updated"`
	Skipped    int           `json:"skipped"`
	Errors     []ImportError `json:"errors"`
	MoreErrors int           `json:"moreErrors"` // errors not listed (beyond maxImportErrors)
}

// Fail counts an event that was skipped, and lists it while the list is
// short.
func (res *ImportResult) Fail(uid, title, code, reason string) {
	res.Skipped++
	if len(res.Errors) >= maxImportErrors {
		res.MoreErrors++
		return
	}
	res.Errors = append(res.Errors, ImportError{UID: LimitStr(uid, 200), Title: LimitStr(title, 200), Code: code, Reason: reason})
}

// ICSGroup is the components of one UID in an imported file.
type ICSGroup struct {
	UID    string
	ProdID string
	Comps  []*ical.Component
}

// Title is the summary of the group's master (or first) component.
func (g *ICSGroup) Title() string {
	for _, c := range g.Comps {
		if c.Props.Get(ical.PropRecurrenceID) == nil {
			s, _ := c.Props.Text(ical.PropSummary)
			return s
		}
	}
	if len(g.Comps) > 0 {
		s, _ := g.Comps[0].Props.Text(ical.PropSummary)
		return s
	}
	return ""
}

// ReadICS reads every VCALENDAR of an .ics file and groups its events, to-dos
// and journal entries by UID. A component without a UID gets one (unless it
// changes one occurrence: that cannot be matched to its series). It fails
// when the file has more than MaxCalImportEvents UIDs (ErrImportTooMany) or
// nothing readable (ErrInvalidData).
func ReadICS(data []byte, res *ImportResult) (groups []*ICSGroup, zones map[string]*ical.Component, err error) {
	if err := CheckNesting(data); err != nil {
		return nil, nil, err
	}
	dec := ical.NewDecoder(strings.NewReader(string(data)))
	zones = map[string]*ical.Component{}
	byUID := map[string]*ICSGroup{}
	read := 0
	for {
		cal, err := dec.Decode()
		if errors.Is(err, io.EOF) {
			// go-ical also ends with io.EOF in the middle of a component.
			if read > 0 && calendarsIn(data) > read {
				res.Fail("", "", "unreadable", "The end of the file is cut off.")
			}
			break
		}
		if err != nil {
			if read == 0 {
				return nil, nil, fmt.Errorf("%w: %v", ErrInvalidData, err)
			}
			res.Fail("", "", "unreadable", "The rest of the file could not be read: "+LimitStr(err.Error(), 200))
			break
		}
		read++
		prodID, _ := cal.Props.Text(ical.PropProductID)
		for _, ch := range cal.Children {
			switch ch.Name {
			case ical.CompTimezone:
				if id, _ := ch.Props.Text(ical.PropTimezoneID); id != "" && zones[id] == nil {
					zones[id] = ch
				}
				continue
			case ical.CompEvent, ical.CompToDo, ical.CompJournal:
			default:
				continue // VFREEBUSY, X- components: nothing a calendar stores
			}
			uid, _ := ch.Props.Text(ical.PropUID)
			uid = strings.TrimSpace(uid)
			if uid == "" {
				if ch.Props.Get(ical.PropRecurrenceID) != nil {
					s, _ := ch.Props.Text(ical.PropSummary)
					res.Fail("", s, "no_uid", "A changed occurrence has no UID.")
					continue
				}
				uid = NewUID()
				ch.Props.SetText(ical.PropUID, uid)
			}
			g := byUID[uid]
			if g == nil {
				if len(groups) == MaxCalImportEvents {
					return nil, nil, ErrImportTooMany
				}
				g = &ICSGroup{UID: uid, ProdID: prodID}
				byUID[uid] = g
				groups = append(groups, g)
			}
			g.Comps = append(g.Comps, ch)
		}
	}
	if read == 0 {
		return nil, nil, fmt.Errorf("%w: no VCALENDAR", ErrInvalidData)
	}
	return groups, zones, nil
}

// calendarsIn counts the lines that begin a VCALENDAR.
func calendarsIn(data []byte) int {
	n := 0
	for _, l := range strings.Split(string(data), "\n") {
		if strings.EqualFold(strings.TrimSpace(l), "BEGIN:VCALENDAR") {
			n++
		}
	}
	return n
}

// CheckImported applies the event form's field limits and checks that what
// the calendar view reads (start, end, repeat rule) can be read. It returns
// an error code and reason, or "".
func CheckImported(comps []*ical.Component) (code, reason string) {
	for _, c := range comps {
		for _, f := range []struct {
			prop, what string
			n          int
		}{{ical.PropSummary, "title", MaxEventTitle}, {ical.PropLocation, "location", MaxEventLocation}, {ical.PropDescription, "notes", MaxEventNotes}} {
			if s, err := c.Props.Text(f.prop); err == nil && utf8.RuneCountInString(s) > f.n {
				return "too_long_" + f.what, "The " + f.what + " is longer than " + strconv.Itoa(f.n) + " characters."
			}
		}
		if c.Name != ical.CompEvent {
			continue
		}
		start, _, _, err := Span(c, time.UTC)
		if err != nil {
			return "invalid_time", "The start or end is not a valid date or time."
		}
		if rp := c.Props.Get(ical.PropRecurrenceRule); rp != nil {
			if len(rp.Value) > 500 {
				return "invalid_rrule", "The repeat rule is too long."
			}
			opt, err := rrule.StrToROption(rp.Value)
			if err == nil {
				opt.Dtstart = start
				_, err = rrule.NewRRule(*opt)
			}
			if err != nil {
				return "invalid_rrule", "The repeat rule is not valid: " + LimitStr(err.Error(), 200) + "."
			}
		}
	}
	return "", ""
}

// usedZones lists the TZIDs the components refer to, sorted.
func usedZones(comps []*ical.Component) []string {
	seen := map[string]bool{}
	var walk func(c *ical.Component)
	walk = func(c *ical.Component) {
		for _, ps := range c.Props {
			for _, p := range ps {
				if id := p.Params.Get(ical.ParamTimezoneID); id != "" {
					seen[id] = true
				}
			}
		}
		for _, ch := range c.Children {
			walk(ch)
		}
	}
	for _, c := range comps {
		walk(c)
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// GroupData is the calendar object an imported group becomes: its
// components and the VTIMEZONEs of the file they use, under the file's
// PRODID.
func GroupData(g *ICSGroup, zones map[string]*ical.Component) ([]byte, error) {
	cal := ical.NewCalendar()
	cal.Props.SetText(ical.PropVersion, "2.0")
	prod := strings.TrimSpace(g.ProdID)
	if prod == "" {
		prod = icsProdID
	}
	cal.Props.SetText(ical.PropProductID, prod)
	for _, id := range usedZones(g.Comps) {
		if z := zones[id]; z != nil {
			cal.Children = append(cal.Children, z)
		}
	}
	cal.Children = append(cal.Children, g.Comps...)
	return EncodeCal(cal)
}
