package dav

// JSON API behind the web app's Calendar page. Every calendar and event is
// the same row CalDAV serves (dav_collections / dav_objects): the API reads
// and writes iCalendar text through putObject and deleteObject, so phones see
// web changes on their next sync and the page sees theirs (dav.changed).
//
//	GET    /api/calendar/calendars            calendars with counts and their DAV URLs
//	POST   /api/calendar/calendars            {displayName, color}
//	PATCH  /api/calendar/calendars/{id}       {displayName?, color?}
//	DELETE /api/calendar/calendars/{id}
//	GET    /api/calendar/events               ?start=&end=&tz=&calendarId=  occurrences in [start, end):
//	                                          {items, truncated, incomplete: ids of events that may miss occurrences}
//	POST   /api/calendar/events               eventInput
//	PUT    /api/calendar/events/{id}          eventInput (+ scope "all"|"this", recurrenceId, etag)
//	DELETE /api/calendar/events/{id}          ?scope=this&recurrenceId=  one instance, else the whole event
//
// What an edit does to the iCalendar object (times, recurrence, overrides,
// VTIMEZONEs) is in davcore/event.go, which the browser runs too.

import (
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-ical"

	"uplancemail/internal/dav/davcore"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

type calendarDTO struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	Description string `json:"description"`
	Color       string `json:"color"`
	Order       int64  `json:"order"`
	Count       int64  `json:"count"`
	URL         string `json:"url"`
}

type eventInput = davcore.EventInput

var colorRe = regexp.MustCompile(`^#[0-9A-Fa-f]{6}([0-9A-Fa-f]{2})?$`)

func calErr(err error) error {
	switch {
	case errors.Is(err, errTooLarge):
		return &httpapi.Error{Status: http.StatusRequestEntityTooLarge, Code: "too_large", Message: "This event is too large"}
	case errors.Is(err, errUIDConflict):
		return httpapi.Conflict("uid_conflict", "An event with this UID already exists in the calendar")
	case errors.Is(err, errPrecondition):
		return httpapi.Conflict("changed", "The event was changed elsewhere; reload and try again")
	case errors.Is(err, errInvalidData):
		return httpapi.BadRequest("invalid_ical", "The event data is not valid iCalendar")
	case errors.Is(err, errComponent):
		return httpapi.BadRequest("unsupported_component", "This calendar does not accept events")
	case errors.Is(err, davcore.ErrInvitation):
		return httpapi.Conflict("invitation", "Invitations from others can only be deleted here")
	case errors.Is(err, davcore.ErrBadRecurrence):
		return httpapi.BadRequest("invalid_recurrence", "Invalid recurrenceId")
	case errors.Is(err, davcore.ErrBadZone):
		return httpapi.BadRequest("invalid_tz", "Unknown time zone")
	case errors.Is(err, errMustSeal), errors.Is(err, errLocked):
		return httpapi.Conflict("sealed", "This event is encrypted with a key this session has not unlocked")
	}
	return apiErr(invalid(err))
}

// zoneParam reads a tz parameter (davcore.ZoneParam) for the API.
func zoneParam(s string) (*time.Location, error) {
	l, err := davcore.ZoneParam(s)
	if err != nil {
		return nil, calErr(err)
	}
	return l, nil
}

// validateEvent checks an event input for the API.
func validateEvent(in *eventInput) (*davcore.Parsed, error) {
	p, err := in.Validate()
	if err != nil {
		return nil, calErr(err)
	}
	return p, nil
}

// ---------------------------------------------------------------- calendars

func (m *module) calendarsWithCounts(r *http.Request, userID int64) ([]calendarDTO, error) {
	cals, err := m.listCollections(r.Context(), userID, kindCalendar)
	if err != nil {
		return nil, err
	}
	counts := map[int64]int64{}
	rows, err := m.st.Reader().QueryContext(r.Context(), `SELECT collection_id, COUNT(*) FROM dav_objects WHERE user_id = ? AND component = 'VEVENT'
		GROUP BY collection_id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, n int64
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		counts[id] = n
	}
	out := make([]calendarDTO, 0, len(cals))
	for _, c := range cals {
		out = append(out, m.calDTO(r, c, counts[c.ID]))
	}
	return out, rows.Err()
}

func (m *module) calDTO(r *http.Request, c *collection, n int64) calendarDTO {
	return calendarDTO{ID: c.ID, Name: c.Name, DisplayName: c.DisplayName, Description: c.Description, Color: c.Color,
		Order: c.Order, Count: n, URL: m.davURL(r, collHref(c))}
}

func (m *module) apiCalendars(w http.ResponseWriter, r *http.Request) error {
	out, err := m.calendarsWithCounts(r, httpapi.UserFrom(r.Context()).ID)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": out})
	return nil
}

type calendarInput struct {
	DisplayName *string `json:"displayName"`
	Color       *string `json:"color"`
}

func (in *calendarInput) validate(create bool) error {
	bad := map[string]string{}
	if in.DisplayName != nil || create {
		var s string
		if in.DisplayName != nil {
			s = davcore.Clean(*in.DisplayName, 200)
		}
		if s == "" {
			bad["displayName"] = "Enter a name."
		}
		in.DisplayName = &s
	}
	if in.Color != nil {
		c := strings.TrimSpace(*in.Color)
		if c != "" && !colorRe.MatchString(c) {
			bad["color"] = "Use a colour like #3B82F6."
		}
		if len(c) == 7 {
			c += "FF"
		}
		c = strings.ToUpper(c)
		in.Color = &c
	}
	if len(bad) > 0 {
		return httpapi.Invalid(bad)
	}
	return nil
}

func (m *module) apiCreateCalendar(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	var in calendarInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := in.validate(true); err != nil {
		return err
	}
	c := &collection{UserID: u.ID, Kind: kindCalendar, Name: davcore.NewUID(), DisplayName: *in.DisplayName, Color: "#3B82F6FF",
		Components: []string{"VEVENT", "VTODO"}}
	if in.Color != nil && *in.Color != "" {
		c.Color = *in.Color
	}
	if err := m.ensureDefaults(r.Context(), u.ID, kindCalendar); err != nil {
		return err
	}
	if err := m.createCollection(r.Context(), c); err != nil {
		if errors.Is(err, errLimit) {
			return httpapi.Conflict("calendar_limit", "You have reached the maximum number of calendars")
		}
		return err
	}
	httpapi.JSON(w, http.StatusCreated, m.calDTO(r, c, 0))
	return nil
}

func (m *module) apiUpdateCalendar(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var in calendarInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := in.validate(false); err != nil {
		return err
	}
	c, err := m.collectionByID(r.Context(), u.ID, kindCalendar, id)
	if err != nil {
		return err
	}
	if in.DisplayName != nil {
		c.DisplayName = *in.DisplayName
	}
	if in.Color != nil {
		c.Color = *in.Color
	}
	if err := m.saveCollectionProps(r.Context(), c); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, m.calDTO(r, c, 0))
	return nil
}

func (m *module) apiDeleteCalendar(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	c, err := m.collectionByID(r.Context(), u.ID, kindCalendar, id)
	if err != nil {
		return err
	}
	if err := m.deleteCollection(r.Context(), c); err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}

// ---------------------------------------------------------------- events

func (m *module) apiEvents(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	qv := r.URL.Query()
	loc, err := zoneParam(qv.Get("tz"))
	if err != nil {
		return err
	}
	from, to, err := davcore.ParseRange(qv.Get("start"), qv.Get("end"), loc)
	if err != nil {
		if errors.Is(err, davcore.ErrRangeTooLong) {
			return httpapi.BadRequest("invalid_range", "The range is too long")
		}
		return httpapi.BadRequest("invalid_range", "start and end must be dates or times, start before end")
	}
	cals, err := m.listCollections(r.Context(), u.ID, kindCalendar)
	if err != nil {
		return err
	}
	want := map[int64]bool{}
	for _, c := range cals {
		want[c.ID] = true
	}
	if s := qv.Get("calendarId"); s != "" {
		id, err := strconv.ParseInt(s, 10, 64)
		if err != nil || !want[id] {
			return store.ErrNotFound
		}
		want = map[int64]bool{id: true}
	}
	rows, err := m.st.Reader().QueryContext(r.Context(), `SELECT `+cols(true)+` FROM dav_objects WHERE user_id = ? AND component = 'VEVENT'
		ORDER BY id`, u.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	deadline := time.Now().Add(davcore.MaxRecurTime)
	out := []davcore.Occurrence{}
	incomplete := []int64{} // events whose occurrences may be missing (see davcore.MaxRecurWalk)
	for rows.Next() {
		o, err := scanObject(rows, true)
		if err != nil {
			return err
		}
		if !want[o.CollectionID] {
			continue
		}
		data, err := m.open(r.Context(), o)
		if err != nil {
			continue // sealed to a key this session has not unlocked
		}
		cal, err := davcore.DecodeCal(data)
		if err != nil {
			continue
		}
		walk := davcore.NewRecurBudget(deadline)
		occs := davcore.Occurrences(davcore.ObjectRef{ID: o.ID, CalendarID: o.CollectionID, UID: o.UID, ETag: o.ETag},
			cal, from, to, loc, walk, u.Email)
		if walk.Cut {
			incomplete = append(incomplete, o.ID)
			m.log.Warn("calendar: recurrence budget spent, occurrences left out", "user", u.ID, "event", o.ID)
		}
		out = append(out, occs...)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	davcore.SortOccurrences(out)
	// incomplete lists the ids of events that may have more occurrences in
	// the range than items holds; truncated says whether there are any.
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": out, "truncated": len(incomplete) > 0, "incomplete": incomplete})
	return nil
}

// eventByID resolves an event of the user's calendars.
func (m *module) eventByID(r *http.Request, userID, id int64) (*object, *collection, error) {
	o, err := scanObject(m.st.Reader().QueryRowContext(r.Context(), `SELECT `+cols(true)+` FROM dav_objects
		WHERE id = ? AND user_id = ? AND component = 'VEVENT'`, id, userID), true)
	if err != nil {
		return nil, nil, err
	}
	c, err := m.collectionByID(r.Context(), userID, kindCalendar, o.CollectionID)
	if err != nil {
		return nil, nil, err
	}
	return o, c, nil
}

func (m *module) calendarFor(r *http.Request, userID, id int64) (*collection, error) {
	if id == 0 {
		cals, err := m.listCollections(r.Context(), userID, kindCalendar)
		if err != nil {
			return nil, err
		}
		for _, c := range cals {
			if len(c.Components) == 0 || containsStr(c.Components, "VEVENT") {
				return c, nil
			}
		}
		return cals[0], nil
	}
	return m.collectionByID(r.Context(), userID, kindCalendar, id)
}

// saveCal encodes cal and stores it as name in c.
func (m *module) saveCal(r *http.Request, c *collection, name string, cal *ical.Calendar, cond putCond) (*object, error) {
	data, err := davcore.EncodeCal(cal)
	if err != nil {
		return nil, err
	}
	o, _, err := parseICal(name, data, c.Components)
	if err != nil {
		return nil, err
	}
	if _, err := m.storePlain(r.Context(), c, o, cond); err != nil {
		return nil, err
	}
	return o, nil
}

// createEventInput is an event with an optional UID of its own (a booking
// added to the calendar keeps the UID of its .ics files, so a later
// cancellation finds it).
type createEventInput struct {
	eventInput
	UID string `json:"uid"`
}

// validEventUID accepts a UID a client chose: printable ASCII, no spaces
// or slashes, at most 255 bytes.
func validEventUID(uid string) bool {
	if uid == "" || len(uid) > 255 {
		return false
	}
	for _, c := range uid {
		if c <= ' ' || c > '~' || c == '/' || c == '\\' {
			return false
		}
	}
	return true
}

func (m *module) apiCreateEvent(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	var body createEventInput
	if err := httpapi.Decode(w, r, &body); err != nil {
		return err
	}
	in := body.eventInput
	p, err := validateEvent(&in)
	if err != nil {
		return err
	}
	c, err := m.calendarFor(r, u.ID, in.CalendarID)
	if err != nil {
		return err
	}
	name := davcore.NewUID()
	uid := name
	if body.UID != "" {
		if !validEventUID(body.UID) {
			return httpapi.Invalid(map[string]string{"uid": "invalid"})
		}
		uid = body.UID
	}
	cal := davcore.NewEvent(uid, p, m.now())
	o, err := m.saveCal(r, c, name+".ics", cal, putCond{IfNoneMatch: "*"})
	if err != nil {
		return calErr(err)
	}
	httpapi.JSON(w, http.StatusCreated, map[string]any{"id": o.ID, "calendarId": c.ID, "uid": uid, "etag": o.ETag})
	return nil
}

func (m *module) apiUpdateEvent(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var in eventInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	p, err := validateEvent(&in)
	if err != nil {
		return err
	}
	o, c, err := m.eventByID(r, u.ID, id)
	if err != nil {
		return err
	}
	if in.ETag != "" && in.ETag != o.ETag {
		return calErr(errPrecondition)
	}
	data, err := m.open(r.Context(), o)
	if err != nil {
		return calErr(err)
	}
	cal, err := davcore.DecodeCal(data)
	if err != nil {
		return calErr(err)
	}
	if err := davcore.UpdateEvent(cal, p, u.Email, c.ID, m.now()); err != nil {
		return calErr(err)
	}
	saved, err := m.saveCal(r, c, o.Name, cal, putCond{IfMatch: o.ETag})
	if err != nil {
		return calErr(err)
	}
	if in.CalendarID != 0 && in.CalendarID != c.ID && in.Scope != "this" {
		dst, err := m.collectionByID(r.Context(), u.ID, kindCalendar, in.CalendarID)
		if err != nil {
			return err
		}
		if _, err := m.moveObject(r.Context(), c, o.Name, dst, o.Name, false); err != nil {
			return calErr(err)
		}
		c = dst
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"id": saved.ID, "calendarId": c.ID, "uid": saved.UID, "etag": saved.ETag})
	return nil
}

func (m *module) apiDeleteEvent(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	o, c, err := m.eventByID(r, u.ID, id)
	if err != nil {
		return err
	}
	qv := r.URL.Query()
	if qv.Get("scope") == "this" && qv.Get("recurrenceId") != "" {
		data, err := m.open(r.Context(), o)
		if err != nil {
			return calErr(err)
		}
		cal, err := davcore.DecodeCal(data)
		if err != nil {
			return calErr(err)
		}
		if davcore.IsSeries(cal) {
			loc, err := zoneParam(qv.Get("tz"))
			if err != nil {
				return err
			}
			if err := davcore.DeleteInstance(cal, qv.Get("recurrenceId"), loc, m.now()); err != nil {
				return calErr(err)
			}
			if _, err := m.saveCal(r, c, o.Name, cal, putCond{IfMatch: o.ETag}); err != nil {
				return calErr(err)
			}
			httpapi.NoContent(w)
			return nil
		}
	}
	if err := m.deleteObject(r.Context(), c, o.Name, putCond{}); err != nil {
		return calErr(err)
	}
	httpapi.NoContent(w)
	return nil
}
