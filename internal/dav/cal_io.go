package dav

// Calendar files: a whole calendar or one event as an .ics file, and an .ics
// file imported into a calendar.
//
//	GET  /api/calendar/calendars/{id}/export  the calendar as one VCALENDAR (GET on its CalDAV URL answers the same)
//	GET  /api/calendar/events/{id}/export     one event with its changed and cancelled occurrences
//	POST /api/calendar/import                 {calendarId, data} → {imported, updated, skipped, errors}
//
// An import goes through the same checks as a CalDAV PUT (parseICal, the
// object size and storage limits) and the field limits of the web app's
// event form. Each UID becomes one calendar object: the master with its
// overrides and the VTIMEZONEs they use (davcore/ics.go). A UID that is
// already in the calendar updates that event.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"uplancemail/internal/dav/davcore"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

func setDownload(w http.ResponseWriter, name string) {
	h := w.Header()
	h.Set("Content-Type", "text/calendar; charset=utf-8")
	// filename is the ASCII fallback, filename* the name as it is (RFC 6266).
	ascii := strings.Map(func(r rune) rune {
		if r < 0x20 || r >= 0x7F || r == '"' || r == '\\' {
			return '_'
		}
		return r
	}, name)
	h.Set("Content-Disposition", `attachment; filename="`+ascii+`"; filename*=UTF-8''`+url.PathEscape(name))
	h.Set("Cache-Control", "no-store")
}

// writeICS writes calendar c as one VCALENDAR: the components of every
// object, each VTIMEZONE once. Objects are read one at a time; a read error
// after the first byte cuts the connection, so a partial file is never
// mistaken for a complete one. Sealed objects the session cannot open are
// left out.
func (m *module) writeICS(ctx context.Context, w io.Writer, c *collection) error {
	objs, err := m.listObjects(ctx, c.ID, false)
	if err != nil {
		return err
	}
	h, err := davcore.ExportHead(c.DisplayName)
	if err != nil {
		return err
	}
	if _, err := w.Write(h); err != nil {
		return nil
	}
	zones := map[string]bool{}
	for _, o := range objs {
		full, err := m.objectByName(ctx, c.ID, o.Name, true)
		if errors.Is(err, store.ErrNotFound) {
			continue // deleted meanwhile
		}
		if err != nil {
			panic(http.ErrAbortHandler)
		}
		data, err := m.open(ctx, full)
		if err != nil {
			continue // sealed to a key this session has not unlocked
		}
		body := davcore.ExportBody(data, zones)
		if body == nil {
			continue
		}
		if _, err := w.Write(body); err != nil {
			return nil
		}
	}
	_, _ = io.WriteString(w, davcore.ExportTail)
	return nil
}

func (m *module) apiExportCalendar(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	c, err := m.collectionByID(r.Context(), u.ID, kindCalendar, id)
	if err != nil {
		return err
	}
	setDownload(w, davcore.ICSFileName(c.DisplayName, "calendar"))
	return m.writeICS(r.Context(), w, c)
}

func (m *module) apiExportEvent(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	o, _, err := m.eventByID(r, u.ID, id)
	if err != nil {
		return err
	}
	data, err := m.open(r.Context(), o)
	if err != nil {
		return calErr(err)
	}
	setDownload(w, davcore.ICSFileName(o.FullName, "event"))
	_, _ = w.Write(data)
	return nil
}

// ---------------------------------------------------------------- import

// importSlots bounds the imports (contacts and calendars) parsed at once:
// each holds its file several times over in memory while it is read.
var importSlots = make(chan struct{}, 2)

// takeImportSlot reserves one of importSlots, or answers 503 when all are
// taken; release gives it back. A refused upload is read to its end (at
// most limit bytes, not kept): answered early, a large one would see its
// connection reset instead of the 503.
func takeImportSlot(w http.ResponseWriter, r *http.Request, limit int64) (release func(), err error) {
	select {
	case importSlots <- struct{}{}:
		return func() { <-importSlots }, nil
	default:
		_, _ = io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, limit))
		return nil, &httpapi.Error{Status: http.StatusServiceUnavailable, Code: "busy",
			Message: "Other imports are running right now; try again in a moment"}
	}
}

func (m *module) apiImportCalendar(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	release, err := takeImportSlot(w, r, 2*davcore.MaxCalImportBytes)
	if err != nil {
		return err
	}
	defer release()
	var in struct {
		CalendarID int64  `json:"calendarId"`
		Data       string `json:"data"`
	}
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		return httpapi.BadRequest("invalid_content_type", "Expected application/json")
	}
	// JSON escaping can double the size of a file (quotes, line ends).
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*davcore.MaxCalImportBytes)).Decode(&in); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return importTooLarge()
		}
		return httpapi.BadRequest("invalid_json", "Invalid JSON body")
	}
	if len(in.Data) > davcore.MaxCalImportBytes {
		return importTooLarge()
	}
	c, err := m.calendarFor(r, u.ID, in.CalendarID)
	if err != nil {
		return err
	}
	res := davcore.ImportResult{Errors: []davcore.ImportError{}}
	groups, zones, err := davcore.ReadICS([]byte(in.Data), &res)
	switch {
	case errors.Is(err, davcore.ErrImportTooMany):
		return &httpapi.Error{Status: http.StatusRequestEntityTooLarge, Code: "too_many_events",
			Message: "The file has more than " + strconv.Itoa(davcore.MaxCalImportEvents) + " events; split it into smaller files"}
	case err != nil:
		return httpapi.BadRequest("invalid_ical", "The file is not a valid iCalendar (.ics) file")
	}
	for i, g := range groups {
		title := g.Title()
		if code, reason := davcore.CheckImported(g.Comps); code != "" {
			res.Fail(g.UID, title, code, reason)
			continue
		}
		data, err := davcore.GroupData(g, zones)
		if err != nil {
			res.Fail(g.UID, title, "invalid", "The event is not valid iCalendar.")
			continue
		}
		name := davcore.ICSObjectName(g.UID)
		var existing string
		if err := m.st.Reader().QueryRowContext(r.Context(), `SELECT name FROM dav_objects WHERE collection_id = ? AND uid = ?`,
			c.ID, g.UID).Scan(&existing); err == nil {
			name = existing
		}
		o, _, err := parseICal(name, data, c.Components)
		if err == nil {
			var created bool
			created, err = m.storePlain(r.Context(), c, o, putCond{})
			if err == nil && created {
				res.Imported++
				continue
			} else if err == nil {
				res.Updated++
				continue
			}
		}
		switch {
		case errors.Is(err, errLimit):
			res.Fail(g.UID, title, "limit", "Your storage for calendars and contacts is full.")
			for _, rest := range groups[i+1:] {
				res.Fail(rest.UID, rest.Title(), "limit", "Not imported: the storage is full.")
			}
			httpapi.JSON(w, http.StatusOK, res)
			return nil
		case errors.Is(err, errTooLarge):
			res.Fail(g.UID, title, "too_large", "The event is larger than "+strconv.FormatInt(m.lim.maxObject>>10, 10)+" KB.")
		case errors.Is(err, errComponent):
			res.Fail(g.UID, title, "unsupported_component", "This calendar does not accept this kind of entry.")
		case errors.Is(err, errInvalidData):
			res.Fail(g.UID, title, "invalid", "The event is not valid iCalendar.")
		case errors.Is(err, errUIDConflict):
			res.Fail(g.UID, title, "uid_conflict", "An event with this UID was changed at the same time.")
		case errors.Is(err, errMustSeal):
			res.Fail(g.UID, title, "sealed", "An encrypted event with this UID cannot be replaced here.")
		case r.Context().Err() != nil:
			return r.Context().Err()
		default:
			return err
		}
	}
	httpapi.JSON(w, http.StatusOK, res)
	return nil
}

func importTooLarge() error {
	return &httpapi.Error{Status: http.StatusRequestEntityTooLarge, Code: "too_large",
		Message: "The file is larger than " + strconv.Itoa(davcore.MaxCalImportBytes>>20) + " MB"}
}
