package dav

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"uplancemail/internal/crypt"
	"uplancemail/internal/dav/davcore"
	"uplancemail/internal/store"
)

type tkind int

const (
	tRoot tkind = iota
	tTop        // /dav/principals/, /dav/addressbooks/, /dav/calendars/
	tPrincipal
	tHome
	tCollection
	tObject
)

// target is a parsed DAV path.
type target struct {
	kind   tkind
	top    string // "principals", "addressbooks", "calendars"
	ckind  string // kindAddressBook / kindCalendar below the homes
	userID int64
	coll   string
	obj    string
}

var errBadPath = errors.New("dav: no such resource")

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func validSegment(s string) bool {
	if s == "" || s == "." || s == ".." || len(s) > 255 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' {
			return false
		}
	}
	return true
}

// validCollName restricts names of collections the user creates.
func validCollName(s string) bool {
	if s == "" || len(s) > 128 || s[0] == '.' {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._~@+-", r)) {
			return false
		}
	}
	return true
}

func parsePath(p string) (target, error) {
	rest, ok := strings.CutPrefix(p, Prefix)
	if !ok || (rest != "" && rest[0] != '/') {
		return target{}, errBadPath
	}
	rest = strings.Trim(rest, "/")
	if rest == "" {
		return target{kind: tRoot}, nil
	}
	segs := strings.Split(rest, "/")
	for _, s := range segs {
		if !validSegment(s) {
			return target{}, errBadPath
		}
	}
	t := target{top: segs[0]}
	switch segs[0] {
	case "principals":
		if len(segs) > 2 {
			return target{}, errBadPath
		}
	case "addressbooks":
		t.ckind = kindAddressBook
	case "calendars":
		t.ckind = kindCalendar
	default:
		return target{}, errBadPath
	}
	if len(segs) > 4 {
		return target{}, errBadPath
	}
	if len(segs) == 1 {
		t.kind = tTop
		return t, nil
	}
	id, err := strconv.ParseInt(segs[1], 10, 64)
	if err != nil || id <= 0 {
		return target{}, errBadPath
	}
	t.userID = id
	switch len(segs) {
	case 2:
		if t.top == "principals" {
			t.kind = tPrincipal
		} else {
			t.kind = tHome
		}
	case 3:
		t.kind, t.coll = tCollection, segs[2]
	case 4:
		t.kind, t.coll, t.obj = tObject, segs[2], segs[3]
	}
	return t, nil
}

func homePath(kind string, userID int64) string {
	if kind == kindAddressBook {
		return AddressBookHomePath(userID)
	}
	return CalendarHomePath(userID)
}

func collHref(c *collection) string {
	return homePath(c.Kind, c.UserID) + url.PathEscape(c.Name) + "/"
}

func objHref(c *collection, name string) string { return collHref(c) + url.PathEscape(name) }

// req is one authenticated DAV request.
type req struct {
	m *module
	w http.ResponseWriter
	r *http.Request
	u *store.User
	t target
}

const (
	davCaps    = "1, 3, extended-mkcol, addressbook, calendar-access"
	allowColl  = "OPTIONS, GET, HEAD, PROPFIND, PROPPATCH, REPORT, DELETE, MKCOL, MKCALENDAR"
	allowObj   = "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, REPORT, MOVE"
	maxXMLBody = 1 << 20
)

func (m *module) davHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/carddav" || r.URL.Path == "/.well-known/caldav" {
			http.Redirect(w, r, Prefix+"/", http.StatusMovedPermanently)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if !m.secure(r) {
			errStatus(http.StatusForbidden, "Contacts and calendars are only available over HTTPS").write(w)
			return
		}
		if r.Method == http.MethodOptions {
			w.Header().Set("DAV", davCaps)
			w.Header().Set("Allow", allowColl+", PUT, MOVE")
			w.WriteHeader(http.StatusOK)
			return
		}
		u, kr, err := m.authenticate(r)
		if err != nil {
			m.failAuth(w, err)
			return
		}
		// The keyring opens sealed objects for this request only (seal.go).
		r = r.WithContext(crypt.WithKeyring(r.Context(), kr))
		if ok, wait := m.rate.allow(u.ID, m.now()); !ok {
			w.Header().Set("Retry-After", retryAfter(wait))
			errStatus(http.StatusTooManyRequests, "Too many requests, slow down").write(w)
			return
		}
		if !m.busy.enter(u.ID) {
			w.Header().Set("Retry-After", "1")
			errStatus(http.StatusTooManyRequests, "Too many requests at once").write(w)
			return
		}
		defer m.busy.leave(u.ID)
		t, err := parsePath(r.URL.Path)
		if err != nil || (t.userID != 0 && t.userID != u.ID) {
			errStatus(http.StatusNotFound, "Not found").write(w)
			return
		}
		q := &req{m: m, w: w, r: r, u: u, t: t}
		if err := q.serve(); err != nil {
			q.fail(err)
		}
	})
}

func (q *req) fail(err error) {
	var de *davErr
	var uc *uidConflictError
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &de):
	case errors.As(err, &uc):
		c, _ := q.collection()
		inner := ""
		if c != nil {
			inner = hrefXML(objHref(c, uc.name))
		}
		cond := cal("no-uid-conflict")
		if q.t.ckind == kindAddressBook {
			cond = card("no-uid-conflict")
		}
		de = errCond(http.StatusForbidden, cond, inner)
	case errors.As(err, &tooBig), errors.Is(err, errTooLarge):
		de = errCond(http.StatusForbidden, q.condNS("max-resource-size"), "")
	case errors.Is(err, errLimit):
		de = errCond(http.StatusInsufficientStorage, dav("quota-not-exceeded"), "")
	case errors.Is(err, errTooMuch):
		de = errStatus(http.StatusInsufficientStorage, "The answer would be too large: ask for fewer resources at a time")
	case errors.Is(err, errBusy):
		q.w.Header().Set("Retry-After", "10")
		de = errStatus(http.StatusServiceUnavailable, "Busy, try again shortly")
	case errors.Is(err, errPrecondition):
		de = errStatus(http.StatusPreconditionFailed, "Precondition failed")
	case errors.Is(err, errLocked):
		de = errStatus(http.StatusLocked, "Encrypted with a key this app password does not unlock")
	case errors.Is(err, errMustSeal):
		de = errStatus(http.StatusForbidden, "This entry is encrypted and this account has no active key to encrypt it again")
	case errors.Is(err, errComponent):
		de = errCond(http.StatusForbidden, cal("supported-calendar-component"), "")
	case errors.Is(err, errInvalidData):
		if q.t.ckind == kindAddressBook {
			de = errCond(http.StatusBadRequest, card("valid-address-data"), "")
		} else {
			de = errCond(http.StatusBadRequest, cal("valid-calendar-data"), "")
		}
	case errors.Is(err, store.ErrNotFound), errors.Is(err, errBadPath):
		de = errStatus(http.StatusNotFound, "Not found")
	case errors.Is(err, store.ErrExists):
		de = errStatus(http.StatusMethodNotAllowed, "Already exists")
	case errors.Is(err, q.r.Context().Err()) && q.r.Context().Err() != nil:
		return
	default:
		q.m.log.Error("dav request failed", "method", q.r.Method, "path", q.r.URL.Path, "err", err)
		de = errStatus(http.StatusInternalServerError, "Internal server error")
	}
	de.write(q.w)
}

func (q *req) condNS(local string) xmlName {
	if q.t.ckind == kindAddressBook {
		return card(local)
	}
	return cal(local)
}

func (q *req) serve() error {
	switch q.r.Method {
	case "PROPFIND":
		return q.propfind()
	case "PROPPATCH":
		return q.proppatch()
	case "REPORT":
		return q.report()
	case http.MethodGet, http.MethodHead:
		return q.get()
	case http.MethodPut:
		return q.put()
	case http.MethodDelete:
		return q.delete()
	case "MKCOL", "MKCALENDAR":
		return q.mkcol()
	case "MOVE":
		return q.move()
	}
	q.w.Header().Set("Allow", allowColl+", PUT, MOVE")
	return errStatus(http.StatusMethodNotAllowed, "Method not allowed")
}

// collection loads the collection the target names (cached per request).
func (q *req) collection() (*collection, error) {
	if q.t.kind != tCollection && q.t.kind != tObject {
		return nil, errBadPath
	}
	return q.m.collectionByName(q.r.Context(), q.u.ID, q.t.ckind, q.t.coll)
}

// body reads an XML request body; nil with no body.
func (q *req) xmlBody() (*node, error) {
	n, err := parseXML(http.MaxBytesReader(q.w, q.r.Body, maxXMLBody))
	if errors.Is(err, errNoBody) {
		return nil, nil
	}
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		return nil, errStatus(http.StatusRequestEntityTooLarge, "Request body too large")
	}
	if err != nil {
		return nil, errStatus(http.StatusBadRequest, err.Error())
	}
	return n, nil
}

func unquoteETag(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "W/")
	return strings.Trim(s, `"`)
}

func condOf(r *http.Request) putCond {
	return putCond{IfMatch: unquoteETag(r.Header.Get("If-Match")), IfNoneMatch: unquoteETag(r.Header.Get("If-None-Match"))}
}

func contentType(kind, comp string) string {
	if kind == kindAddressBook {
		return "text/vcard; charset=utf-8"
	}
	if comp != "" {
		return "text/calendar; charset=utf-8; component=" + comp
	}
	return "text/calendar; charset=utf-8"
}

// ---------------------------------------------------------------- GET / PUT / DELETE

func (q *req) get() error {
	if q.t.kind != tObject {
		if q.t.kind == tRoot {
			q.w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = io.WriteString(q.w, "Uplance Mail contacts and calendars (CardDAV/CalDAV). Add this server in your app.\n")
			return nil
		}
		if q.t.kind == tCollection && q.t.ckind == kindCalendar {
			// A calendar downloads as one .ics file, as with many CalDAV servers.
			c, err := q.collection()
			if err != nil {
				return err
			}
			setDownload(q.w, davcore.ICSFileName(c.DisplayName, "calendar"))
			if q.r.Method == http.MethodHead {
				return nil
			}
			return q.m.writeICS(q.r.Context(), q.w, c)
		}
		return errStatus(http.StatusMethodNotAllowed, "Address books cannot be downloaded; use a DAV client")
	}
	c, err := q.collection()
	if err != nil {
		return err
	}
	o, err := q.m.objectByName(q.r.Context(), c.ID, q.t.obj, true)
	if err != nil {
		return err
	}
	if o, err = q.m.opened(q.r.Context(), o); err != nil {
		return err
	}
	h := q.w.Header()
	h.Set("ETag", `"`+o.ETag+`"`)
	h.Set("Last-Modified", o.UpdatedAt.Format(http.TimeFormat))
	if inm := unquoteETag(q.r.Header.Get("If-None-Match")); inm != "" && (inm == "*" || inm == o.ETag) {
		q.w.WriteHeader(http.StatusNotModified)
		return nil
	}
	h.Set("Content-Type", contentType(c.Kind, o.Component))
	h.Set("Content-Length", itoa(int64(len(o.Data))))
	if q.r.Method == http.MethodHead {
		return nil
	}
	_, _ = q.w.Write(o.Data)
	return nil
}

func (q *req) put() error {
	if q.t.kind != tObject {
		return errStatus(http.StatusMethodNotAllowed, "PUT is only allowed on objects inside a collection")
	}
	ctx := q.r.Context()
	c, err := q.collection()
	if errors.Is(err, store.ErrNotFound) {
		return errStatus(http.StatusConflict, "The collection does not exist")
	} else if err != nil {
		return err
	}
	data, err := io.ReadAll(http.MaxBytesReader(q.w, q.r.Body, q.m.lim.maxObject))
	if err != nil {
		return err
	}
	var o *object
	if c.Kind == kindAddressBook {
		o, err = parseVCard(q.t.obj, data)
	} else {
		o, _, err = parseICal(q.t.obj, data, c.Components)
	}
	if err != nil {
		return err
	}
	created, err := q.m.storePlain(ctx, c, o, condOf(q.r))
	if err != nil {
		return err
	}
	q.w.Header().Set("ETag", `"`+o.ETag+`"`)
	if created {
		q.w.Header().Set("Location", objHref(c, o.Name))
		q.w.WriteHeader(http.StatusCreated)
	} else {
		q.w.WriteHeader(http.StatusNoContent)
	}
	return nil
}

func (q *req) delete() error {
	ctx := q.r.Context()
	switch q.t.kind {
	case tObject:
		c, err := q.collection()
		if err != nil {
			return err
		}
		if err := q.m.deleteObject(ctx, c, q.t.obj, condOf(q.r)); err != nil {
			return err
		}
	case tCollection:
		c, err := q.collection()
		if err != nil {
			return err
		}
		if err := q.m.deleteCollection(ctx, c); err != nil {
			return err
		}
	default:
		return errStatus(http.StatusForbidden, "This resource cannot be deleted")
	}
	q.w.WriteHeader(http.StatusNoContent)
	return nil
}

func (q *req) move() error {
	if q.t.kind != tObject {
		return errStatus(http.StatusForbidden, "Only objects can be moved")
	}
	src, err := q.collection()
	if err != nil {
		return err
	}
	du, err := url.Parse(q.r.Header.Get("Destination"))
	if err != nil || du.Path == "" {
		return errStatus(http.StatusBadRequest, "Missing or invalid Destination header")
	}
	dt, err := parsePath(du.Path)
	if err != nil || dt.kind != tObject || dt.userID != q.u.ID || dt.ckind != q.t.ckind {
		return errStatus(http.StatusForbidden, "Objects can only move between your own collections of the same kind")
	}
	dst, err := q.m.collectionByName(q.r.Context(), q.u.ID, dt.ckind, dt.coll)
	if errors.Is(err, store.ErrNotFound) {
		return errStatus(http.StatusConflict, "The destination collection does not exist")
	} else if err != nil {
		return err
	}
	if dst.Kind == kindCalendar && dst.ID != src.ID {
		o, err := q.m.objectByName(q.r.Context(), src.ID, q.t.obj, false)
		if err != nil {
			return err
		}
		if len(dst.Components) > 0 && !containsStr(dst.Components, o.Component) {
			return errComponent
		}
	}
	created, err := q.m.moveObject(q.r.Context(), src, q.t.obj, dst, dt.obj, q.r.Header.Get("Overwrite") != "F")
	if err != nil {
		return err
	}
	if created {
		q.w.WriteHeader(http.StatusCreated)
	} else {
		q.w.WriteHeader(http.StatusNoContent)
	}
	return nil
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- MKCOL / MKCALENDAR

func (q *req) mkcol() error {
	if q.t.kind != tCollection {
		return errStatus(http.StatusForbidden, "Collections can only be created inside your address book or calendar home")
	}
	if !validCollName(q.t.coll) {
		return errStatus(http.StatusForbidden, "Collection names may use letters, digits and . _ ~ @ + -")
	}
	body, err := q.xmlBody()
	if err != nil {
		return err
	}
	c := &collection{UserID: q.u.ID, Kind: q.t.ckind, Name: q.t.coll, DisplayName: q.t.coll}
	if c.Kind == kindCalendar {
		c.Components = []string{"VEVENT", "VTODO"}
	}
	if q.r.Method == "MKCALENDAR" && c.Kind != kindCalendar {
		return errStatus(http.StatusForbidden, "MKCALENDAR is only allowed below the calendar home")
	}
	if body != nil {
		if !body.is(dav("mkcol")) && !body.is(cal("mkcalendar")) {
			return errStatus(http.StatusBadRequest, "Expected mkcol or mkcalendar")
		}
		for _, set := range body.all(dav("set")) {
			for _, p := range set.child(dav("prop")).Children {
				switch p.Name {
				case dav("resourcetype"):
					if c.Kind == kindCalendar && p.child(card("addressbook")) != nil ||
						c.Kind == kindAddressBook && p.child(cal("calendar")) != nil {
						return errCond(http.StatusForbidden, dav("valid-resourcetype"), "")
					}
				case cal("supported-calendar-component-set"):
					var comps []string
					for _, cp := range p.all(cal("comp")) {
						name := strings.ToUpper(cp.attr("name"))
						if !containsStr(supportedComps, name) {
							return errCond(http.StatusForbidden, cal("supported-calendar-component"), "")
						}
						if !containsStr(comps, name) {
							comps = append(comps, name)
						}
					}
					if len(comps) > 0 {
						c.Components = comps
					}
				default:
					applyProp(c, p, false)
				}
			}
		}
	}
	if err := q.m.createCollection(q.r.Context(), c); err != nil {
		return err
	}
	q.w.Header().Set("Location", collHref(c))
	q.w.WriteHeader(http.StatusCreated)
	return nil
}

// applyProp sets (or with remove, clears) a writable collection property;
// it reports whether the property is one we store.
func applyProp(c *collection, p *node, remove bool) bool {
	text := strings.TrimSpace(p.Text)
	if remove {
		text = ""
	}
	switch p.Name {
	case dav("displayname"):
		c.DisplayName = davcore.LimitStr(text, 200)
	case cal("calendar-description"), card("addressbook-description"):
		c.Description = davcore.LimitStr(text, 2000)
	case apple("calendar-color"):
		if c.Kind == kindCalendar {
			c.Color = davcore.LimitStr(text, 32)
		}
	case apple("calendar-order"):
		n, _ := strconv.ParseInt(text, 10, 64)
		c.Order = n
	default:
		return false
	}
	return true
}

// ---------------------------------------------------------------- PROPPATCH

func (q *req) proppatch() error {
	body, err := q.xmlBody()
	if err != nil {
		return err
	}
	if body == nil || !body.is(dav("propertyupdate")) {
		return errStatus(http.StatusBadRequest, "Expected propertyupdate")
	}
	var names []xmlName
	var c *collection
	if q.t.kind == tCollection {
		if c, err = q.collection(); err != nil {
			return err
		}
	}
	for _, op := range body.Children {
		remove := op.is(dav("remove"))
		if !remove && !op.is(dav("set")) {
			continue
		}
		for _, p := range op.child(dav("prop")).Children {
			names = append(names, p.Name)
			if c != nil {
				// Unknown properties (Apple's and others') are accepted and
				// ignored so that clients don't report errors.
				applyProp(c, p, remove)
			}
		}
	}
	ms := newMultistatus()
	if c == nil {
		ms.raw("<d:response>" + hrefXML(q.r.URL.Path) + "<d:propstat><d:prop>")
		for _, n := range names {
			ms.raw(elem(n, ""))
		}
		ms.raw("</d:prop><d:status>" + statusLine(http.StatusForbidden) + "</d:status></d:propstat></d:response>")
		ms.serve(q.w)
		return nil
	}
	if err := q.m.saveCollectionProps(q.r.Context(), c); err != nil {
		return err
	}
	found := make([]string, 0, len(names))
	for _, n := range names {
		found = append(found, elem(n, ""))
	}
	ms.propResponse(collHref(c), found, nil)
	ms.serve(q.w)
	return nil
}
