package dav

import (
	"bytes"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-ical"
	"github.com/emersion/go-webdav/caldav"
	"github.com/emersion/go-webdav/carddav"
	"github.com/teambition/rrule-go"

	"uplancemail/internal/dav/davcore"
	"uplancemail/internal/store"
)

func (q *req) report() error {
	body, err := q.xmlBody()
	if err != nil {
		return err
	}
	if body == nil {
		return errStatus(http.StatusBadRequest, "REPORT needs a body")
	}
	switch body.Name {
	case dav("sync-collection"):
		return q.syncCollection(body)
	case card("addressbook-multiget"), cal("calendar-multiget"):
		return q.multiget(body)
	case card("addressbook-query"):
		return q.cardQuery(body)
	case cal("calendar-query"):
		return q.calQuery(body)
	}
	return errCond(http.StatusForbidden, dav("supported-report"), "")
}

func (q *req) reportCollection(kind string) (*collection, error) {
	if q.t.kind != tCollection || (kind != "" && q.t.ckind != kind) {
		return nil, errCond(http.StatusForbidden, dav("supported-report"), "")
	}
	return q.collection()
}

func (q *req) syncCollection(body *node) error {
	c, err := q.reportCollection("")
	if err != nil {
		return err
	}
	var since int64
	if tok := strings.TrimSpace(body.child(dav("sync-token")).textOr("")); tok != "" {
		var ok bool
		if since, ok = parseSyncToken(c, tok); !ok {
			return errCond(http.StatusForbidden, dav("valid-sync-token"), "")
		}
	}
	limit := 0
	if l := body.child(dav("limit")); l != nil {
		limit, _ = strconv.Atoi(strings.TrimSpace(l.child(dav("nresults")).textOr("")))
	}
	pr := parsePropReq(body)
	withData := pr.wants(dataPropName(c.Kind))
	changes, err := q.m.changesSince(q.r.Context(), c, since, false)
	if err != nil {
		return err
	}
	ms := q.multistatus()
	defer ms.done()
	truncated := false
	if limit > 0 && len(changes) > limit {
		changes, truncated = changes[:limit], true
	}
	sent := 0
	for _, ch := range changes {
		// RFC 6578 section 3.6: an answer may stop early; the token then
		// stands for what was sent and the client asks again.
		if err := ms.room(); errors.Is(err, errTooMuch) && sent > 0 {
			truncated = true
			break
		} else if err != nil {
			return err
		}
		sent++
		o := ch.obj
		if !ch.deleted && withData {
			if o, err = q.loaded(c, o); errors.Is(err, errLocked) {
				continue // sealed to a key this session has not unlocked: left out, not deleted
			} else if err != nil {
				return err
			}
		}
		if o == nil { // deleted (also: since the list was read)
			ms.statusResponse(objHref(c, ch.name), http.StatusNotFound)
		} else {
			ms.resource(objHref(c, ch.name), q.objProps(c, o), pr)
		}
	}
	newSeq := c.SyncSeq
	if truncated {
		newSeq = changes[sent-1].modseq
		ms.statusResponse(collHref(c), http.StatusInsufficientStorage)
	}
	tok := *c
	tok.SyncSeq = newSeq
	ms.raw(elem(dav("sync-token"), esc(syncToken(&tok))))
	ms.serve(q.w)
	return nil
}

// loaded returns o with its data, read now and in plaintext: lists are read
// without data so that a whole collection is never in memory at once. nil
// means the member was deleted meanwhile; errLocked that it is sealed to a
// key this session has not unlocked.
func (q *req) loaded(c *collection, o *object) (*object, error) {
	full, err := q.m.objectByName(q.r.Context(), c.ID, o.Name, true)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return q.m.opened(q.r.Context(), full)
}

func (n *node) textOr(def string) string {
	if n == nil {
		return def
	}
	return n.Text
}

func (q *req) multiget(body *node) error {
	if q.t.kind != tCollection && q.t.kind != tHome {
		return errCond(http.StatusForbidden, dav("supported-report"), "")
	}
	pr := parsePropReq(body)
	ms := q.multistatus()
	defer ms.done()
	colls := map[string]*collection{}
	seen := map[string]bool{}
	for _, h := range body.all(dav("href")) {
		href := strings.TrimSpace(h.Text)
		if seen[href] {
			continue // answered once: repeating an href must not multiply the answer
		}
		seen[href] = true
		if err := ms.room(); errors.Is(err, errTooMuch) {
			ms.statusResponse(href, http.StatusInsufficientStorage) // ask again with fewer
			continue
		} else if err != nil {
			return err
		}
		o, c, err := q.lookupHref(href, colls)
		if err == nil {
			o, err = q.m.opened(q.r.Context(), o)
		}
		switch {
		case errors.Is(err, store.ErrNotFound), errors.Is(err, errBadPath):
			ms.statusResponse(href, http.StatusNotFound)
			continue
		case errors.Is(err, errLocked):
			ms.statusResponse(href, http.StatusLocked) // sealed to a key this session has not unlocked
			continue
		case err != nil:
			return err
		}
		ms.resource(href, q.objProps(c, o), pr)
	}
	ms.serve(q.w)
	return nil
}

func (q *req) lookupHref(href string, colls map[string]*collection) (*object, *collection, error) {
	u, err := url.Parse(href)
	if err != nil {
		return nil, nil, errBadPath
	}
	t, err := parsePath(u.Path)
	if err != nil || t.kind != tObject || t.userID != q.u.ID || t.ckind != q.t.ckind {
		return nil, nil, errBadPath
	}
	c, ok := colls[t.coll]
	if !ok {
		if c, err = q.m.collectionByName(q.r.Context(), q.u.ID, t.ckind, t.coll); err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, nil, err
		}
		colls[t.coll] = c
	}
	if c == nil {
		return nil, nil, store.ErrNotFound
	}
	o, err := q.m.objectByName(q.r.Context(), c.ID, t.obj, true)
	return o, c, err
}

// ---------------------------------------------------------------- queries

func (q *req) cardQuery(body *node) error {
	c, err := q.reportCollection(kindAddressBook)
	if err != nil {
		return err
	}
	query := &carddav.AddressBookQuery{}
	if f := body.child(card("filter")); f != nil {
		query.FilterTest = carddav.FilterTest(strings.ToLower(f.attr("test")))
		if query.FilterTest == "" {
			query.FilterTest = carddav.FilterAnyOf
		}
		if query.FilterTest != carddav.FilterAnyOf && query.FilterTest != carddav.FilterAllOf {
			return errStatus(http.StatusBadRequest, "Unknown filter test")
		}
		for _, pf := range f.all(card("prop-filter")) {
			query.PropFilters = append(query.PropFilters, cardPropFilter(pf))
		}
	}
	if l := body.child(card("limit")); l != nil {
		query.Limit, _ = strconv.Atoi(strings.TrimSpace(l.child(card("nresults")).textOr("")))
	}
	objs, err := q.m.listObjects(q.r.Context(), c.ID, false)
	if err != nil {
		return err
	}
	pr := parsePropReq(body)
	withData := len(query.PropFilters) > 0 || pr.wants(card("address-data"))
	ms := q.multistatus()
	defer ms.done()
	n := 0
	for _, o := range objs {
		if err := ms.room(); errors.Is(err, errTooMuch) {
			ms.statusResponse(collHref(c), http.StatusInsufficientStorage) // RFC 6352 section 8.6.2: truncated
			break
		} else if err != nil {
			return err
		}
		if withData {
			if o, err = q.loaded(c, o); err != nil && !errors.Is(err, errLocked) {
				return err
			} else if o == nil {
				continue
			}
		}
		if len(query.PropFilters) > 0 {
			cards, err := davcore.DecodeVCards(o.Data)
			if err != nil || len(cards) != 1 {
				continue
			}
			ok, err := carddav.Match(query, &carddav.AddressObject{Path: objHref(c, o.Name), Card: cards[0]})
			if err != nil || !ok {
				continue
			}
		}
		ms.resource(objHref(c, o.Name), q.objProps(c, o), pr)
		if n++; query.Limit > 0 && n >= query.Limit {
			break
		}
	}
	ms.serve(q.w)
	return nil
}

func cardTextMatch(n *node) carddav.TextMatch {
	return carddav.TextMatch{
		Text:            n.Text,
		NegateCondition: n.attr("negate-condition") == "yes",
		MatchType:       carddav.MatchType(n.attr("match-type")),
	}
}

func cardPropFilter(n *node) carddav.PropFilter {
	pf := carddav.PropFilter{Name: strings.ToUpper(n.attr("name")), Test: carddav.FilterTest(strings.ToLower(n.attr("test")))}
	pf.IsNotDefined = n.child(card("is-not-defined")) != nil
	for _, tm := range n.all(card("text-match")) {
		pf.TextMatches = append(pf.TextMatches, cardTextMatch(tm))
	}
	for _, pa := range n.all(card("param-filter")) {
		f := carddav.ParamFilter{Name: strings.ToUpper(pa.attr("name")), IsNotDefined: pa.child(card("is-not-defined")) != nil}
		if tm := pa.child(card("text-match")); tm != nil {
			m := cardTextMatch(tm)
			f.TextMatch = &m
		}
		pf.Params = append(pf.Params, f)
	}
	return pf
}

func (q *req) calQuery(body *node) error {
	c, err := q.reportCollection(kindCalendar)
	if err != nil {
		return err
	}
	var filter *caldav.CompFilter
	if f := body.child(cal("filter")); f != nil {
		if cf := f.child(cal("comp-filter")); cf != nil {
			v, err := calCompFilter(cf)
			if err != nil {
				return errCond(http.StatusForbidden, cal("valid-filter"), "")
			}
			filter = &v
		}
	}
	objs, err := q.m.listObjects(q.r.Context(), c.ID, false)
	if err != nil {
		return err
	}
	pr := parsePropReq(body)
	withData := filter != nil || pr.wants(cal("calendar-data"))
	ms := q.multistatus()
	defer ms.done()
	deadline := time.Now().Add(davcore.MaxRecurTime)
	for _, o := range objs {
		if err := ms.room(); errors.Is(err, errTooMuch) {
			return errCond(http.StatusForbidden, dav("number-of-matches-within-limits"), "")
		} else if err != nil {
			return err
		}
		if withData {
			if o, err = q.loaded(c, o); err != nil && !errors.Is(err, errLocked) {
				return err
			} else if o == nil {
				continue
			}
		}
		if filter != nil {
			walk := davcore.NewRecurBudget(deadline)
			ok := matchCal(*filter, o.Data, walk)
			if walk.Cut {
				q.m.log.Warn("calendar-query: recurrence budget spent, event counted as matching", "collection", c.ID, "object", o.Name)
			}
			if !ok {
				continue
			}
		}
		ms.resource(objHref(c, o.Name), q.objProps(c, o), pr)
	}
	ms.serve(q.w)
	return nil
}

// matchCal applies a calendar-query filter; objects that fail to parse or
// make the matcher fail are left out.
func matchCal(f caldav.CompFilter, data []byte, walk *davcore.RecurBudget) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	if davcore.CheckNesting(data) != nil {
		return false
	}
	calData, err := ical.NewDecoder(bytes.NewReader(data)).Decode()
	if err != nil || calData.Component == nil {
		return false
	}
	ok, err = matchComp(f, calData.Component, walk)
	return err == nil && ok
}

// matchComp is caldav.Match, except that the time range of a recurring
// component is tested by stepping through its occurrences (inRange) and not
// by materialising all of them up to the end of the range, which for a rule
// like FREQ=SECONDLY never ends. Everything else is left to caldav.Match.
func matchComp(f caldav.CompFilter, comp *ical.Component, walk *davcore.RecurBudget) (bool, error) {
	if comp.Name != f.Name {
		return f.IsNotDefined, nil
	}
	if !f.Start.IsZero() {
		if ok, err := inRange(f.Start, f.End, comp, walk); err != nil || !ok {
			return false, err
		}
	}
	for _, cf := range f.Comps {
		found := false
		for _, child := range comp.Children {
			ok, err := matchComp(cf, child, walk)
			if err != nil {
				return false, err
			}
			if ok {
				found = true
				break
			}
		}
		if !found && !cf.IsNotDefined {
			return false, nil
		}
	}
	if len(f.Props) == 0 {
		return true, nil
	}
	return caldav.Match(caldav.CompFilter{Name: f.Name, Props: f.Props}, &caldav.CalendarObject{Data: &ical.Calendar{Component: comp}})
}

// inRange reports whether comp, or one of its occurrences, overlaps the time
// range.
func inRange(start, end time.Time, comp *ical.Component, walk *davcore.RecurBudget) (bool, error) {
	if comp.Props.Get(ical.PropRecurrenceRule) == nil || comp.Props.Get(ical.PropDateTimeStart) == nil {
		return caldav.Match(caldav.CompFilter{Name: comp.Name, Start: start, End: end}, &caldav.CalendarObject{Data: &ical.Calendar{Component: comp}})
	}
	s, e, allDay, err := davcore.Span(comp, start.Location())
	if err != nil {
		return false, err
	}
	l := davcore.LengthOf(s, e, allDay)
	rset, freq, err := davcore.Recurrence(comp, s, l.Before(start), start.Location())
	if err != nil {
		return false, err
	}
	switch freq {
	case rrule.HOURLY, rrule.MINUTELY, rrule.SECONDLY:
		// rrule-go steps through each period of such a rule that its BY
		// parts skip, within a single step: FREQ=SECONDLY;INTERVAL=2;
		// BYSECOND=1 never matches and kept a CPU busy for good (the
		// request could not even be cancelled). Never stepped through.
		return true, nil
	}
	next := rset.Iterator()
	for walk.Step() {
		t, ok := next()
		if !ok || !t.Before(end) {
			return false, nil
		}
		if davcore.Overlaps(t, l.After(t), start, end) {
			return true, nil
		}
	}
	return true, nil
}

const icalTime = "20060102T150405Z"

func timeRange(n *node) (start, end time.Time, err error) {
	if n == nil {
		return
	}
	if s := n.attr("start"); s != "" {
		if start, err = time.Parse(icalTime, s); err != nil {
			return
		}
	}
	if e := n.attr("end"); e != "" {
		if end, err = time.Parse(icalTime, e); err != nil {
			return
		}
	}
	if start.IsZero() {
		start = time.Unix(0, 0).UTC() // the matcher treats a zero start as "no time range"
	}
	if end.IsZero() {
		end = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	return
}

func calTextMatch(n *node) *caldav.TextMatch {
	if n == nil {
		return nil
	}
	return &caldav.TextMatch{Text: n.Text, NegateCondition: n.attr("negate-condition") == "yes"}
}

func calCompFilter(n *node) (caldav.CompFilter, error) {
	cf := caldav.CompFilter{Name: strings.ToUpper(n.attr("name")), IsNotDefined: n.child(cal("is-not-defined")) != nil}
	if tr := n.child(cal("time-range")); tr != nil {
		var err error
		if cf.Start, cf.End, err = timeRange(tr); err != nil {
			return cf, err
		}
	}
	for _, pn := range n.all(cal("prop-filter")) {
		pf := caldav.PropFilter{Name: strings.ToUpper(pn.attr("name")), IsNotDefined: pn.child(cal("is-not-defined")) != nil,
			TextMatch: calTextMatch(pn.child(cal("text-match")))}
		if tr := pn.child(cal("time-range")); tr != nil {
			var err error
			if pf.Start, pf.End, err = timeRange(tr); err != nil {
				return cf, err
			}
		}
		for _, pa := range pn.all(cal("param-filter")) {
			pf.ParamFilter = append(pf.ParamFilter, caldav.ParamFilter{Name: strings.ToUpper(pa.attr("name")),
				IsNotDefined: pa.child(cal("is-not-defined")) != nil, TextMatch: calTextMatch(pa.child(cal("text-match")))})
		}
		cf.Props = append(cf.Props, pf)
	}
	for _, cn := range n.all(cal("comp-filter")) {
		child, err := calCompFilter(cn)
		if err != nil {
			return cf, err
		}
		cf.Comps = append(cf.Comps, child)
	}
	return cf, nil
}
