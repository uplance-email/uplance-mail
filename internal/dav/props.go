package dav

import (
	"encoding/xml"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

// prop is one live property of a resource. val renders the inner XML;
// hidden properties (object data) are left out of allprop.
type prop struct {
	name   xml.Name
	val    func() string
	hidden bool
}

func p(name xml.Name, inner string) prop {
	return prop{name: name, val: func() string { return inner }}
}

// propReq is what a PROPFIND (or REPORT) asks for.
type propReq struct {
	all, names bool
	want       []xml.Name
}

func parsePropReq(parent *node) propReq {
	switch {
	case parent == nil:
		return propReq{all: true}
	case parent.child(dav("propname")) != nil:
		return propReq{names: true}
	case parent.child(dav("prop")) != nil:
		return propReq{want: parent.child(dav("prop")).names()}
	}
	return propReq{all: true}
}

func (pr propReq) wants(n xml.Name) bool {
	for _, w := range pr.want {
		if w == n {
			return true
		}
	}
	return false
}

func (ms *multistatus) resource(href string, props []prop, pr propReq) {
	var found []string
	var missing []xml.Name
	switch {
	case pr.names:
		for _, pp := range props {
			found = append(found, elem(pp.name, ""))
		}
	case pr.all:
		for _, pp := range props {
			if !pp.hidden {
				found = append(found, elem(pp.name, pp.val()))
			}
		}
	default:
	next:
		for _, w := range pr.want {
			for _, pp := range props {
				if pp.name == w {
					found = append(found, elem(w, pp.val()))
					continue next
				}
			}
			missing = append(missing, w)
		}
	}
	ms.propResponse(href, found, missing)
}

func privileges(names ...string) string {
	var b strings.Builder
	for _, n := range names {
		b.WriteString("<d:privilege><d:" + n + "/></d:privilege>")
	}
	return b.String()
}

func reports(names ...xml.Name) string {
	var b strings.Builder
	for _, n := range names {
		b.WriteString("<d:supported-report><d:report>" + elem(n, "") + "</d:report></d:supported-report>")
	}
	return b.String()
}

func syncToken(c *collection) string {
	return "urn:uplancemail:sync:" + itoa(c.ID) + ":" + itoa(c.SyncSeq)
}

// parseSyncToken returns the sequence of a token issued for c.
func parseSyncToken(c *collection, tok string) (int64, bool) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(tok), "urn:uplancemail:sync:")
	if !ok {
		return 0, false
	}
	id, seq, ok := strings.Cut(rest, ":")
	if !ok || id != itoa(c.ID) {
		return 0, false
	}
	n, err := strconv.ParseInt(seq, 10, 64)
	if err != nil || n < 0 || n > c.SyncSeq || n < c.TombFloor {
		return 0, false
	}
	return n, true
}

// ---------------------------------------------------------------- property sets

func (q *req) commonProps() []prop {
	return []prop{p(dav("current-user-principal"), hrefXML(PrincipalPath(q.u.ID)))}
}

func (q *req) rootProps() []prop {
	return append(q.commonProps(),
		p(dav("resourcetype"), "<d:collection/>"),
		p(dav("displayname"), "Uplance Mail"),
		p(dav("principal-collection-set"), hrefXML(principalsPath)),
		p(card("addressbook-home-set"), hrefXML(AddressBookHomePath(q.u.ID))),
		p(cal("calendar-home-set"), hrefXML(CalendarHomePath(q.u.ID))),
		p(dav("current-user-privilege-set"), privileges("read")),
	)
}

func (q *req) topProps(name string) []prop {
	return append(q.commonProps(),
		p(dav("resourcetype"), "<d:collection/>"),
		p(dav("displayname"), name),
		p(dav("current-user-privilege-set"), privileges("read")),
	)
}

func (q *req) principalProps() []prop {
	name := q.u.DisplayName
	if name == "" {
		name = q.u.Email
	}
	return append(q.commonProps(),
		p(dav("resourcetype"), "<d:collection/><d:principal/>"),
		p(dav("displayname"), esc(name)),
		p(dav("principal-URL"), hrefXML(PrincipalPath(q.u.ID))),
		p(dav("principal-collection-set"), hrefXML(principalsPath)),
		p(dav("owner"), hrefXML(PrincipalPath(q.u.ID))),
		p(dav("current-user-privilege-set"), privileges("read")),
		p(dav("supported-report-set"), ""),
		p(card("addressbook-home-set"), hrefXML(AddressBookHomePath(q.u.ID))),
		p(cal("calendar-home-set"), hrefXML(CalendarHomePath(q.u.ID))),
		p(cal("calendar-user-address-set"), hrefXML("mailto:"+q.u.Email)+hrefXML(PrincipalPath(q.u.ID))),
		p(cal("calendar-user-type"), "INDIVIDUAL"),
		p(cs("email-address-set"), "<cs:email-address>"+esc(q.u.Email)+"</cs:email-address>"),
	)
}

func (q *req) homeProps(kind string) []prop {
	name := "Calendars"
	if kind == kindAddressBook {
		name = "Address books"
	}
	return append(q.commonProps(),
		p(dav("resourcetype"), "<d:collection/>"),
		p(dav("displayname"), name),
		p(dav("owner"), hrefXML(PrincipalPath(q.u.ID))),
		p(dav("current-user-privilege-set"), privileges("read", "bind", "unbind", "read-current-user-privilege-set")),
		p(dav("supported-report-set"), ""),
	)
}

// usageProps answers the quota properties (the per-user DAV limit).
func (q *req) usageProps() []prop {
	var loaded bool
	var used int64
	get := func() int64 {
		if !loaded {
			loaded = true
			_, used, _ = q.m.usage(q.r.Context(), q.u.ID)
		}
		return used
	}
	return []prop{
		{name: dav("quota-used-bytes"), val: func() string { return itoa(get()) }},
		{name: dav("quota-available-bytes"), val: func() string { return itoa(max(q.m.lim.maxUserBytes-get(), 0)) }},
	}
}

func (q *req) collProps(c *collection, usage []prop) []prop {
	tok := esc(syncToken(c))
	props := append(q.commonProps(),
		p(dav("displayname"), esc(c.DisplayName)),
		p(dav("owner"), hrefXML(PrincipalPath(c.UserID))),
		p(dav("current-user-privilege-set"), privileges("all", "read", "write", "write-properties", "write-content",
			"bind", "unbind", "read-current-user-privilege-set")),
		p(cs("getctag"), tok),
		p(dav("sync-token"), tok),
	)
	props = append(props, usage...)
	if c.Kind == kindAddressBook {
		return append(props,
			p(dav("resourcetype"), "<d:collection/><card:addressbook/>"),
			p(card("addressbook-description"), esc(c.Description)),
			p(card("supported-address-data"), `<card:address-data-type content-type="text/vcard" version="3.0"/>`+
				`<card:address-data-type content-type="text/vcard" version="4.0"/>`),
			p(card("max-resource-size"), itoa(q.m.lim.maxObject)),
			p(dav("supported-report-set"), reports(card("addressbook-multiget"), card("addressbook-query"), dav("sync-collection"))),
		)
	}
	var comps strings.Builder
	for _, cp := range c.Components {
		comps.WriteString(`<c:comp name="` + esc(cp) + `"/>`)
	}
	props = append(props,
		p(dav("resourcetype"), "<d:collection/><c:calendar/>"),
		p(cal("calendar-description"), esc(c.Description)),
		p(cal("supported-calendar-component-set"), comps.String()),
		p(cal("supported-calendar-data"), `<c:calendar-data content-type="text/calendar" version="2.0"/>`),
		p(cal("max-resource-size"), itoa(q.m.lim.maxObject)),
		p(dav("supported-report-set"), reports(cal("calendar-multiget"), cal("calendar-query"), dav("sync-collection"))),
		p(apple("calendar-order"), itoa(c.Order)),
	)
	if c.Color != "" {
		props = append(props, p(apple("calendar-color"), esc(c.Color)))
	}
	return props
}

func dataPropName(kind string) xml.Name {
	if kind == kindAddressBook {
		return card("address-data")
	}
	return cal("calendar-data")
}

func (q *req) objProps(c *collection, o *object) []prop {
	return append(q.commonProps(),
		p(dav("resourcetype"), ""),
		p(dav("getetag"), esc(`"`+o.ETag+`"`)),
		p(dav("getcontenttype"), esc(contentType(c.Kind, o.Component))),
		p(dav("getcontentlength"), itoa(o.Size)),
		p(dav("getlastmodified"), o.UpdatedAt.Format(http.TimeFormat)),
		p(dav("owner"), hrefXML(PrincipalPath(c.UserID))),
		p(dav("current-user-privilege-set"), privileges("all", "read", "write", "write-properties", "write-content")),
		prop{name: dataPropName(c.Kind), hidden: true, val: func() string { return esc(string(o.Data)) }},
	)
}

// ---------------------------------------------------------------- PROPFIND

func (q *req) propfind() error {
	body, err := q.xmlBody()
	if err != nil {
		return err
	}
	if body != nil && !body.is(dav("propfind")) {
		return errStatus(http.StatusBadRequest, "Expected propfind")
	}
	pr := parsePropReq(body)
	depth1 := q.r.Header.Get("Depth") != "0"
	ctx := q.r.Context()
	ms := q.multistatus()
	defer ms.done()
	switch q.t.kind {
	case tRoot:
		ms.resource(Prefix+"/", q.rootProps(), pr)
		if depth1 {
			ms.resource(principalsPath, q.topProps("Principals"), pr)
			ms.resource(addressbookHome, q.topProps("Address books"), pr)
			ms.resource(calendarHome, q.topProps("Calendars"), pr)
		}
	case tTop:
		ms.resource(Prefix+"/"+q.t.top+"/", q.topProps(q.t.top), pr)
		if depth1 {
			switch q.t.top {
			case "principals":
				ms.resource(PrincipalPath(q.u.ID), q.principalProps(), pr)
			default:
				ms.resource(homePath(q.t.ckind, q.u.ID), q.homeProps(q.t.ckind), pr)
			}
		}
	case tPrincipal:
		ms.resource(PrincipalPath(q.u.ID), q.principalProps(), pr)
	case tHome:
		ms.resource(homePath(q.t.ckind, q.u.ID), q.homeProps(q.t.ckind), pr)
		if depth1 {
			list, err := q.m.listCollections(ctx, q.u.ID, q.t.ckind)
			if err != nil {
				return err
			}
			usage := q.usageProps()
			for _, c := range list {
				ms.resource(collHref(c), q.collProps(c, usage), pr)
			}
		}
	case tCollection:
		c, err := q.collection()
		if err != nil {
			return err
		}
		ms.resource(collHref(c), q.collProps(c, q.usageProps()), pr)
		if depth1 {
			objs, err := q.m.listObjects(ctx, c.ID, false)
			if err != nil {
				return err
			}
			withData := pr.wants(dataPropName(c.Kind))
			for _, o := range objs {
				if err := ms.room(); err != nil {
					return err
				}
				if withData {
					if o, err = q.loaded(c, o); err != nil && !errors.Is(err, errLocked) {
						return err
					} else if o == nil {
						continue
					}
				}
				ms.resource(objHref(c, o.Name), q.objProps(c, o), pr)
			}
		}
	case tObject:
		c, err := q.collection()
		if err != nil {
			return err
		}
		o, err := q.m.objectByName(ctx, c.ID, q.t.obj, true)
		if err != nil {
			return err
		}
		if o, err = q.m.opened(ctx, o); err != nil {
			return err
		}
		ms.resource(objHref(c, o.Name), q.objProps(c, o), pr)
	}
	ms.serve(q.w)
	return nil
}
