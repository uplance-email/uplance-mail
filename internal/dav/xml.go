package dav

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	nsDAV   = "DAV:"
	nsCal   = "urn:ietf:params:xml:ns:caldav"
	nsCard  = "urn:ietf:params:xml:ns:carddav"
	nsCS    = "http://calendarserver.org/ns/"
	nsApple = "http://apple.com/ns/ical/"
)

type xmlName = xml.Name

var prefixes = map[string]string{nsDAV: "d", nsCal: "c", nsCard: "card", nsCS: "cs", nsApple: "ical"}

const rootAttrs = ` xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:card="urn:ietf:params:xml:ns:carddav"` +
	` xmlns:cs="http://calendarserver.org/ns/" xmlns:ical="http://apple.com/ns/ical/"`

func dav(local string) xml.Name   { return xml.Name{Space: nsDAV, Local: local} }
func cal(local string) xml.Name   { return xml.Name{Space: nsCal, Local: local} }
func card(local string) xml.Name  { return xml.Name{Space: nsCard, Local: local} }
func cs(local string) xml.Name    { return xml.Name{Space: nsCS, Local: local} }
func apple(local string) xml.Name { return xml.Name{Space: nsApple, Local: local} }

// ---------------------------------------------------------------- request bodies

// node is a parsed XML element: its text is the concatenated character data
// of the element itself (children excluded).
type node struct {
	Name     xml.Name
	Attrs    []xml.Attr
	Text     string
	Children []*node

	text []byte // Text while the element is open
}

const (
	maxXMLDepth = 32
	maxXMLNodes = 20000
)

var errNoBody = errors.New("dav: empty request body")

// parseXML reads a request body into a tree. An empty body is errNoBody.
func parseXML(r io.Reader) (*node, error) {
	dec := xml.NewDecoder(r)
	var stack []*node
	var root *node
	count := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			if root == nil {
				return nil, errNoBody
			}
			if len(stack) > 0 {
				return nil, fmt.Errorf("dav: unexpected end of XML")
			}
			return root, nil
		}
		if err != nil {
			return nil, fmt.Errorf("dav: malformed XML: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			count++
			if count > maxXMLNodes || len(stack) >= maxXMLDepth {
				return nil, fmt.Errorf("dav: XML too large")
			}
			n := &node{Name: t.Name, Attrs: t.Copy().Attr}
			if len(stack) == 0 {
				if root != nil {
					return nil, fmt.Errorf("dav: more than one root element")
				}
				root = n
			} else {
				p := stack[len(stack)-1]
				p.Children = append(p.Children, n)
			}
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, fmt.Errorf("dav: malformed XML")
			}
			n := stack[len(stack)-1]
			n.Text, n.text = string(n.text), nil
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) > 0 {
				// Comments split text into many pieces: collect them in one
				// buffer (appending strings copied everything each time).
				n := stack[len(stack)-1]
				n.text = append(n.text, t...)
			}
		}
	}
}

func (n *node) is(name xml.Name) bool { return n != nil && n.Name == name }

func (n *node) child(name xml.Name) *node {
	if n == nil {
		return nil
	}
	for _, c := range n.Children {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func (n *node) all(name xml.Name) []*node {
	if n == nil {
		return nil
	}
	var out []*node
	for _, c := range n.Children {
		if c.Name == name {
			out = append(out, c)
		}
	}
	return out
}

func (n *node) attr(local string) string {
	for _, a := range n.Attrs {
		if a.Name.Local == local {
			return a.Value
		}
	}
	return ""
}

// names lists the element names of n's children (a <prop> request).
func (n *node) names() []xml.Name {
	if n == nil {
		return nil
	}
	out := make([]xml.Name, 0, len(n.Children))
	for _, c := range n.Children {
		out = append(out, c.Name)
	}
	return out
}

// ---------------------------------------------------------------- responses

func esc(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// elem renders <name>inner</name> with the well-known prefixes; inner is
// raw (already escaped) XML.
func elem(name xml.Name, inner string) string {
	open, close := tagNames(name)
	if inner == "" {
		return "<" + open + "/>"
	}
	return "<" + open + ">" + inner + "</" + close + ">"
}

func tagNames(name xml.Name) (open, close string) {
	if p, ok := prefixes[name.Space]; ok {
		return p + ":" + name.Local, p + ":" + name.Local
	}
	if name.Space == "" {
		return name.Local, name.Local
	}
	return "x:" + name.Local + ` xmlns:x="` + esc(name.Space) + `"`, "x:" + name.Local
}

func hrefXML(p string) string { return elem(dav("href"), esc(p)) }

func statusLine(code int) string {
	return "HTTP/1.1 " + strconv.Itoa(code) + " " + http.StatusText(code)
}

// Limits of a 207 body that grows with the collection (listings, reports).
// The body is built in memory, so its size and the number of large ones in
// progress are bounded; members are loaded one at a time while it is built.
const (
	maxMultistatus = 32 << 20 // more is refused (507) or left for the next request
	bigMultistatus = 1 << 20  // from here on the answer needs one of bigSlots
	bigSlots       = 4
	bigWait        = 5 * time.Second
)

var (
	errTooMuch = errors.New("dav: answer too large")
	errBusy    = errors.New("dav: too many large answers in progress")
)

// multistatus accumulates a 207 body.
type multistatus struct {
	b strings.Builder

	q    *req // set by req.multistatus: the answer is subject to the limits above
	held bool // holds one of the module's slots for large answers
}

// multistatus starts an answer that can grow with the collection; the
// caller asks room before each member and calls done when it returns.
func (q *req) multistatus() *multistatus {
	ms := newMultistatus()
	ms.q = q
	return ms
}

// room reports whether another member may be added: errTooMuch once the
// body reached maxMultistatus. A body over bigMultistatus first takes one of
// the module's few slots for large answers (errBusy when none frees up in
// time) and keeps it until done. A slot is held until the client has read
// the answer, so one user holds at most one: a client that reads slowly
// must not keep everyone's large answers waiting.
func (m *multistatus) room() error {
	n := m.b.Len()
	if n >= maxMultistatus {
		return errTooMuch
	}
	if n < bigMultistatus || m.held || m.q == nil {
		return nil
	}
	if !m.q.m.bigBy.enter(m.q.u.ID) {
		return errBusy
	}
	t := time.NewTimer(bigWait)
	defer t.Stop()
	select {
	case m.q.m.big <- struct{}{}:
		m.held = true
		return nil
	case <-t.C:
		m.q.m.bigBy.leave(m.q.u.ID)
		return errBusy
	case <-m.q.r.Context().Done():
		m.q.m.bigBy.leave(m.q.u.ID)
		return m.q.r.Context().Err()
	}
}

// done gives the slot for large answers back (after serve, or on an error).
func (m *multistatus) done() {
	if m.held {
		m.held = false
		<-m.q.m.big
		m.q.m.bigBy.leave(m.q.u.ID)
	}
}

func newMultistatus() *multistatus {
	m := &multistatus{}
	m.b.WriteString(`<?xml version="1.0" encoding="utf-8"?>` + "\n<d:multistatus" + rootAttrs + ">")
	return m
}

// propResponse adds a response with found properties (rendered elements)
// and the names that were requested but are not defined on the resource.
func (m *multistatus) propResponse(href string, found []string, missing []xml.Name) {
	m.b.WriteString("<d:response>" + hrefXML(href))
	if len(found) > 0 || len(missing) == 0 {
		m.b.WriteString("<d:propstat><d:prop>")
		for _, f := range found {
			m.b.WriteString(f)
		}
		m.b.WriteString("</d:prop><d:status>" + statusLine(http.StatusOK) + "</d:status></d:propstat>")
	}
	if len(missing) > 0 {
		m.b.WriteString("<d:propstat><d:prop>")
		for _, n := range missing {
			m.b.WriteString(elem(n, ""))
		}
		m.b.WriteString("</d:prop><d:status>" + statusLine(http.StatusNotFound) + "</d:status></d:propstat>")
	}
	m.b.WriteString("</d:response>")
}

// statusResponse adds a response that carries only a status (deleted
// members in sync reports, missing hrefs in multiget).
func (m *multistatus) statusResponse(href string, code int) {
	m.b.WriteString("<d:response>" + hrefXML(href) + "<d:status>" + statusLine(code) + "</d:status></d:response>")
}

func (m *multistatus) raw(s string) { m.b.WriteString(s) }

func (m *multistatus) serve(w http.ResponseWriter) {
	m.b.WriteString("</d:multistatus>\n")
	w.Header().Set("Content-Type", `application/xml; charset=utf-8`)
	w.Header().Set("Content-Length", strconv.Itoa(m.b.Len()))
	w.WriteHeader(http.StatusMultiStatus)
	_, _ = io.WriteString(w, m.b.String())
	m.done()
}

// davErr is a failure answered with a status and optionally an RFC 4918
// <error> body naming the failed precondition.
type davErr struct {
	code  int
	cond  xml.Name // zero: none
	inner string   // raw XML inside the condition element
	msg   string
}

func (e *davErr) Error() string {
	if e.msg != "" {
		return e.msg
	}
	return http.StatusText(e.code)
}

func errStatus(code int, msg string) *davErr { return &davErr{code: code, msg: msg} }

func errCond(code int, cond xml.Name, inner string) *davErr {
	return &davErr{code: code, cond: cond, inner: inner}
}

func (e *davErr) write(w http.ResponseWriter) {
	h := w.Header()
	if e.cond.Local == "" {
		h.Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(e.code)
		_, _ = io.WriteString(w, e.Error()+"\n")
		return
	}
	body := `<?xml version="1.0" encoding="utf-8"?>` + "\n<d:error" + rootAttrs + ">" + elem(e.cond, e.inner) + "</d:error>\n"
	h.Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(e.code)
	_, _ = io.WriteString(w, body)
}
