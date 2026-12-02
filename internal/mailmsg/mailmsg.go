// Package mailmsg parses RFC 5322/MIME messages into the shapes the rest of
// the system needs: cached header metadata for the store (Meta) and a
// display-oriented body (Body) for the web API.
//
// Parsing is best-effort by design: a malformed message must still be
// storable, so ParseMeta never returns an error.
package mailmsg

import (
	"errors"
	"io"
	"mime"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/emersion/go-message"
	_ "github.com/emersion/go-message/charset" // decode non-UTF-8 charsets
	"github.com/emersion/go-message/mail"
	"golang.org/x/text/encoding/charmap"
)

// Limits applied while parsing.
const (
	MaxIndexText   = 256 << 10 // bytes of body text kept for search/preview
	MaxDisplayText = 2 << 20   // bytes of text or HTML returned per message by ParseBody
	PreviewRunes   = 200
	maxParts       = 500
	// maxDepth bounds the MIME nesting that is parsed (every level wraps
	// the reader of the one above). It matches the IMAP BODYSTRUCTURE limit
	// (third_party/goimap/imapserver). ParseMeta still indexes the text of
	// a multipart nested deeper, as raw text.
	maxDepth = 32
)

// Address is one mailbox from an address header.
type Address struct {
	Name  string `json:"name,omitempty"`
	Email string `json:"email"`
}

// Meta is the header metadata cached in the messages table.
type Meta struct {
	MessageID  string   // without angle brackets; "" if absent
	InReplyTo  string   // first id of In-Reply-To
	References []string // References followed by In-Reply-To ids, deduplicated
	Subject    string
	Date       time.Time // zero if absent/unparseable

	From, Sender, ReplyTo, To, Cc, Bcc []Address

	// FromFields and SenderFields count the From and Sender header fields.
	// RFC 5322 allows one of each; a second one is an address the sender
	// checks would otherwise not see (Get reads only the first), so
	// submission refuses it (outbound's checkUser).
	FromFields, SenderFields int

	Preview         string   // first PreviewRunes of readable text
	Text            string   // plain text for full-text search, capped at MaxIndexText
	HasAttachments  bool     // at least one non-inline attachment
	AttachmentNames []string // filenames of all attachments
}

// Part describes one leaf MIME part.
type Part struct {
	ID          string `json:"id"` // IMAP-style section path: "1", "2.1", ...
	ContentType string `json:"contentType"`
	Charset     string `json:"charset,omitempty"`
	Filename    string `json:"filename,omitempty"`
	ContentID   string `json:"contentId,omitempty"` // without angle brackets
	Disposition string `json:"disposition,omitempty"`
	Inline      bool   `json:"inline"` // referenced by cid: or disposition inline
	Size        int64  `json:"size"`   // decoded bytes; filled by ParseBody only
}

// IsAttachment reports whether the part should be offered as a file rather
// than rendered as the message body.
func (p *Part) IsAttachment() bool {
	if p.Disposition == "attachment" || p.Filename != "" {
		return true
	}
	return p.ContentType != "text/plain" && p.ContentType != "text/html"
}

// Body is the display form of a message.
type Body struct {
	Text        string // concatenated text/plain body parts
	HTML        string // concatenated text/html body parts, UNSANITIZED
	Attachments []Part
	Truncated   bool // Text or HTML hit MaxDisplayText
}

var errStop = errors.New("stop")

// walk reads a message and calls fn for every leaf part in document order.
// fn may read body (transfer-decoded, text converted to UTF-8); unread data is
// skipped. The returned header is the top-level one (zero value if the header
// block could not be parsed at all).
func walk(r io.Reader, fn func(p Part, body io.Reader) error) (mail.Header, error) {
	return walkWith(r, walkOpts{}, fn)
}

// walkOpts: for the search index (ParseMeta), a message/rfc822 part is
// walked into after it was reported itself (fn gets it with an empty
// body), and a multipart nested beyond maxDepth is reported as one
// text/plain part with its raw content. The part budget (maxParts) covers
// the whole walk.
type walkOpts struct {
	intoMessages bool
	rawTooDeep   bool
}

func walkWith(r io.Reader, o walkOpts, fn func(p Part, body io.Reader) error) (mail.Header, error) {
	e, err := message.Read(r)
	if e == nil {
		return mail.Header{}, err
	}
	n := 0
	werr := walkEntity(e, nil, 0, &n, o, fn)
	if errors.Is(werr, errStop) {
		werr = nil
	}
	return mail.Header{Header: e.Header}, werr
}

func tolerable(err error) bool {
	return err == nil || message.IsUnknownCharset(err) || message.IsUnknownEncoding(err)
}

func walkEntity(e *message.Entity, path []int, depth int, n *int, o walkOpts, fn func(Part, io.Reader) error) error {
	if mr := e.MultipartReader(); mr != nil {
		if depth < maxDepth {
			for i := 1; ; i++ {
				child, err := mr.NextPart()
				if err == io.EOF {
					return nil
				}
				if child == nil || !tolerable(err) {
					return nil // truncated/corrupt multipart: keep what we have
				}
				if err := walkEntity(child, append(path[:len(path):len(path)], i), depth+1, n, o, fn); err != nil {
					return err
				}
			}
		}
		if o.rawTooDeep {
			*n++
			if *n > maxParts {
				return errStop
			}
			return fn(Part{ID: partID(path), ContentType: "text/plain"}, e.Body)
		}
	}
	*n++
	if *n > maxParts {
		return errStop
	}
	if len(path) == 0 {
		path = []int{1}
	}
	p := describe(e, path)
	if o.intoMessages && depth < maxDepth && (p.ContentType == "message/rfc822" || p.ContentType == "message/global") {
		if err := fn(p, strings.NewReader("")); err != nil {
			return err
		}
		inner, err := message.Read(e.Body)
		if inner == nil {
			return nil
		}
		_ = err // as walk: a damaged inner header still has a body
		// The attached message's subject is part of the text it adds.
		if subj := headerText(mail.Header{Header: inner.Header}, "Subject"); subj != "" {
			if err := fn(Part{ID: p.ID, ContentType: "text/plain"}, strings.NewReader(subj)); err != nil {
				return err
			}
		}
		return walkEntity(inner, path, depth+1, n, o, fn)
	}
	return fn(p, e.Body)
}

func partID(path []int) string {
	if len(path) == 0 {
		return "1"
	}
	ids := make([]string, len(path))
	for i, p := range path {
		ids[i] = strconv.Itoa(p)
	}
	return strings.Join(ids, ".")
}

func describe(e *message.Entity, path []int) Part {
	ct, params, _ := e.Header.ContentType()
	if ct == "" {
		ct = "text/plain"
	}
	disp, dparams, _ := e.Header.ContentDisposition()
	name := dparams["filename"]
	if name == "" {
		name = params["name"]
	}
	if dec, err := new(mime.WordDecoder).DecodeHeader(name); err == nil {
		name = dec
	}
	cid := strings.Trim(strings.TrimSpace(e.Header.Get("Content-Id")), "<>")
	p := Part{
		ID:          partID(path),
		ContentType: strings.ToLower(ct),
		Charset:     strings.ToLower(params["charset"]),
		Filename:    ToUTF8(name),
		ContentID:   cid,
		Disposition: strings.ToLower(disp),
	}
	p.Inline = p.Disposition == "inline" || (p.Disposition == "" && cid != "")
	return p
}

// readCapped reads up to limit bytes of UTF-8 text and reports whether more
// was available. A multi-byte sequence cut by the limit is dropped.
func readCapped(r io.Reader, limit int) (string, bool) {
	if limit <= 0 {
		return "", true
	}
	b, _ := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	trunc := len(b) > limit
	if trunc {
		b = b[:limit]
		for i := 0; i < utf8.UTFMax && len(b) > 0; i++ {
			if r, _ := utf8.DecodeLastRune(b); r != utf8.RuneError {
				break
			}
			b = b[:len(b)-1]
		}
	}
	return ToUTF8(string(b)), trunc
}

// ToUTF8 returns s with every byte that is not part of valid UTF-8 read as
// Windows-1252 (a superset of Latin-1 for text): raw 8-bit headers and
// Latin-1 bodies labelled UTF-8 (or with an unknown charset) are almost
// always that, and show as the intended letters instead of "�".
func ToUTF8(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + len(s)/4)
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size <= 1 {
			b.WriteRune(charmap.Windows1252.DecodeByte(s[i]))
			i++
			continue
		}
		b.WriteRune(r)
		i += size
	}
	return b.String()
}

// ParseMeta extracts cached header metadata, a preview and index text.
func ParseMeta(r io.Reader) *Meta {
	m := &Meta{}
	var text, html strings.Builder
	h, _ := walkWith(r, walkOpts{intoMessages: true, rawTooDeep: true}, func(p Part, body io.Reader) error {
		if p.IsAttachment() {
			if p.Filename != "" {
				m.AttachmentNames = append(m.AttachmentNames, p.Filename)
			}
			if !p.Inline || p.Disposition == "attachment" {
				m.HasAttachments = true
			}
			return nil
		}
		dst := &text
		if p.ContentType == "text/html" {
			dst = &html
		}
		s, _ := readCapped(body, MaxIndexText-dst.Len())
		dst.WriteString(s)
		dst.WriteByte('\n')
		return nil
	})
	m.Text = strings.TrimSpace(text.String())
	if m.Text == "" {
		m.Text = HTMLToText(html.String())
	}
	m.Preview = makePreview(m.Text)
	// PGP/MIME (RFC 3156): the server sees only the version part and the
	// ciphertext, which would count as an attachment on every encrypted
	// message. Whether the real message has attachments is unknown here;
	// the reader sees them once it is decrypted.
	if ct, _, err := h.ContentType(); err == nil && ct == "multipart/encrypted" {
		m.HasAttachments, m.AttachmentNames = false, nil
	}

	m.Subject = headerText(h, "Subject")
	if d, err := h.Date(); err == nil {
		m.Date = d
	}
	if ids := msgIDs(h.Get("Message-Id")); len(ids) > 0 {
		m.MessageID = ids[0]
	} else {
		m.MessageID = strings.ToValidUTF8(strings.Trim(strings.TrimSpace(h.Get("Message-Id")), "<>"), "�")
	}
	irt := msgIDs(h.Get("In-Reply-To"))
	if len(irt) > 0 {
		m.InReplyTo = irt[0]
	}
	seen := map[string]bool{}
	for _, id := range append(msgIDs(h.Get("References")), irt...) {
		if !seen[id] {
			seen[id] = true
			m.References = append(m.References, id)
		}
	}
	m.From = addrList(h, "From")
	m.Sender = addrList(h, "Sender")
	m.FromFields = len(h.Values("From"))
	m.SenderFields = len(h.Values("Sender"))
	m.ReplyTo = addrList(h, "Reply-To")
	m.To = addrList(h, "To")
	m.Cc = addrList(h, "Cc")
	m.Bcc = addrList(h, "Bcc")
	return m
}

// ParseBody extracts the displayable body and the attachment list.
// The HTML is returned exactly as sent: callers MUST sanitize or sandbox it.
func ParseBody(r io.Reader) (*Body, error) {
	b := &Body{}
	var text, html strings.Builder
	_, err := walk(r, func(p Part, body io.Reader) error {
		if p.IsAttachment() {
			p.Size, _ = io.Copy(io.Discard, body)
			b.Attachments = append(b.Attachments, p)
			return nil
		}
		dst := &text
		if p.ContentType == "text/html" {
			dst = &html
		}
		s, trunc := readCapped(body, MaxDisplayText-dst.Len())
		if trunc {
			b.Truncated = true
		}
		if dst.Len() > 0 && s != "" {
			dst.WriteByte('\n')
		}
		dst.WriteString(s)
		return nil
	})
	b.Text, b.HTML = text.String(), html.String()
	if !tolerable(err) && b.Text == "" && b.HTML == "" && len(b.Attachments) == 0 {
		return b, err
	}
	return b, nil
}

// ErrPartNotFound is returned by ReadPart for an unknown part id.
var ErrPartNotFound = errors.New("mailmsg: part not found")

// ReadPart locates the leaf part with the given id and passes its decoded
// content to fn (attachment download).
func ReadPart(r io.Reader, id string, fn func(p Part, body io.Reader) error) error {
	found := false
	var ferr error
	_, err := walk(r, func(p Part, body io.Reader) error {
		if p.ID != id {
			return nil
		}
		found = true
		ferr = fn(p, body)
		return errStop
	})
	if found {
		return ferr
	}
	if err != nil && !tolerable(err) {
		return err
	}
	return ErrPartNotFound
}

func headerText(h mail.Header, key string) string {
	s, err := h.Text(key)
	if err != nil && s == "" {
		s = h.Get(key)
	}
	return strings.TrimSpace(ToUTF8(s))
}

var msgIDRe = regexp.MustCompile(`<([^<>\s]+)>`)

func msgIDs(v string) []string {
	var out []string
	for _, m := range msgIDRe.FindAllStringSubmatch(v, 100) {
		out = append(out, strings.ToValidUTF8(m[1], "�"))
	}
	return out
}

// addrList reads the addresses of every key header field, not only the
// first: a repeated From or Sender must not hide an address from the
// sender checks.
func addrList(h mail.Header, key string) []Address {
	var out []Address
	for _, raw := range h.Values(key) {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		var one mail.Header
		one.Set(key, ToUTF8(raw)) // raw 8-bit names (RFC 6532 allows UTF-8)
		list, err := one.AddressList(key)
		if err != nil || len(list) == 0 {
			// Unparseable: keep the raw text so list views still show something.
			out = append(out, Address{Name: headerText(one, key)})
			continue
		}
		for _, a := range list {
			out = append(out, Address{
				Name:  ToUTF8(a.Name),
				Email: strings.ToValidUTF8(a.Address, "�"),
			})
		}
	}
	return out
}

func makePreview(text string) string {
	var b strings.Builder
	n := 0
	space := false
	for _, r := range text {
		switch r {
		case ' ', 0x0a, 0x0d, 0x09, 0x00a0, 0x200b, 0xfeff:
			space = b.Len() > 0
			continue
		}
		if space {
			b.WriteByte(' ')
			n++
			space = false
		}
		b.WriteRune(r)
		n++
		if n >= PreviewRunes {
			break
		}
	}
	return b.String()
}
