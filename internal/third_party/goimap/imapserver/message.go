package imapserver

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"

	gomessage "github.com/emersion/go-message"
	"github.com/emersion/go-message/mail"
	"github.com/emersion/go-message/textproto"

	"github.com/emersion/go-imap/v2"
)

// ExtractBodySection extracts a section of a message body.
//
// It can be used by server backends to implement Session.Fetch.
func ExtractBodySection(r io.Reader, item *imap.FetchItemBodySection) []byte {
	var (
		header textproto.Header
		body   io.Reader
	)

	br := bufio.NewReader(r)
	header, err := textproto.ReadHeader(br)
	if err != nil {
		return nil
	}
	body = br

	parentMediaType, header, body := findMessagePart(header, body, item.Part)
	if body == nil {
		return nil
	}

	if len(item.Part) > 0 {
		switch item.Specifier {
		case imap.PartSpecifierHeader, imap.PartSpecifierText:
			header, body = openMessagePart(header, body, parentMediaType)
		}
	}

	// Filter header fields
	if len(item.HeaderFields) > 0 {
		keep := make(map[string]struct{})
		for _, k := range item.HeaderFields {
			keep[strings.ToLower(k)] = struct{}{}
		}
		for field := header.Fields(); field.Next(); {
			if _, ok := keep[strings.ToLower(field.Key())]; !ok {
				field.Del()
			}
		}
	}
	for _, k := range item.HeaderFieldsNot {
		header.Del(k)
	}

	// Write the requested data to a buffer, keeping only the partial range
	buf := newPartialBuffer(item.Partial)

	writeHeader := true
	switch item.Specifier {
	case imap.PartSpecifierNone:
		writeHeader = len(item.Part) == 0
	case imap.PartSpecifierText:
		writeHeader = false
	}
	if writeHeader {
		if err := textproto.WriteHeader(buf, header); err != nil {
			return buf.result(err)
		}
	}

	switch item.Specifier {
	case imap.PartSpecifierNone, imap.PartSpecifierText:
		if _, err := io.Copy(buf, body); err != nil {
			return buf.result(err)
		}
	}

	return buf.result(nil)
}

func findMessagePart(header textproto.Header, body io.Reader, partPath []int) (string, textproto.Header, io.Reader) {
	// First part of non-multipart message refers to the message itself
	msgHeader := gomessage.Header{Header: header}
	mediaType, _, _ := msgHeader.ContentType()
	if !strings.HasPrefix(mediaType, "multipart/") && len(partPath) > 0 && partPath[0] == 1 {
		partPath = partPath[1:]
	}

	var parentMediaType string
	for i := 0; i < len(partPath); i++ {
		partNum := partPath[i]

		header, body = openMessagePart(header, body, parentMediaType)

		msgHeader := gomessage.Header{Header: header}
		mediaType, typeParams, _ := msgHeader.ContentType()
		// uplancemail: a multipart without a boundary is a single text part,
		// as in ExtractBodyStructure.
		if !strings.HasPrefix(mediaType, "multipart/") || typeParams["boundary"] == "" {
			if partNum != 1 {
				return "", textproto.Header{}, nil
			}
			continue
		}

		// uplancemail: the bytes before the first part are kept, so a body
		// whose boundary never occurs can still be served as part 1.
		pre := &prefixRecorder{r: body}
		mr := textproto.NewMultipartReader(pre, typeParams["boundary"])
		found := false
		for j := 1; j <= partNum; j++ {
			p, err := mr.NextPart()
			if err != nil && j == 1 && partNum == 1 {
				body = io.MultiReader(bytes.NewReader(pre.buf.Bytes()), pre.r)
				found = true
				break
			}
			if err != nil {
				return "", textproto.Header{}, nil
			}
			pre.stop()

			if j == partNum {
				parentMediaType = mediaType
				header = p.Header
				body = p
				found = true
				break
			}
		}
		if !found {
			return "", textproto.Header{}, nil
		}
	}

	return parentMediaType, header, body
}

// prefixRecorder keeps what is read through it until stop is called.
type prefixRecorder struct {
	r       io.Reader
	buf     bytes.Buffer
	stopped bool
}

func (p *prefixRecorder) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if !p.stopped {
		p.buf.Write(b[:n])
	}
	return n, err
}

func (p *prefixRecorder) stop() {
	p.stopped = true
	p.buf = bytes.Buffer{}
}

func openMessagePart(header textproto.Header, body io.Reader, parentMediaType string) (textproto.Header, io.Reader) {
	msgHeader := gomessage.Header{Header: header}
	mediaType, _, _ := msgHeader.ContentType()
	if !msgHeader.Has("Content-Type") && parentMediaType == "multipart/digest" {
		mediaType = "message/rfc822"
	}
	if mediaType == "message/rfc822" || mediaType == "message/global" {
		br := bufio.NewReader(body)
		header, _ = textproto.ReadHeader(br)
		return header, br
	}
	return header, body
}

// partialBuffer keeps only the bytes of a section within a partial range
// (uplancemail: instead of buffering the whole section and slicing it), and
// ends the copy once the range is complete.
type partialBuffer struct {
	buf        bytes.Buffer
	skip, size int64 // size < 0: no limit
}

var errPartialDone = errors.New("imapserver: partial range complete")

func newPartialBuffer(partial *imap.SectionPartial) *partialBuffer {
	if partial == nil {
		return &partialBuffer{size: -1}
	}
	return &partialBuffer{skip: partial.Offset, size: partial.Size}
}

func (b *partialBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if b.skip > 0 {
		k := min(b.skip, int64(len(p)))
		b.skip -= k
		p = p[k:]
	}
	if b.size >= 0 {
		if rem := b.size - int64(b.buf.Len()); int64(len(p)) >= rem {
			b.buf.Write(p[:rem])
			return n, errPartialDone
		}
	}
	b.buf.Write(p)
	return n, nil
}

// result returns the section, or nil after a read error other than the
// range being complete.
func (b *partialBuffer) result(err error) []byte {
	if err != nil && !errors.Is(err, errPartialDone) {
		return nil
	}
	if b.skip > 0 {
		return nil // offset beyond the end
	}
	return b.buf.Bytes()
}

func ExtractBinarySection(r io.Reader, item *imap.FetchItemBinarySection) []byte {
	var (
		header textproto.Header
		body   io.Reader
	)

	br := bufio.NewReader(r)
	header, err := textproto.ReadHeader(br)
	if err != nil {
		return nil
	}
	body = br

	_, header, body = findMessagePart(header, body, item.Part)
	if body == nil {
		return nil
	}

	part, err := gomessage.New(gomessage.Header{Header: header}, body)
	if err != nil {
		return nil
	}

	// Write the requested data to a buffer, keeping only the partial range
	buf := newPartialBuffer(item.Partial)

	if len(item.Part) == 0 {
		if err := textproto.WriteHeader(buf, part.Header.Header); err != nil {
			return buf.result(err)
		}
	}

	if _, err := io.Copy(buf, part.Body); err != nil {
		return buf.result(err)
	}

	return buf.result(nil)
}

func ExtractBinarySectionSize(r io.Reader, item *imap.FetchItemBinarySectionSize) uint32 {
	// uplancemail: counted, not buffered
	br := bufio.NewReader(r)
	header, err := textproto.ReadHeader(br)
	if err != nil {
		return 0
	}
	_, header, body := findMessagePart(header, br, item.Part)
	if body == nil {
		return 0
	}
	part, err := gomessage.New(gomessage.Header{Header: header}, body)
	if err != nil {
		return 0
	}
	n := &lineCounter{}
	if len(item.Part) == 0 {
		if err := textproto.WriteHeader(n, part.Header.Header); err != nil {
			return 0
		}
	}
	if _, err := io.Copy(n, part.Body); err != nil {
		return 0
	}
	return uint32(n.bytes)
}

// ExtractEnvelope returns a message envelope from its header.
//
// It can be used by server backends to implement Session.Fetch.
func ExtractEnvelope(h textproto.Header) *imap.Envelope {
	mh := mail.Header{Header: gomessage.Header{Header: h}}
	date, _ := mh.Date()
	subject, _ := mh.Subject()
	inReplyTo, _ := mh.MsgIDList("In-Reply-To")
	messageID, _ := mh.MessageID()
	return &imap.Envelope{
		Date:      date,
		Subject:   subject,
		From:      parseAddressList(mh, "From"),
		Sender:    parseAddressList(mh, "Sender"),
		ReplyTo:   parseAddressList(mh, "Reply-To"),
		To:        parseAddressList(mh, "To"),
		Cc:        parseAddressList(mh, "Cc"),
		Bcc:       parseAddressList(mh, "Bcc"),
		InReplyTo: inReplyTo,
		MessageID: messageID,
	}
}

func parseAddressList(mh mail.Header, k string) []imap.Address {
	// TODO: handle groups
	addrs, _ := mh.AddressList(k)
	var l []imap.Address
	for _, addr := range addrs {
		mailbox, host, ok := strings.Cut(addr.Address, "@")
		if !ok {
			continue
		}
		l = append(l, imap.Address{
			Name:    addr.Name,
			Mailbox: mailbox,
			Host:    host,
		})
	}
	return l
}

// ExtractBodyStructure extracts the structure of a message body.
//
// It can be used by server backends to implement Session.Fetch.
func ExtractBodyStructure(r io.Reader) imap.BodyStructure {
	br := bufio.NewReader(r)
	header, _ := textproto.ReadHeader(br)
	var parts int
	return extractBodyStructure(header, br, 0, &parts)
}

// uplancemail: limits as in internal/mailmsg. Nesting and part count are
// attacker-controlled; deeper or further parts are reported as leaves.
const (
	maxBodyStructureDepth = 32
	maxBodyStructureParts = 500
)

// lineCounter counts the bytes and lines passing through it, so part sizes
// are measured without buffering the part.
type lineCounter struct {
	r            io.Reader
	bytes, lines int64
}

func (c *lineCounter) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.count(b[:n])
	return n, err
}

func (c *lineCounter) Write(b []byte) (int, error) {
	c.count(b)
	return len(b), nil
}

func (c *lineCounter) count(b []byte) {
	c.bytes += int64(len(b))
	c.lines += int64(bytes.Count(b, []byte("\n")))
}

func extractBodyStructure(rawHeader textproto.Header, r io.Reader, depth int, parts *int) imap.BodyStructure {
	header := gomessage.Header{Header: rawHeader}
	*parts++

	mediaType, typeParams, _ := header.ContentType()
	primaryType, subType, _ := strings.Cut(mediaType, "/")
	nested := depth < maxBodyStructureDepth && *parts < maxBodyStructureParts
	body := &lineCounter{r: r}

	if primaryType == "multipart" && nested && typeParams["boundary"] != "" {
		bs := &imap.BodyStructureMultiPart{Subtype: subType}
		mr := textproto.NewMultipartReader(body, typeParams["boundary"])
		for *parts < maxBodyStructureParts {
			part, _ := mr.NextPart()
			if part == nil {
				break
			}
			bs.Children = append(bs.Children, extractBodyStructure(part.Header, part, depth+1, parts))
		}
		if len(bs.Children) > 0 {
			bs.Extended = &imap.BodyStructureMultiPartExt{
				Params:      typeParams,
				Disposition: getContentDisposition(header),
				Language:    getContentLanguage(header),
				Location:    header.Get("Content-Location"),
			}
			return bs
		}
		// uplancemail: the boundary never occurs; body has counted every
		// byte the multipart reader consumed.
	}
	if primaryType == "multipart" && nested {
		// uplancemail: a multipart needs a child, so one without a boundary,
		// or whose boundary never occurs, is reported as a single text/plain
		// part, as Dovecot does.
		primaryType, subType, typeParams = "text", "plain", plainParams(typeParams)
	} else if primaryType == "" || subType == "" {
		// uplancemail: a missing or malformed Content-Type is text/plain
		// (RFC 2045 section 5.2).
		primaryType, subType, typeParams = "text", "plain", plainParams(nil)
	}

	bs := &imap.BodyStructureSinglePart{
		Type:        primaryType,
		Subtype:     subType,
		Params:      typeParams,
		ID:          header.Get("Content-Id"),
		Description: header.Get("Content-Description"),
		Encoding:    header.Get("Content-Transfer-Encoding"),
	}
	if (mediaType == "message/rfc822" || mediaType == "message/global") && nested {
		br := bufio.NewReader(body)
		childHeader, _ := textproto.ReadHeader(br)
		child := extractBodyStructure(childHeader, br, depth+1, parts)
		io.Copy(io.Discard, br)
		bs.MessageRFC822 = &imap.BodyStructureMessageRFC822{
			Envelope:      ExtractEnvelope(childHeader),
			BodyStructure: child,
			NumLines:      body.lines,
		}
	} else {
		io.Copy(io.Discard, body)
	}
	bs.Size = uint32(body.bytes)
	if primaryType == "text" {
		bs.Text = &imap.BodyStructureText{
			NumLines: body.lines,
		}
	}
	bs.Extended = &imap.BodyStructureSinglePartExt{
		Disposition: getContentDisposition(header),
		Language:    getContentLanguage(header),
		Location:    header.Get("Content-Location"),
	}
	return bs
}

// plainParams keeps the charset of a part reported as text/plain in place of
// its declared type, defaulting to us-ascii as RFC 2045 does.
func plainParams(params map[string]string) map[string]string {
	if cs := params["charset"]; cs != "" {
		return map[string]string{"charset": cs}
	}
	return map[string]string{"charset": "us-ascii"}
}

func getContentDisposition(header gomessage.Header) *imap.BodyStructureDisposition {
	disp, dispParams, _ := header.ContentDisposition()
	if disp == "" {
		return nil
	}
	return &imap.BodyStructureDisposition{
		Value:  disp,
		Params: dispParams,
	}
}

func getContentLanguage(header gomessage.Header) []string {
	v := header.Get("Content-Language")
	if v == "" {
		return nil
	}
	// TODO: handle CFWS
	l := strings.Split(v, ",")
	for i, lang := range l {
		l[i] = strings.TrimSpace(lang)
	}
	return l
}
