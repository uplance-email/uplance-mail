package dmarcreports

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-message"
	_ "github.com/emersion/go-message/charset" // decode non-UTF-8 header/part charsets
	"golang.org/x/net/html/charset"
)

// Size limits. Reports are small (Google: a few KB, large senders a few
// hundred KB); everything beyond these is refused rather than parsed.
const (
	MaxMessageSize    = 25 << 20 // a report mail larger than this is not looked at
	MaxAttachmentSize = 10 << 20 // one (compressed) attachment as found in the mail
	MaxXMLSize        = 20 << 20 // one decompressed XML document
	MaxReportsPerMail = 20       // XML documents taken from one mail
	MaxZipEntries     = 10       // files looked at inside one zip
	MaxRecords        = 50000    // <record> elements in one report
	MaxRecordsPerMail = 100000   // records of all reports of one mail
	maxMIMEDepth      = 8
	maxMIMEParts      = 64
)

// ErrNoReport means a mail carried nothing that looks like a DMARC or TLS-RPT report.
var ErrNoReport = errors.New("dmarcreports: no report found")

// Feedback is a parsed aggregate report (RFC 7489 appendix C). Element names
// match regardless of XML namespace (Microsoft and the DMARCbis drafts set one).
type Feedback struct {
	Version  string `xml:"version"`
	Metadata struct {
		OrgName          string `xml:"org_name"`
		Email            string `xml:"email"`
		ExtraContactInfo string `xml:"extra_contact_info"`
		ReportID         string `xml:"report_id"`
		DateRange        struct {
			Begin string `xml:"begin"`
			End   string `xml:"end"`
		} `xml:"date_range"`
		Errors shortList[string] `xml:"error"`
	} `xml:"report_metadata"`
	Policy struct {
		Domain string `xml:"domain"`
		ADKIM  string `xml:"adkim"`
		ASPF   string `xml:"aspf"`
		P      string `xml:"p"`
		SP     string `xml:"sp"`
		Pct    string `xml:"pct"`
		Fo     string `xml:"fo"`
	} `xml:"policy_published"`
	Records recordList `xml:"record"`

	// Filled by Validate.
	Begin, End time.Time
	Pct        int
}

type Record struct {
	Row struct {
		SourceIP string `xml:"source_ip"`
		Count    string `xml:"count"`
		Policy   struct {
			Disposition string            `xml:"disposition"`
			DKIM        string            `xml:"dkim"`
			SPF         string            `xml:"spf"`
			Reasons     shortList[Reason] `xml:"reason"`
		} `xml:"policy_evaluated"`
	} `xml:"row"`
	Identifiers struct {
		EnvelopeTo   string `xml:"envelope_to"`
		EnvelopeFrom string `xml:"envelope_from"`
		HeaderFrom   string `xml:"header_from"`
	} `xml:"identifiers"`
	Auth struct {
		DKIM shortList[DKIMResult] `xml:"dkim"`
		SPF  shortList[SPFResult]  `xml:"spf"`
	} `xml:"auth_results"`

	// Filled by Validate.
	IP netip.Addr `xml:"-"`
	N  int64      `xml:"-"`
}

// recordList is the <record> list of a report. It is limited while the
// document is decoded: a 20 MB document can hold millions of empty
// elements, each of which would become a struct before Validate gets to
// count them.
type recordList []Record

func (l *recordList) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	if len(*l) >= MaxRecords {
		return fmt.Errorf("too many records (more than %d)", MaxRecords)
	}
	var r Record
	if err := d.DecodeElement(&r, &start); err != nil {
		return err
	}
	*l = append(*l, r)
	return nil
}

// maxListed is how many elements a shortList decodes; Validate keeps fewer.
const maxListed = 20

// shortList is a repeated element of which only the first few matter
// (reasons, DKIM and SPF results of a record, errors of a report): the
// first maxListed are decoded, the rest is skipped unread.
type shortList[T any] []T

func (l *shortList[T]) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	if len(*l) >= maxListed {
		return d.Skip()
	}
	var v T
	if err := d.DecodeElement(&v, &start); err != nil {
		return err
	}
	*l = append(*l, v)
	return nil
}

type Reason struct {
	Type    string `xml:"type" json:"type"`
	Comment string `xml:"comment" json:"comment,omitempty"`
}

type DKIMResult struct {
	Domain   string `xml:"domain" json:"domain"`
	Selector string `xml:"selector" json:"selector,omitempty"`
	Result   string `xml:"result" json:"result"`
}

type SPFResult struct {
	Domain string `xml:"domain" json:"domain"`
	Scope  string `xml:"scope" json:"scope,omitempty"`
	Result string `xml:"result" json:"result"`
}

// Pass reports whether the record's messages passed DMARC: DKIM or SPF
// passed and was aligned with the From domain.
func (r *Record) Pass() bool {
	return r.Row.Policy.DKIM == "pass" || r.Row.Policy.SPF == "pass"
}

// Totals returns the number of messages in the report and how many passed.
func (f *Feedback) Totals() (total, pass int64) {
	for i := range f.Records {
		total += f.Records[i].N
		if f.Records[i].Pass() {
			pass += f.Records[i].N
		}
	}
	return
}

func clean(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) > max {
		s = s[:max]
	}
	return strings.ToValidUTF8(s, "")
}

func lowerWord(s string) string { return strings.ToLower(clean(s, 32)) }

// Validate normalizes the parsed values and refuses reports that lack what
// the store needs (org, id, domain, date range, sane records).
func (f *Feedback) Validate() error {
	m := &f.Metadata
	m.OrgName = clean(m.OrgName, 200)
	m.Email = clean(m.Email, 200)
	m.ExtraContactInfo = clean(m.ExtraContactInfo, 500)
	m.ReportID = clean(m.ReportID, 200)
	if m.OrgName == "" || m.ReportID == "" {
		return errors.New("report_metadata without org_name or report_id")
	}
	if len(m.Errors) > 20 {
		m.Errors = m.Errors[:20]
	}
	for i := range m.Errors {
		m.Errors[i] = clean(m.Errors[i], 500)
	}
	begin, err1 := strconv.ParseInt(strings.TrimSpace(m.DateRange.Begin), 10, 64)
	end, err2 := strconv.ParseInt(strings.TrimSpace(m.DateRange.End), 10, 64)
	if err1 != nil || err2 != nil || begin <= 0 || end < begin || end > 1<<40 {
		return errors.New("invalid date_range")
	}
	f.Begin, f.End = time.Unix(begin, 0).UTC(), time.Unix(end, 0).UTC()

	p := &f.Policy
	p.Domain = strings.TrimSuffix(strings.ToLower(clean(p.Domain, 253)), ".")
	if p.Domain == "" || strings.ContainsAny(p.Domain, " /\\@<>\"'") {
		return errors.New("invalid policy_published domain")
	}
	p.ADKIM, p.ASPF, p.P, p.SP, p.Fo = lowerWord(p.ADKIM), lowerWord(p.ASPF), lowerWord(p.P), lowerWord(p.SP), clean(p.Fo, 32)
	f.Pct = 100
	if s := strings.TrimSpace(p.Pct); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n >= 0 && n <= 100 {
			f.Pct = n
		}
	}

	if len(f.Records) > MaxRecords {
		return fmt.Errorf("too many records (%d)", len(f.Records))
	}
	for i := range f.Records {
		r := &f.Records[i]
		ip, err := netip.ParseAddr(strings.TrimSpace(r.Row.SourceIP))
		if err != nil {
			return fmt.Errorf("record %d: invalid source_ip", i+1)
		}
		r.IP = ip.Unmap()
		n, err := strconv.ParseInt(strings.TrimSpace(r.Row.Count), 10, 64)
		if err != nil || n < 0 || n > 1<<40 {
			return fmt.Errorf("record %d: invalid count", i+1)
		}
		r.N = n
		pe := &r.Row.Policy
		pe.Disposition, pe.DKIM, pe.SPF = lowerWord(pe.Disposition), lowerWord(pe.DKIM), lowerWord(pe.SPF)
		if len(pe.Reasons) > 10 {
			pe.Reasons = pe.Reasons[:10]
		}
		for j := range pe.Reasons {
			pe.Reasons[j].Type, pe.Reasons[j].Comment = lowerWord(pe.Reasons[j].Type), clean(pe.Reasons[j].Comment, 300)
		}
		id := &r.Identifiers
		id.EnvelopeTo, id.EnvelopeFrom, id.HeaderFrom = clean(id.EnvelopeTo, 253), clean(id.EnvelopeFrom, 253), strings.ToLower(clean(id.HeaderFrom, 253))
		if len(r.Auth.DKIM) > 10 {
			r.Auth.DKIM = r.Auth.DKIM[:10]
		}
		for j := range r.Auth.DKIM {
			d := &r.Auth.DKIM[j]
			d.Domain, d.Selector, d.Result = strings.ToLower(clean(d.Domain, 253)), clean(d.Selector, 100), lowerWord(d.Result)
		}
		if len(r.Auth.SPF) > 10 {
			r.Auth.SPF = r.Auth.SPF[:10]
		}
		for j := range r.Auth.SPF {
			s := &r.Auth.SPF[j]
			s.Domain, s.Scope, s.Result = strings.ToLower(clean(s.Domain, 253)), lowerWord(s.Scope), lowerWord(s.Result)
		}
	}
	return nil
}

// ParseXML parses one aggregate report document.
func ParseXML(data []byte) (*Feedback, error) {
	if len(data) > MaxXMLSize {
		return nil, errors.New("report XML too large")
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.CharsetReader = charset.NewReaderLabel
	var f Feedback
	start, err := firstElement(dec)
	if err != nil {
		return nil, fmt.Errorf("parse XML: %w", err)
	}
	if start.Name.Local != "feedback" {
		return nil, fmt.Errorf("not a DMARC report (root element <%s>)", start.Name.Local)
	}
	if err := dec.DecodeElement(&f, &start); err != nil {
		return nil, fmt.Errorf("parse XML: %w", err)
	}
	if err := f.Validate(); err != nil {
		return nil, err
	}
	return &f, nil
}

func firstElement(dec *xml.Decoder) (xml.StartElement, error) {
	for {
		tok, err := dec.Token()
		if err != nil {
			return xml.StartElement{}, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			return t, nil
		case xml.Directive:
			// A DOCTYPE is never part of a report; refuse instead of ignoring.
			return xml.StartElement{}, errors.New("DOCTYPE not allowed")
		}
	}
}

var (
	magicGzip = []byte{0x1f, 0x8b}
	magicZip  = []byte("PK\x03\x04")
)

// readLimited reads at most limit bytes and fails if there is more.
func readLimited(r io.Reader, limit int64, what string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s larger than %d bytes", what, limit)
	}
	return data, nil
}

// ExtractXML returns the report documents in an attachment: plain XML or
// JSON (TLS-RPT), gzip (.xml.gz, .json.gz) or zip (.zip, also holding
// .xml.gz). Decompressed sizes are limited, so a zip or gzip bomb stops at
// MaxXMLSize. isJSON tells the two document kinds apart.
func ExtractXML(data []byte) ([][]byte, error) { return extract(data, 0) }

func extract(data []byte, depth int) ([][]byte, error) {
	switch {
	case bytes.HasPrefix(data, magicGzip):
		if depth > 1 {
			return nil, errors.New("nested archive too deep")
		}
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("gzip: %w", err)
		}
		zr.Multistream(false)
		out, err := readLimited(zr, MaxXMLSize, "decompressed gzip")
		if err != nil {
			return nil, err
		}
		return extract(out, depth+1)
	case bytes.HasPrefix(data, magicZip):
		if depth > 1 {
			return nil, errors.New("nested archive too deep")
		}
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil, fmt.Errorf("zip: %w", err)
		}
		var docs [][]byte
		var total, unpacked int64
		seen := 0
		for _, f := range zr.File {
			if f.FileInfo().IsDir() {
				continue
			}
			if seen++; seen > MaxZipEntries {
				return nil, errors.New("too many files in zip")
			}
			if f.UncompressedSize64 > MaxXMLSize {
				return nil, fmt.Errorf("zip entry %q larger than %d bytes", path.Base(f.Name), MaxXMLSize)
			}
			rc, err := f.Open()
			if err != nil {
				return nil, fmt.Errorf("zip entry: %w", err)
			}
			b, err := readLimited(rc, MaxXMLSize-total, "decompressed zip")
			rc.Close()
			if err != nil {
				return nil, err
			}
			total += int64(len(b))
			inner, err := extract(b, depth+1)
			if err != nil {
				return nil, err
			}
			// Entries that are gzip themselves count unpacked, so that the
			// whole zip never yields more than MaxXMLSize.
			for _, d := range inner {
				if unpacked += int64(len(d)); unpacked > MaxXMLSize {
					return nil, fmt.Errorf("zip unpacks to more than %d bytes", MaxXMLSize)
				}
			}
			docs = append(docs, inner...)
		}
		if len(docs) == 0 {
			return nil, errors.New("zip without a report")
		}
		return docs, nil
	default:
		t := bytes.TrimLeft(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), " \t\r\n")
		if !bytes.HasPrefix(t, []byte("<")) && !bytes.HasPrefix(t, []byte("{")) {
			return nil, errors.New("not XML, JSON, gzip or zip")
		}
		return [][]byte{data}, nil
	}
}

// isJSON reports whether a document from extract is JSON (a TLS-RPT
// report) rather than XML: its first non-space byte is '{'.
func isJSON(doc []byte) bool {
	t := bytes.TrimLeft(bytes.TrimPrefix(doc, []byte("\xef\xbb\xbf")), " \t\r\n")
	return len(t) > 0 && t[0] == '{'
}

// Candidate reports whether a MIME part may hold a report.
func candidate(ct, filename string) bool {
	name := strings.ToLower(filename)
	for _, ext := range []string{".xml", ".json", ".gz", ".gzip", ".zip"} {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	switch ct {
	case "application/zip", "application/x-zip", "application/x-zip-compressed", "application/gzip", "application/x-gzip",
		"application/xml", "text/xml", "application/octet-stream",
		"application/tlsrpt+gzip", "application/tlsrpt+json", "application/json":
		return true
	}
	return false
}

// MailResult is what ParseMessage found in one mail.
type MailResult struct {
	Subject string
	// AuthResults are the mail's Authentication-Results fields, top to
	// bottom (reportAuth picks ours).
	AuthResults []string
	Reports     []*Feedback  // DMARC aggregate reports
	TLSReports  []*TLSReport // TLS-RPT reports (RFC 8460)
	Errors      []error      // per attachment problems (the mail may still have yielded reports)
}

func (m *MailResult) count() int { return len(m.Reports) + len(m.TLSReports) }

// ParseMessage reads a mail (at most MaxMessageSize bytes) and returns every
// DMARC aggregate report and TLS-RPT report attached to it (together at
// most MaxReportsPerMail). A mail without any is ErrNoReport.
func ParseMessage(r io.Reader) (*MailResult, error) {
	e, err := message.Read(io.LimitReader(r, MaxMessageSize))
	if e == nil {
		return nil, fmt.Errorf("read mail: %w", err)
	}
	res := &MailResult{}
	if s, err := e.Header.Text("Subject"); err == nil || s != "" {
		res.Subject = clean(s, 300)
	}
	if v := e.Header.Values("Authentication-Results"); len(v) > 5 {
		res.AuthResults = v[:5] // ours is on top; the rest is never read
	} else {
		res.AuthResults = v
	}
	parts, records := 0, 0
	var walk func(e *message.Entity, depth int)
	walk = func(e *message.Entity, depth int) {
		if mr := e.MultipartReader(); mr != nil {
			if depth >= maxMIMEDepth {
				return
			}
			for {
				child, err := mr.NextPart()
				if err == io.EOF || child == nil {
					return
				}
				walk(child, depth+1)
				if parts > maxMIMEParts || res.count() >= MaxReportsPerMail {
					return
				}
			}
		}
		if parts++; parts > maxMIMEParts {
			return
		}
		ct, _, _ := e.Header.ContentType()
		ct = strings.ToLower(ct)
		var filename string
		if _, params, err := e.Header.ContentDisposition(); err == nil {
			filename = params["filename"]
		}
		if filename == "" {
			if _, params, err := mime.ParseMediaType(e.Header.Get("Content-Type")); err == nil {
				filename = params["name"]
			}
		}
		if !candidate(ct, filename) {
			return
		}
		data, err := readLimited(e.Body, MaxAttachmentSize, "attachment")
		if err != nil {
			res.Errors = append(res.Errors, err)
			return
		}
		docs, err := ExtractXML(data)
		if err != nil {
			res.Errors = append(res.Errors, fmt.Errorf("%s: %w", nameOr(filename, ct), err))
			return
		}
		for _, d := range docs {
			if res.count() >= MaxReportsPerMail {
				res.Errors = append(res.Errors, errors.New("too many reports in one mail"))
				return
			}
			if isJSON(d) {
				tr, err := ParseTLSRPT(d)
				if err != nil {
					res.Errors = append(res.Errors, fmt.Errorf("%s: %w", nameOr(filename, ct), err))
					continue
				}
				res.TLSReports = append(res.TLSReports, tr)
				continue
			}
			f, err := ParseXML(d)
			if err != nil {
				res.Errors = append(res.Errors, fmt.Errorf("%s: %w", nameOr(filename, ct), err))
				continue
			}
			if records += len(f.Records); records > MaxRecordsPerMail {
				res.Errors = append(res.Errors, fmt.Errorf("too many records in one mail (more than %d)", MaxRecordsPerMail))
				parts = maxMIMEParts + 1 // stop reading the mail
				return
			}
			res.Reports = append(res.Reports, f)
		}
	}
	walk(e, 0)
	if res.count() == 0 && len(res.Errors) == 0 {
		return res, ErrNoReport
	}
	return res, nil
}

func nameOr(name, ct string) string {
	if name != "" {
		return path.Base(name)
	}
	return ct
}
