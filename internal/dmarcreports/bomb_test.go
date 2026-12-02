package dmarcreports_test

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"strings"
	"testing"

	"uplancemail/internal/dmarcreports"
)

// A report document is at most MaxXMLSize bytes, but millions of empty
// list elements in it ("{}," or "<record/>") used to be decoded into
// structs before any count was checked: a mail of some 60 KB (gzip) made
// the server allocate more than a gigabyte, and since a mail is only marked
// as handled after parsing, again after every restart. Lists are now
// limited while the document is decoded.
func TestListBombs(t *testing.T) {
	fill := func(head, elem, tail string) []byte {
		var b bytes.Buffer
		b.WriteString(head)
		n := (dmarcreports.MaxXMLSize - len(head) - len(tail) - 16) / len(elem)
		b.WriteString(strings.Repeat(elem, n))
		b.WriteString(tail)
		return b.Bytes()
	}
	const jsonHead = `{"organization-name":"x","report-id":"y","date-range":{"start-datetime":"2026-01-01T00:00:00Z","end-datetime":"2026-01-02T00:00:00Z"},`
	const xmlMeta = `<org_name>x</org_name><report_id>1</report_id><date_range><begin>1764028800</begin><end>1764115199</end></date_range></report_metadata>` +
		`<policy_published><domain>uplance.test</domain></policy_published>`
	const xmlHead = `<feedback><report_metadata>` + xmlMeta
	const record = `<record><row><source_ip>192.0.2.1</source_ip><count>1</count>`
	tls := func(n func(*dmarcreports.TLSReport) int) func([]byte) (int, error) {
		return func(doc []byte) (int, error) {
			var r dmarcreports.TLSReport
			if err := json.Unmarshal(doc, &r); err != nil {
				return 0, err
			}
			return n(&r), nil
		}
	}
	dmarc := func(n func(*dmarcreports.Feedback) int) func([]byte) (int, error) {
		return func(doc []byte) (int, error) {
			var f dmarcreports.Feedback
			if err := xml.Unmarshal(doc, &f); err != nil {
				return 0, err
			}
			return n(&f), nil
		}
	}
	cases := map[string]struct {
		doc    []byte
		decode func([]byte) (int, error) // the length of the list as decoded (before Validate)
		max    int                       // -1: the document is refused
	}{
		"tls policies": {fill(jsonHead+`"policies":[`, `{},`, `{}]}`),
			tls(func(r *dmarcreports.TLSReport) int { return len(r.Policies) }), -1},
		"tls failures": {fill(jsonHead+`"policies":[{"policy":{"policy-domain":"a.test"},"failure-details":[`, `{},`, `{}]}]}`),
			tls(func(r *dmarcreports.TLSReport) int { return len(r.Policies[0].Failures) }), dmarcreports.MaxTLSFailureDetails},
		"tls policy strings": {fill(jsonHead+`"policies":[{"policy":{"policy-domain":"a.test","policy-string":[`, `"",`, `""]}}]}`),
			tls(func(r *dmarcreports.TLSReport) int { return len(r.Policies[0].Policy.Strings) }), 20 * dmarcreports.MaxTLSPolicyStrings},
		"tls mx hosts": {fill(jsonHead+`"policies":[{"policy":{"policy-domain":"a.test","mx-host":[`, `"",`, `""]}}]}`),
			tls(func(r *dmarcreports.TLSReport) int { return len(r.Policies[0].Policy.MXHosts) }), 20 * dmarcreports.MaxTLSPolicyStrings},
		"dmarc records": {fill(xmlHead, `<record/>`, `</feedback>`),
			dmarc(func(f *dmarcreports.Feedback) int { return len(f.Records) }), -1},
		"dmarc dkim results": {fill(xmlHead+record+`</row><auth_results>`, `<dkim/>`, `</auth_results></record></feedback>`),
			dmarc(func(f *dmarcreports.Feedback) int { return len(f.Records[0].Auth.DKIM) }), 20},
		"dmarc spf results": {fill(xmlHead+record+`</row><auth_results>`, `<spf/>`, `</auth_results></record></feedback>`),
			dmarc(func(f *dmarcreports.Feedback) int { return len(f.Records[0].Auth.SPF) }), 20},
		"dmarc reasons": {fill(xmlHead+record+`<policy_evaluated>`, `<reason/>`, `</policy_evaluated></row></record></feedback>`),
			dmarc(func(f *dmarcreports.Feedback) int { return len(f.Records[0].Row.Policy.Reasons) }), 20},
		"dmarc errors": {fill(`<feedback><report_metadata>`, `<error/>`, xmlMeta+record+`</row></record></feedback>`),
			dmarc(func(f *dmarcreports.Feedback) int { return len(f.Metadata.Errors) }), 20},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			n, err := c.decode(c.doc)
			switch {
			case c.max < 0 && err == nil:
				t.Errorf("the document was decoded (%d list entries)", n)
			case c.max >= 0 && (err != nil || n == 0 || n > c.max):
				t.Errorf("decoded %d list entries, want 1 to %d (err %v)", n, c.max, err)
			}
			mail := tlsMail(name, "application/gzip", "r.gz", gzipOf(t, c.doc))
			if len(mail) > 200<<10 {
				t.Fatalf("the test mail should be small, got %d bytes", len(mail))
			}
			res, err := dmarcreports.ParseMessage(strings.NewReader(mail))
			if err != nil {
				t.Fatalf("ParseMessage: %v", err)
			}
			if got := len(res.Reports) + len(res.TLSReports); c.max < 0 && (got != 0 || len(res.Errors) == 0) {
				t.Errorf("want the report refused, got %d reports, errors %v", got, res.Errors)
			} else if c.max >= 0 && (got != 1 || len(res.Errors) != 0) {
				t.Errorf("want one report, got %d, errors %v", got, res.Errors)
			}
		})
	}
}

// A zip of gzip members must not hand out more than MaxXMLSize in total
// either (it used to be MaxXMLSize per member).
func TestZipOfGzipBudget(t *testing.T) {
	doc := append([]byte("<"), bytes.Repeat([]byte{' '}, dmarcreports.MaxXMLSize/4)...)
	var files []any
	for i := range 8 {
		files = append(files, string(rune('a'+i))+".xml.gz", gzipOf(t, doc))
	}
	if _, err := dmarcreports.ExtractXML(zipOf(t, files...)); err == nil {
		t.Fatal("a zip unpacking to twice MaxXMLSize was accepted")
	}
	if docs, err := dmarcreports.ExtractXML(zipOf(t, files[:6]...)); err != nil || len(docs) != 3 {
		t.Fatalf("a zip within the limit: %d documents, %v", len(docs), err)
	}
}
