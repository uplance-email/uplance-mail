package dmarcreports_test

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/dmarcreports"
)

// sample loads a report from testdata with its date range moved to
// yesterday (so overview windows always include it).
func sample(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
	s := strings.ReplaceAll(string(b), "{{BEGIN}}", strconv.FormatInt(day.Unix(), 10))
	s = strings.ReplaceAll(s, "{{END}}", strconv.FormatInt(day.Unix()+86399, 10))
	return []byte(s)
}

func gzipOf(t testing.TB, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	w.Close()
	return buf.Bytes()
}

func zipOf(t testing.TB, files ...any) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for i := 0; i < len(files); i += 2 {
		f, err := w.Create(files[i].(string))
		if err != nil {
			t.Fatal(err)
		}
		f.Write(files[i+1].([]byte))
	}
	w.Close()
	return buf.Bytes()
}

func b64(b []byte) string {
	s := base64.StdEncoding.EncodeToString(b)
	var out strings.Builder
	for len(s) > 76 {
		out.WriteString(s[:76] + "\r\n")
		s = s[76:]
	}
	out.WriteString(s + "\r\n")
	return out.String()
}

// googleMail is a report mail as Google sends it: a single-part message
// whose body is the zip.
func googleMail(t testing.TB, zipData []byte) string {
	return "From: noreply-dmarc-support@google.com\r\n" +
		"To: dmarc-reports@uplance.test\r\n" +
		"Subject: Report domain: uplance.test Submitter: google.com Report-ID: 13253823597418234098\r\n" +
		"Date: Tue, 24 Nov 2026 23:59:59 -0800\r\n" +
		"Message-ID: <13253823597418234098@google.com>\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: application/zip; \r\n\tname=\"google.com!uplance.test!1764028800!1764115199.zip\"\r\n" +
		"Content-Disposition: attachment; \r\n\tfilename=\"google.com!uplance.test!1764028800!1764115199.zip\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" + b64(zipData)
}

type part struct {
	ct, name string
	data     []byte
}

// multipartMail is a report mail as Microsoft/Yahoo send it: a text part
// plus attachments.
func multipartMail(subject string, parts ...part) string {
	var b strings.Builder
	b.WriteString("From: dmarcreport@microsoft.com\r\nTo: dmarc-reports@uplance.test\r\nSubject: " + subject + "\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"=-b0und4ry\"\r\n\r\n" +
		"--=-b0und4ry\r\nContent-Type: text/plain; charset=us-ascii\r\n\r\nThis is a DMARC aggregate report.\r\n")
	for _, p := range parts {
		b.WriteString("--=-b0und4ry\r\nContent-Type: " + p.ct + "; name=\"" + p.name + "\"\r\n" +
			"Content-Disposition: attachment; filename=\"" + p.name + "\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + b64(p.data))
	}
	b.WriteString("--=-b0und4ry--\r\n")
	return b.String()
}

func parse(t *testing.T, mail string) *dmarcreports.MailResult {
	t.Helper()
	res, err := dmarcreports.ParseMessage(strings.NewReader(mail))
	if err != nil {
		t.Fatalf("ParseMessage: %v", err)
	}
	return res
}

func TestParseGoogleZip(t *testing.T) {
	res := parse(t, googleMail(t, zipOf(t, "google.com!uplance.test!1764028800!1764115199.xml", sample(t, "google.xml"))))
	if len(res.Errors) > 0 || len(res.Reports) != 1 {
		t.Fatalf("reports %d, errors %v", len(res.Reports), res.Errors)
	}
	f := res.Reports[0]
	if f.Metadata.OrgName != "google.com" || f.Metadata.ReportID != "13253823597418234098" || f.Policy.Domain != "uplance.test" {
		t.Fatalf("metadata %+v policy %+v", f.Metadata, f.Policy)
	}
	if f.Policy.P != "quarantine" || f.Pct != 100 || f.Policy.ADKIM != "r" {
		t.Fatalf("policy %+v pct %d", f.Policy, f.Pct)
	}
	if len(f.Records) != 3 || f.Records[2].IP.String() != "2001:db8::bad" || f.Records[1].Row.Policy.Reasons[0].Type != "forwarded" {
		t.Fatalf("records %+v", f.Records)
	}
	total, pass := f.Totals()
	if total != 50 || pass != 42 {
		t.Fatalf("totals %d/%d", pass, total)
	}
	if !strings.Contains(res.Subject, "Report domain: uplance.test") {
		t.Fatalf("subject %q", res.Subject)
	}
}

func TestParseMicrosoftGzip(t *testing.T) {
	res := parse(t, multipartMail("Report Domain: owner.test Submitter: protection.outlook.com",
		part{"application/gzip", "enterprise.protection.outlook.com!owner.test!1764028800!1764115200.xml.gz", gzipOf(t, sample(t, "microsoft.xml"))}))
	if len(res.Errors) > 0 || len(res.Reports) != 1 {
		t.Fatalf("reports %d, errors %v", len(res.Reports), res.Errors)
	}
	f := res.Reports[0]
	if f.Metadata.OrgName != "Enterprise Outlook" || f.Policy.Domain != "owner.test" || f.Policy.P != "none" {
		t.Fatalf("%+v %+v", f.Metadata, f.Policy)
	}
	r := f.Records[0]
	if r.N != 7 || r.Identifiers.EnvelopeTo != "outlook.com" || r.Auth.SPF[0].Scope != "mfrom" || !r.Pass() {
		t.Fatalf("record %+v", r)
	}
}

func TestParseNamespacedAndSeveralPerMail(t *testing.T) {
	// A Yahoo report (DMARCbis namespace) as .xml.gz plus a zip holding two
	// reports (one of them gzipped inside the zip) and a plain .xml.
	res := parse(t, multipartMail("several",
		part{"application/gzip", "yahoo.xml.gz", gzipOf(t, sample(t, "yahoo.xml"))},
		part{"application/zip", "two.zip", zipOf(t, "a.xml", sample(t, "google.xml"), "b.xml.gz", gzipOf(t, sample(t, "microsoft.xml")))},
		part{"text/xml", "c.xml", sample(t, "google.xml")},
	))
	if len(res.Errors) > 0 || len(res.Reports) != 4 {
		t.Fatalf("reports %d, errors %v", len(res.Reports), res.Errors)
	}
	if res.Reports[0].Metadata.OrgName != "Yahoo" || res.Reports[0].Records[0].N != 9 {
		t.Fatalf("yahoo %+v", res.Reports[0])
	}
}

func TestParseMalformed(t *testing.T) {
	good := sample(t, "google.xml")
	bomb := gzipOf(t, bytes.Repeat([]byte{' '}, dmarcreports.MaxXMLSize+1024)) // ~20 KB compressed
	manyFiles := []any{}
	for i := range dmarcreports.MaxZipEntries + 1 {
		manyFiles = append(manyFiles, fmt.Sprintf("r%d.xml", i), good)
	}
	laughs := []byte(`<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;">]><feedback>&lol2;</feedback>`)
	cases := map[string][]byte{
		"garbage":         []byte("hello, this is not a report"),
		"truncated gzip":  gzipOf(t, good)[:40],
		"truncated zip":   zipOf(t, "a.xml", good)[:60],
		"gzip bomb":       bomb,
		"zip bomb":        zipOf(t, "a.xml", bytes.Repeat([]byte{' '}, dmarcreports.MaxXMLSize+10)),
		"too many files":  zipOf(t, manyFiles...),
		"nested archives": gzipOf(t, gzipOf(t, gzipOf(t, good))),
		"doctype":         laughs,
		"wrong root":      []byte(`<html><body>hi</body></html>`),
		"bad xml":         good[:len(good)/2],
		"no report id":    bytes.Replace(good, []byte("<report_id>13253823597418234098</report_id>"), nil, 1),
		"bad ip":          bytes.Replace(good, []byte("203.0.113.25"), []byte("203.0.113.999"), 1),
		"bad count":       bytes.Replace(good, []byte("<count>42</count>"), []byte("<count>-1</count>"), 1),
		"bad dates":       bytes.Replace(good, []byte("<begin>"), []byte("<begin>x"), 1),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			res, err := dmarcreports.ParseMessage(strings.NewReader(multipartMail(name, part{"application/octet-stream", "r.xml.gz", data})))
			if err != nil {
				t.Fatalf("ParseMessage: %v", err)
			}
			if len(res.Reports) != 0 || len(res.Errors) == 0 {
				t.Fatalf("want an error and no report, got %d reports, errors %v", len(res.Reports), res.Errors)
			}
		})
	}

	// A good attachment next to a bad one still yields the good report.
	res := parse(t, multipartMail("mixed", part{"application/zip", "bad.zip", []byte("PK\x03\x04junk")}, part{"text/xml", "ok.xml", good}))
	if len(res.Reports) != 1 || len(res.Errors) != 1 {
		t.Fatalf("mixed: %d reports, errors %v", len(res.Reports), res.Errors)
	}

	// A mail without attachments is no report at all.
	if _, err := dmarcreports.ParseMessage(strings.NewReader("Subject: hi\r\n\r\nJust text.\r\n")); !errors.Is(err, dmarcreports.ErrNoReport) {
		t.Fatalf("plain mail: %v", err)
	}
	// Neither is garbage that is not a mail.
	if res, err := dmarcreports.ParseMessage(bytes.NewReader([]byte{0, 1, 2, 3})); err == nil && len(res.Reports) > 0 {
		t.Fatal("binary garbage yielded reports")
	}
}
