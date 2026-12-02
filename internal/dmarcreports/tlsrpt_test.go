package dmarcreports_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/dmarcreports"
)

// The IP addresses in testdata/tlsrpt-google.json; none may reach the DB.
var tlsFixtureIPs = []string{"198.51.100.77", "198.51.100.78", "2001:db8::77", "192.0.2.199", "203.0.113.99"}

// tlsSample loads the TLS-RPT fixture with its date range set to yesterday.
func tlsSample(t testing.TB) []byte {
	t.Helper()
	b := sample(t, "tlsrpt-google.json")
	day := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -1)
	s := strings.ReplaceAll(string(b), "{{START}}", day.Format(time.RFC3339))
	s = strings.ReplaceAll(s, "{{STOP}}", day.Add(24*time.Hour-time.Second).Format(time.RFC3339))
	return []byte(s)
}

// tlsMail is a TLS report mail as Google sends it (RFC 8460 section 5.3).
func tlsMail(subject string, ct, name string, data []byte) string {
	return "From: noreply-smtp-tls-reporting@google.com\r\nTo: dmarc-reports@uplance.test\r\nSubject: " + subject + "\r\n" +
		"TLS-Report-Domain: uplance.test\r\nTLS-Report-Submitter: google.com\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: multipart/report; report-type=\"tlsrpt\"; boundary=\"=-b0und4ry\"\r\n\r\n" +
		"--=-b0und4ry\r\nContent-Type: text/plain; charset=us-ascii\r\n\r\nThis is an aggregate TLS report from google.com\r\n" +
		"--=-b0und4ry\r\nContent-Type: " + ct + "; name=\"" + name + "\"\r\n" +
		"Content-Disposition: attachment; filename=\"" + name + "\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + b64(data) +
		"--=-b0und4ry--\r\n"
}

const tlsName = "google.com!uplance.test!1764028800!1764115199!001.json"

func TestParseTLSRPT(t *testing.T) {
	js := tlsSample(t)
	cases := map[string]string{
		"tlsrpt+gzip":      tlsMail("Report Domain: uplance.test", "application/tlsrpt+gzip", tlsName+".gz", gzipOf(t, js)),
		"tlsrpt+json":      tlsMail("Report Domain: uplance.test", "application/tlsrpt+json", tlsName, js),
		"octet-stream .gz": tlsMail("Report Domain: uplance.test", "application/octet-stream", tlsName+".gz", gzipOf(t, js)),
		"plain .json":      tlsMail("Report Domain: uplance.test", "application/json", "report.json", js),
	}
	for name, mail := range cases {
		t.Run(name, func(t *testing.T) {
			res := parse(t, mail)
			if len(res.Errors) > 0 || len(res.Reports) != 0 || len(res.TLSReports) != 1 {
				t.Fatalf("dmarc %d, tls %d, errors %v", len(res.Reports), len(res.TLSReports), res.Errors)
			}
			r := res.TLSReports[0]
			if r.OrganizationName != "Google Inc." || r.ReportID != "2026-11-24T00:00:00Z_uplance.test" || r.Domain != "uplance.test" {
				t.Fatalf("report %+v", r)
			}
			if ok, bad := r.Totals(); ok != 130 || bad != 5 || len(r.Policies) != 2 || r.End.Sub(r.Begin) != 24*time.Hour-time.Second {
				t.Fatalf("totals %d/%d, policies %d, range %v-%v", ok, bad, len(r.Policies), r.Begin, r.End)
			}
			p := r.Policies[0]
			if p.Policy.Type != "sts" || len(p.Policy.Strings) != 4 || p.Policy.MXHosts[0] != "mail.uplance.test" || len(p.Failures) != 2 {
				t.Fatalf("policy %+v", p)
			}
			f0, f1 := p.Failures[0], p.Failures[1]
			if f0.ResultType != "certificate-expired" || f0.Sessions != 3 || f0.MXHostname != "mail.uplance.test" {
				t.Fatalf("failure 0 %+v", f0)
			}
			if f1.MXHelo != "" || f1.MXHostname != "mx2.uplance.test" {
				t.Fatalf("failure 1 %+v (an IP literal HELO must be dropped)", f1)
			}
			all := fmt.Sprintf("%+v", r)
			for _, ip := range tlsFixtureIPs {
				if strings.Contains(all, ip) {
					t.Fatalf("parsed report still contains %s: %s", ip, all)
				}
			}
			if !strings.Contains(f0.ReasonCode, "[ip]:25") || !strings.Contains(f0.AdditionalInfo, "src=[ip]") {
				t.Fatalf("redaction: %q %q", f0.ReasonCode, f0.AdditionalInfo)
			}
			if r.Policies[1].Policy.Type != "no-policy-found" || r.Policies[1].Policy.Domain != "uplance.test" {
				t.Fatalf("policy 2 %+v", r.Policies[1])
			}
		})
	}

	// DMARC and TLS reports in one mail.
	res := parse(t, multipartMail("both", part{"application/gzip", "ms.xml.gz", gzipOf(t, sample(t, "microsoft.xml"))},
		part{"application/tlsrpt+gzip", tlsName + ".gz", gzipOf(t, js)}))
	if len(res.Errors) > 0 || len(res.Reports) != 1 || len(res.TLSReports) != 1 {
		t.Fatalf("mixed: dmarc %d, tls %d, errors %v", len(res.Reports), len(res.TLSReports), res.Errors)
	}
}

func TestParseTLSRPTMalformed(t *testing.T) {
	good := tlsSample(t)
	var many bytes.Buffer
	many.WriteString(`{"organization-name":"x","report-id":"y","date-range":{"start-datetime":"2026-01-01T00:00:00Z","end-datetime":"2026-01-02T00:00:00Z"},"policies":[`)
	for i := range dmarcreports.MaxTLSPolicies + 1 {
		if i > 0 {
			many.WriteString(",")
		}
		many.WriteString(`{"policy":{"policy-type":"sts","policy-domain":"a.test"},"summary":{}}`)
	}
	many.WriteString("]}")
	cases := map[string][]byte{
		"bad json":       good[:len(good)/2],
		"not an object":  []byte(`{]`),
		"no report id":   bytes.Replace(good, []byte(`"report-id"`), []byte(`"report-idx"`), 1),
		"no org":         bytes.Replace(good, []byte(`"organization-name"`), []byte(`"org"`), 1),
		"bad dates":      bytes.Replace(good, []byte(`"start-datetime": "`), []byte(`"start-datetime": "x`), 1),
		"no policies":    bytes.Replace(good, []byte(`"policies"`), []byte(`"policiesx"`), 1),
		"bad domain":     bytes.Replace(good, []byte(`"policy-domain": "uplance.test"`), []byte(`"policy-domain": "a b"`), 1),
		"bad count":      bytes.Replace(good, []byte(`"failed-session-count": 3`), []byte(`"failed-session-count": -3`), 1),
		"too many":       many.Bytes(),
		"oversized gzip": gzipOf(t, append([]byte("{"), bytes.Repeat([]byte{' '}, dmarcreports.MaxXMLSize+10)...)),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			res, err := dmarcreports.ParseMessage(strings.NewReader(tlsMail(name, "application/tlsrpt+gzip", "r.json.gz", gzipOf(t, data))))
			if name == "oversized gzip" {
				res, err = dmarcreports.ParseMessage(strings.NewReader(tlsMail(name, "application/tlsrpt+gzip", "r.json.gz", data)))
			}
			if err != nil {
				t.Fatalf("ParseMessage: %v", err)
			}
			if len(res.TLSReports) != 0 || len(res.Errors) == 0 {
				t.Fatalf("want an error and no report, got %d reports, errors %v", len(res.TLSReports), res.Errors)
			}
		})
	}
	if _, err := dmarcreports.ParseTLSRPT(bytes.Repeat([]byte{' '}, dmarcreports.MaxXMLSize+1)); err == nil {
		t.Fatal("oversized document accepted")
	}
}

func TestTLSIngestAndAPI(t *testing.T) {
	f := setup(t)
	f.configure(t)
	ctx := context.Background()
	js := tlsSample(t)

	m := f.deliver(t, tlsMail("Report Domain: uplance.test Submitter: google.com", "application/tlsrpt+gzip", tlsName+".gz", gzipOf(t, js)))
	dmarcreports.RunNow(ctx)
	if kw := keywords(t, f.env, f.reports.ID, m.ID); len(kw) != 1 || kw[0] != dmarcreports.Keyword {
		t.Fatalf("keywords %v", kw)
	}
	st := dmarcreports.LastStatus()
	if st.Scanned != 1 || st.TLSStored != 1 || st.Stored != 0 || st.Failed != 0 || len(st.RecentError) != 0 {
		t.Fatalf("status %+v", st)
	}

	// The same report again (resent) plus one for a domain that has no DMARC
	// reports and is not a local domain.
	other := bytes.ReplaceAll(js, []byte("uplance.test"), []byte("tls-only.test"))
	f.deliver(t, tlsMail("again", "application/tlsrpt+gzip", tlsName+".gz", gzipOf(t, js)))
	f.deliver(t, tlsMail("other", "application/tlsrpt+json", "other.json", other))
	dmarcreports.RunNow(ctx)
	st = dmarcreports.LastStatus()
	if st.Scanned != 3 || st.TLSStored != 2 || st.TLSDuplicates != 1 || st.Failed != 0 {
		t.Fatalf("status after resend %+v", st)
	}

	// No IP address anywhere in the TLS tables.
	db := f.env.App.Store.Reader()
	for _, table := range []string{"dmarcreports_tls_reports", "dmarcreports_tls_policies"} {
		rows, err := db.QueryContext(ctx, "SELECT * FROM "+table)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		n := 0
		for rows.Next() {
			n++
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			for i, v := range vals {
				s := fmt.Sprint(v)
				if b, ok := v.([]byte); ok {
					s = string(b)
				}
				for _, ip := range tlsFixtureIPs {
					if strings.Contains(s, ip) {
						t.Fatalf("%s.%s contains %s: %s", table, cols[i], ip, s)
					}
				}
			}
		}
		rows.Close()
		if want := map[string]int{"dmarcreports_tls_reports": 2, "dmarcreports_tls_policies": 4}[table]; n != want {
			t.Fatalf("%s: %d rows, want %d", table, n, want)
		}
	}

	var page struct {
		Items      []dmarcreports.TLSReportDTO `json:"items"`
		NextCursor *string                     `json:"nextCursor"`
	}
	if st := f.admin.Get("/api/dmarc/tls/reports?domain=uplance.test", &page); st != http.StatusOK || len(page.Items) != 1 {
		t.Fatalf("reports %d %+v", st, page)
	}
	r := page.Items[0]
	if r.OrgName != "Google Inc." || r.Success != 130 || r.Failure != 5 || r.Policies != 2 || strings.Join(r.PolicyTypes, ",") != "sts,no-policy-found" {
		t.Fatalf("report %+v", r)
	}
	if st := f.admin.Get("/api/dmarc/tls/reports?limit=1", &page); st != http.StatusOK || len(page.Items) != 1 || page.NextCursor == nil {
		t.Fatalf("page 1 %d %+v", st, page)
	}
	if st := f.admin.Get("/api/dmarc/tls/reports?limit=1&cursor="+*page.NextCursor, &page); st != http.StatusOK || len(page.Items) != 1 || page.NextCursor != nil {
		t.Fatalf("page 2 %d %+v", st, page)
	}

	var detail struct {
		Report   dmarcreports.TLSReportDTO   `json:"report"`
		Policies []dmarcreports.TLSPolicyDTO `json:"policies"`
	}
	if st := f.admin.Get(fmt.Sprintf("/api/dmarc/tls/reports/%d", r.ID), &detail); st != http.StatusOK || len(detail.Policies) != 2 {
		t.Fatalf("detail %d %+v", st, detail)
	}
	p := detail.Policies[0]
	if p.Type != "sts" || p.Success != 120 || p.Failure != 5 || len(p.Failures) != 2 || p.Failures[0].ResultType != "certificate-expired" ||
		p.Failures[0].Sessions != 3 || p.Failures[1].MXHelo != "" || len(p.PolicyStrings) != 4 || len(detail.Policies[1].Failures) != 0 {
		t.Fatalf("policy %+v", p)
	}

	var ov dmarcreports.TLSOverviewDTO
	if st := f.admin.Get("/api/dmarc/tls/overview?domain=uplance.test&days=7", &ov); st != http.StatusOK {
		t.Fatalf("overview %d", st)
	}
	if ov.Reports != 1 || ov.Sessions != 135 || ov.Success != 130 || ov.Failure != 5 || len(ov.Daily) < 7 || len(ov.PolicyTypes) != 2 {
		t.Fatalf("overview %+v", ov)
	}
	if len(ov.ResultTypes) != 2 || ov.ResultTypes[0].ResultType != "certificate-expired" || ov.ResultTypes[0].Sessions != 3 || ov.ResultTypes[0].Reports != 1 {
		t.Fatalf("result types %+v", ov.ResultTypes)
	}
	if len(ov.FailingMX) != 2 || ov.FailingMX[0].Host != "mail.uplance.test" || len(ov.Reporters) != 1 || ov.Reporters[0].Sessions != 135 {
		t.Fatalf("mx %+v reporters %+v", ov.FailingMX, ov.Reporters)
	}

	// Domains: the TLS-only domain is listed for admins.
	var doms struct {
		Items []dmarcreports.DomainDTO `json:"items"`
	}
	if st := f.admin.Get("/api/dmarc/domains", &doms); st != http.StatusOK {
		t.Fatalf("domains %d", st)
	}
	found := map[string]dmarcreports.DomainDTO{}
	for _, d := range doms.Items {
		found[d.Domain] = d
	}
	if d := found["tls-only.test"]; d.TLSReports != 1 || d.Reports != 0 || d.LastTLSReportAt == nil {
		t.Fatalf("tls-only domain %+v", d)
	}
	if d := found["uplance.test"]; d.TLSReports != 1 {
		t.Fatalf("uplance.test %+v", d)
	}

	// Same access model as DMARC: owners and strangers see nothing of uplance.test.
	if st := f.owner.Get(fmt.Sprintf("/api/dmarc/tls/reports/%d", r.ID), nil); st != http.StatusNotFound {
		t.Fatalf("owner detail %d", st)
	}
	if st := f.owner.Get("/api/dmarc/tls/overview?domain=uplance.test", nil); st != http.StatusNotFound {
		t.Fatalf("owner overview %d", st)
	}
	if st := f.stranger.Get("/api/dmarc/tls/reports", &page); st != http.StatusOK || len(page.Items) != 0 {
		t.Fatalf("stranger list %d %+v", st, page)
	}
}
