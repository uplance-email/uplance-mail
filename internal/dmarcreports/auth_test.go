package dmarcreports_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"uplancemail/internal/dmarcreports"
	"uplancemail/internal/store"
)

// withAuth puts an Authentication-Results field on top of mail, as our MX
// (authserv-id mail.test, the test hostname) writes it.
func withAuth(mail, results string) string {
	return "Authentication-Results: mail.test; " + results + "\r\n" + mail
}

// bigReport is a DMARC report with n records of distinct source IPs.
func bigReport(org, id string, n int) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, `<feedback><report_metadata><org_name>%s</org_name><report_id>%s</report_id>`+
		`<date_range><begin>1764028800</begin><end>1764115199</end></date_range></report_metadata>`+
		`<policy_published><domain>uplance.test</domain><p>none</p></policy_published>`, org, id)
	for i := range n {
		fmt.Fprintf(&b, `<record><row><source_ip>10.%d.%d.%d</source_ip><count>1</count></row>`+
			`<identifiers><header_from>uplance.test</header_from></identifiers></record>`, i>>16&255, i>>8&255, i&255)
	}
	b.WriteString(`</feedback>`)
	return []byte(b.String())
}

// Report mail counts only when it passed DMARC at our MX, and the dedupe
// key is scoped by the authenticated sender: another domain cannot claim a
// report id first.
func TestReportSenderAuthentication(t *testing.T) {
	f := setup(t)
	f.configure(t)
	ctx := context.Background()
	google := googleMail(t, zipOf(t, "g.xml", sample(t, "google.xml")))

	// Failed DMARC at our MX, or a forged pass under a local "none": refused.
	f.deliver(t, withAuth(google, "dkim=none; dmarc=fail header.from=google.com"))
	f.deliver(t, withAuth("Authentication-Results: mail.test; dmarc=pass header.from=google.com\r\n"+google, "none"))
	dmarcreports.RunNow(ctx)
	if st := dmarcreports.LastStatus(); st.Stored != 0 || st.Failed != 2 {
		t.Fatalf("unauthenticated reports: %+v", st)
	}

	// Someone else's domain sends Google's report id first ...
	f.deliver(t, withAuth(google, "dmarc=pass header.from=evil.example"))
	// ... and Google's own report still counts.
	f.deliver(t, withAuth(google, "dkim=pass header.d=google.com; dmarc=pass (p=reject) header.from=google.com"))
	// A resend of Google's is a duplicate.
	f.deliver(t, withAuth(google, "dmarc=pass header.from=mail.google.com"))
	dmarcreports.RunNow(ctx)
	if st := dmarcreports.LastStatus(); st.Stored != 2 || st.Duplicates != 1 {
		t.Fatalf("status %+v", st)
	}
	var page struct {
		Items []dmarcreports.ReportDTO `json:"items"`
	}
	if st := f.admin.Get("/api/dmarc/reports", &page); st != http.StatusOK || len(page.Items) != 2 {
		t.Fatalf("reports %d %+v", st, page)
	}
	senders := map[string]bool{}
	for _, r := range page.Items {
		if r.ReportID != "13253823597418234098" {
			t.Errorf("report id shown as %q", r.ReportID)
		}
		senders[r.Sender] = true
	}
	if !senders["google.com"] || !senders["evil.example"] {
		t.Fatalf("senders %v", senders)
	}
	var one struct {
		Report dmarcreports.ReportDTO `json:"report"`
	}
	if st := f.admin.Get(fmt.Sprintf("/api/dmarc/reports/%d", page.Items[0].ID), &one); st != http.StatusOK || one.Report.ReportID != "13253823597418234098" {
		t.Fatalf("one report %d %+v", st, one)
	}
}

// A large report is written in several transactions and arrives whole; a
// report whose writing broke off is written again on the next run.
func TestLargeReportChunked(t *testing.T) {
	f := setup(t)
	f.configure(t)
	ctx := context.Background()
	const n = 12000
	mail := multipartMail("big", part{"application/gzip", "big.xml.gz", gzipOf(t, bigReport("big.example", "r1", n))})
	f.deliver(t, mail)
	dmarcreports.RunNow(ctx)
	count := func() (reports, records int) {
		r := f.env.App.Store.Reader()
		r.QueryRow(`SELECT count(*) FROM dmarcreports_reports WHERE org_name = 'big.example'`).Scan(&reports)
		r.QueryRow(`SELECT count(*) FROM dmarcreports_records r JOIN dmarcreports_reports rep ON rep.id = r.report_id
			WHERE rep.org_name = 'big.example'`).Scan(&records)
		return reports, records
	}
	if reports, records := count(); reports != 1 || records != n {
		t.Fatalf("stored %d reports, %d records", reports, records)
	}
	// Simulate a write that broke off after the first chunk, then the same
	// mail again: the report is completed, not taken as a duplicate.
	if err := f.env.App.Store.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM dmarcreports_records WHERE id IN (SELECT r.id FROM dmarcreports_records r
			JOIN dmarcreports_reports rep ON rep.id = r.report_id WHERE rep.org_name = 'big.example' ORDER BY r.id DESC LIMIT 7000)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	f.deliver(t, mail)
	dmarcreports.RunNow(ctx)
	if reports, records := count(); reports != 1 || records != n {
		t.Fatalf("after the retry: %d reports, %d records", reports, records)
	}
}

// One mail yields at most MaxRecordsPerMail records over all its reports.
func TestRecordsPerMailCap(t *testing.T) {
	per := dmarcreports.MaxRecords - 1
	var parts []part
	for i := range dmarcreports.MaxRecordsPerMail/per + 1 {
		parts = append(parts, part{"application/gzip", fmt.Sprintf("r%d.xml.gz", i), gzipOf(t, bigReport("cap.example", fmt.Sprint(i), per))})
	}
	res, err := dmarcreports.ParseMessage(strings.NewReader(multipartMail("cap", parts...)))
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, r := range res.Reports {
		total += len(r.Records)
	}
	if total > dmarcreports.MaxRecordsPerMail || len(res.Reports) != dmarcreports.MaxRecordsPerMail/per || len(res.Errors) != 1 {
		t.Fatalf("%d reports, %d records, errors %v", len(res.Reports), total, res.Errors)
	}
}
