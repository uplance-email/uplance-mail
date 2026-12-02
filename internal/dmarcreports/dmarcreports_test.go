package dmarcreports_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/dmarcreports"
	"uplancemail/internal/store"
)

type fakeResolver struct{ calls atomic.Int64 }

func (f *fakeResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	f.calls.Add(1)
	switch addr {
	case "203.0.113.25":
		return []string{"mail.test."}, nil // the test server's own hostname
	case "209.85.220.41":
		return []string{"mail-sor-f41.google.com."}, nil
	}
	return nil, fmt.Errorf("no PTR for %s", addr)
}

type fixture struct {
	env      *apptest.Env
	reports  *store.User // the report mailbox
	admin    *apptest.Client
	owner    *apptest.Client
	stranger *apptest.Client
	dns      *fakeResolver
}

const pw = "correct horse battery staple"

func setup(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{dns: &fakeResolver{}}
	t.Cleanup(dmarcreports.SetResolver(f.dns))
	f.env = apptest.Start(t, apptest.WithEnv("UPLANCEMAIL_DMARCREPORTS_INTERVAL", "off"))
	env := f.env
	env.Domain("uplance.test")
	env.Admin("admin@uplance.test", pw)
	f.reports = env.User("dmarc-reports@uplance.test", pw)
	owner := env.User("owner@uplance.test", pw)
	env.User("stranger@uplance.test", pw)
	ctx := context.Background()
	if _, err := env.App.Store.CreateDomain(ctx, store.CreateDomainParams{Name: "owner.test", Kind: store.DomainUser, OwnerUserID: owner.ID, Verified: true}); err != nil {
		t.Fatal(err)
	}
	f.admin = env.Login("admin@uplance.test", pw)
	f.owner = env.Login("owner@uplance.test", pw)
	f.stranger = env.Login("stranger@uplance.test", pw)
	return f
}

func (f *fixture) deliver(t *testing.T, mail string) *store.Message {
	t.Helper()
	ctx := context.Background()
	inbox, err := f.env.App.Store.MailboxBySpecialUse(ctx, f.reports.ID, "inbox")
	if err != nil {
		t.Fatal(err)
	}
	m, err := f.env.App.Store.AppendRaw(ctx, store.AppendParams{MailboxID: inbox.ID}, strings.NewReader(mail))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func (f *fixture) configure(t *testing.T) {
	t.Helper()
	var s dmarcreports.SettingsDTO
	if st := f.admin.Put("/api/admin/dmarc/settings", map[string]any{"mailboxes": []string{"DMARC-Reports@uplance.test"}}, &s); st != http.StatusOK {
		t.Fatalf("put settings: %d", st)
	}
	if len(s.Mailboxes) != 1 || s.Mailboxes[0].Address != "dmarc-reports@uplance.test" || !s.Mailboxes[0].Exists {
		t.Fatalf("settings %+v", s)
	}
	if s.Rua != "mailto:dmarc-reports@uplance.test" || !strings.Contains(s.Example, "rua=mailto:dmarc-reports@uplance.test") {
		t.Fatalf("rua %q example %q", s.Rua, s.Example)
	}
	found := false
	for _, a := range s.Authorization {
		if a.Name == "owner.test._report._dmarc.uplance.test" && a.Value == "v=DMARC1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("authorization records %+v", s.Authorization)
	}
}

func keywords(t *testing.T, env *apptest.Env, userID, id int64) []string {
	t.Helper()
	m, err := env.App.Store.MessageByID(context.Background(), userID, id)
	if err != nil {
		t.Fatal(err)
	}
	return m.Keywords
}

func TestIngestAndIdempotency(t *testing.T) {
	f := setup(t)
	f.configure(t)
	ctx := context.Background()

	g := f.deliver(t, googleMail(t, zipOf(t, "g.xml", sample(t, "google.xml"))))
	ms := f.deliver(t, multipartMail("Report Domain: owner.test", part{"application/gzip", "ms.xml.gz", gzipOf(t, sample(t, "microsoft.xml"))}))
	plain := f.deliver(t, "From: someone@example.test\r\nSubject: hello\r\n\r\nnot a report\r\n")
	broken := f.deliver(t, multipartMail("broken", part{"application/gzip", "x.xml.gz", []byte{0x1f, 0x8b, 1, 2, 3}}))
	dmarcreports.RunNow(ctx)

	for _, id := range []int64{g.ID, ms.ID, plain.ID, broken.ID} {
		if kw := keywords(t, f.env, f.reports.ID, id); len(kw) != 1 || kw[0] != dmarcreports.Keyword {
			t.Fatalf("message %d keywords %v", id, kw)
		}
	}
	st := dmarcreports.LastStatus()
	if st.Scanned != 4 || st.Stored != 2 || st.Failed != 1 || len(st.RecentError) != 1 {
		t.Fatalf("status %+v", st)
	}

	var page struct {
		Items      []dmarcreports.ReportDTO `json:"items"`
		NextCursor *string                  `json:"nextCursor"`
	}
	if st := f.admin.Get("/api/dmarc/reports", &page); st != http.StatusOK || len(page.Items) != 2 {
		t.Fatalf("reports %d %+v", st, page)
	}

	// The same reports again (resent mail, plus a second copy in a zip with
	// another report) store only what is new.
	f.deliver(t, googleMail(t, zipOf(t, "g.xml", sample(t, "google.xml"))))
	f.deliver(t, multipartMail("again", part{"application/gzip", "y.xml.gz", gzipOf(t, sample(t, "yahoo.xml"))},
		part{"application/gzip", "ms.xml.gz", gzipOf(t, sample(t, "microsoft.xml"))}))
	dmarcreports.RunNow(ctx)
	dmarcreports.RunNow(ctx) // nothing left to do
	st = dmarcreports.LastStatus()
	if st.Scanned != 6 || st.Stored != 3 || st.Duplicates != 2 {
		t.Fatalf("status after resend %+v", st)
	}
	if st := f.admin.Get("/api/dmarc/reports?limit=2", &page); st != http.StatusOK || len(page.Items) != 2 || page.NextCursor == nil {
		t.Fatalf("page 1: %d %+v", st, page)
	}
	if st := f.admin.Get("/api/dmarc/reports?limit=2&cursor="+*page.NextCursor, &page); st != http.StatusOK || len(page.Items) != 1 || page.NextCursor != nil {
		t.Fatalf("page 2: %d %+v", st, page)
	}

	// Overview for uplance.test: Google (50 msgs, 42 pass) + Yahoo (9, 9).
	var ov dmarcreports.OverviewDTO
	if st := f.admin.Get("/api/dmarc/overview?domain=uplance.test&days=7", &ov); st != http.StatusOK {
		t.Fatalf("overview %d", st)
	}
	if ov.Reports != 2 || ov.Messages != 59 || ov.Pass != 51 || ov.Fail != 8 || ov.Policy == nil || ov.Policy.P != "quarantine" {
		t.Fatalf("overview %+v", ov)
	}
	if len(ov.Daily) < 7 || len(ov.TopFailing) != 2 || ov.TopFailing[0].IP != "2001:db8::bad" || ov.Quarantined != 8 {
		t.Fatalf("overview detail %+v", ov)
	}

	// Sources carry reverse DNS (fake resolver) and a classification.
	var src struct {
		Items []dmarcreports.SourceDTO `json:"items"`
	}
	if st := f.admin.Get("/api/dmarc/sources?domain=uplance.test&days=30", &src); st != http.StatusOK || len(src.Items) != 3 {
		t.Fatalf("sources %d %+v", st, src)
	}
	kinds := map[string]dmarcreports.SourceDTO{}
	for _, s := range src.Items {
		kinds[s.IP] = s
	}
	if s := kinds["203.0.113.25"]; s.Kind != "pass" || s.RDNS != "mail.test" || s.Count != 51 || len(s.Reporters) != 2 {
		t.Fatalf("own source %+v", s)
	}
	if s := kinds["209.85.220.41"]; s.Kind != "forwarder" || s.RDNS != "mail-sor-f41.google.com" {
		t.Fatalf("forwarder %+v", s)
	}
	if s := kinds["2001:db8::bad"]; s.Kind != "unknown" || s.RDNS != "" || s.SPFAligned != 0 {
		t.Fatalf("spoofer %+v", s)
	}
	// Lookups are cached: another run resolves nothing.
	calls := f.dns.calls.Load()
	dmarcreports.RunNow(ctx)
	if f.dns.calls.Load() != calls {
		t.Fatal("reverse DNS not cached")
	}
}

func TestAccessControl(t *testing.T) {
	f := setup(t)
	f.configure(t)
	ctx := context.Background()
	f.deliver(t, googleMail(t, zipOf(t, "g.xml", sample(t, "google.xml"))))
	f.deliver(t, multipartMail("ms", part{"application/gzip", "ms.xml.gz", gzipOf(t, sample(t, "microsoft.xml"))}))
	dmarcreports.RunNow(ctx)

	var page struct {
		Items []dmarcreports.ReportDTO `json:"items"`
	}
	f.admin.Get("/api/dmarc/reports", &page)
	ids := map[string]int64{}
	for _, r := range page.Items {
		ids[r.Domain] = r.ID
	}
	if len(ids) != 2 {
		t.Fatalf("admin reports %+v", page.Items)
	}

	// Admin settings are admin only.
	for _, c := range []*apptest.Client{f.owner, f.stranger} {
		if st := c.Get("/api/admin/dmarc/settings", nil); st != http.StatusForbidden {
			t.Fatalf("settings as non-admin: %d", st)
		}
		if st := c.Put("/api/admin/dmarc/settings", map[string]any{"mailboxes": []string{}}, nil); st != http.StatusForbidden {
			t.Fatalf("put settings as non-admin: %d", st)
		}
	}
	if st := f.env.Client().Get("/api/dmarc/domains", nil); st != http.StatusUnauthorized {
		t.Fatalf("anonymous: %d", st)
	}

	// The owner sees owner.test only.
	if st := f.owner.Get("/api/dmarc/reports", &page); st != http.StatusOK || len(page.Items) != 1 || page.Items[0].Domain != "owner.test" {
		t.Fatalf("owner reports %d %+v", st, page.Items)
	}
	var detail struct {
		Report  dmarcreports.ReportDTO   `json:"report"`
		Records []dmarcreports.RecordDTO `json:"records"`
	}
	if st := f.owner.Get(fmt.Sprintf("/api/dmarc/reports/%d", ids["owner.test"]), &detail); st != http.StatusOK || len(detail.Records) != 2 || !detail.Records[0].Pass {
		t.Fatalf("owner detail %d %+v", st, detail)
	}
	if st := f.owner.Get(fmt.Sprintf("/api/dmarc/reports/%d", ids["uplance.test"]), nil); st != http.StatusNotFound {
		t.Fatalf("owner reading foreign report: %d", st)
	}
	for _, p := range []string{"/api/dmarc/overview?domain=uplance.test", "/api/dmarc/sources?domain=uplance.test", "/api/dmarc/reports?domain=uplance.test"} {
		if st := f.owner.Get(p, nil); st != http.StatusNotFound {
			t.Fatalf("owner %s: %d", p, st)
		}
	}
	var doms struct {
		Items []dmarcreports.DomainDTO `json:"items"`
	}
	if st := f.owner.Get("/api/dmarc/domains", &doms); st != http.StatusOK || len(doms.Items) != 1 || doms.Items[0].Domain != "owner.test" || doms.Items[0].Reports != 1 {
		t.Fatalf("owner domains %d %+v", st, doms)
	}
	var ov dmarcreports.OverviewDTO
	if st := f.owner.Get("/api/dmarc/overview?domain=owner.test&days=30", &ov); st != http.StatusOK || ov.Messages != 8 || ov.Pass != 7 {
		t.Fatalf("owner overview %d %+v", st, ov)
	}

	// Someone without domains sees nothing.
	if st := f.stranger.Get("/api/dmarc/domains", &doms); st != http.StatusOK || len(doms.Items) != 0 {
		t.Fatalf("stranger domains %d %+v", st, doms)
	}
	if st := f.stranger.Get("/api/dmarc/reports", &page); st != http.StatusOK || len(page.Items) != 0 {
		t.Fatalf("stranger reports %d %+v", st, page)
	}
	if st := f.stranger.Get(fmt.Sprintf("/api/dmarc/reports/%d", ids["owner.test"]), nil); st != http.StatusNotFound {
		t.Fatalf("stranger detail: %d", st)
	}
	if st := f.admin.Get("/api/dmarc/domains", &doms); st != http.StatusOK || len(doms.Items) != 2 {
		t.Fatalf("admin domains %d %+v", st, doms)
	}
}

func TestSettingsValidation(t *testing.T) {
	f := setup(t)
	var e apptest.APIError
	if st := f.admin.Do(http.MethodPut, "/api/admin/dmarc/settings", map[string]any{"mailboxes": []string{"nobody@uplance.test"}}, nil, &e); st != http.StatusUnprocessableEntity || e.Error.Fields["mailboxes"] == "" {
		t.Fatalf("unknown mailbox: %d %+v", st, e)
	}
	if st := f.admin.Do(http.MethodPut, "/api/admin/dmarc/settings", map[string]any{"mailboxes": []string{"not an address"}}, nil, &e); st != http.StatusUnprocessableEntity {
		t.Fatalf("bad address: %d", st)
	}
	// Run now (job off: runs synchronously) with a configured mailbox.
	f.configure(t)
	f.deliver(t, googleMail(t, zipOf(t, "g.xml", sample(t, "google.xml"))))
	var st dmarcreports.Status
	if code := f.admin.Post("/api/admin/dmarc/run", nil, &st); code != http.StatusAccepted || st.Stored != 1 {
		t.Fatalf("run: %d %+v", code, st)
	}
}

func TestRetentionPrune(t *testing.T) {
	f := setup(t)
	f.configure(t)
	ctx := context.Background()
	f.deliver(t, googleMail(t, zipOf(t, "g.xml", sample(t, "google.xml"))))
	f.deliver(t, multipartMail("Report Domain: owner.test", part{"application/gzip", "ms.xml.gz", gzipOf(t, sample(t, "microsoft.xml"))}))
	dmarcreports.RunNow(ctx)
	count := func() int {
		var page struct {
			Items []dmarcreports.ReportDTO `json:"items"`
		}
		f.admin.Get("/api/dmarc/reports", &page)
		return len(page.Items)
	}
	if n := count(); n != 2 {
		t.Fatalf("reports before: %d", n)
	}
	rdns := func() (all, orphans int) {
		r := f.env.App.Store.Reader()
		r.QueryRow(`SELECT count(*) FROM dmarcreports_rdns`).Scan(&all)
		r.QueryRow(`SELECT count(*) FROM dmarcreports_rdns WHERE ip NOT IN (SELECT source_ip FROM dmarcreports_records)`).Scan(&orphans)
		return all, orphans
	}
	if all, _ := rdns(); all == 0 {
		t.Fatal("no reverse DNS cached")
	}
	// Age the first report to 100 days, the other to 80 days.
	now := time.Now()
	if err := f.env.App.Store.Write(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE dmarcreports_reports SET received_at = ? WHERE id = (SELECT min(id) FROM dmarcreports_reports)`, now.AddDate(0, 0, -100).UnixMilli()); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE dmarcreports_reports SET received_at = ? WHERE id = (SELECT max(id) FROM dmarcreports_reports)`, now.AddDate(0, 0, -80).UnixMilli())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	dmarcreports.PruneAt(ctx, now)
	if n := count(); n != 1 {
		t.Fatalf("after prune at 90 days: %d reports", n)
	}
	if all, orphans := rdns(); all == 0 || orphans != 0 {
		t.Fatalf("reverse DNS after partial prune: %d cached, %d without a record", all, orphans)
	}
	if err := f.env.App.Store.SetSetting(ctx, dmarcreports.SettingRetention, "30"); err != nil {
		t.Fatal(err)
	}
	dmarcreports.PruneAt(ctx, now)
	if n := count(); n != 0 {
		t.Fatalf("after prune at 30 days: %d reports", n)
	}
	if all, _ := rdns(); all != 0 {
		t.Fatalf("reverse DNS outlived the reports: %d", all)
	}
}
