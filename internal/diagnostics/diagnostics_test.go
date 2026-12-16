package diagnostics

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/dkimkeys"
	"uplancemail/internal/domains/mailsec"
	"uplancemail/internal/store"
)

const (
	ourIP = "203.0.113.10"
	pw    = "correct horse battery staple 1"
)

type setup struct {
	env *apptest.Env
	fn  *fakeNet
	svc *service
}

// start runs the server with the fake network installed and returns a
// service bound to the same store.
func start(t *testing.T, opts ...apptest.Option) setup {
	t.Helper()
	fn := newFakeNet()
	testNet = fn.Net()
	t.Cleanup(func() { testNet = nil })
	opts = append([]apptest.Option{
		apptest.WithEnv("UPLANCEMAIL_DIAGNOSTICS_PUBLIC_IP", ourIP),
		apptest.WithEnv("UPLANCEMAIL_DIAGNOSTICS_DNSBL_INTERVAL", "off"),
		apptest.WithEnv("UPLANCEMAIL_DIAGNOSTICS_TIME_URLS", "https://time.test/"),
		apptest.WithEnv("UPLANCEMAIL_INBOUND_CLAMD_ADDR", "clamav:3310"),
	}, opts...)
	env := apptest.Start(t, opts...)
	// The fake's Roots/Now are read through the pointer the service copied;
	// rebuild from the live fake so later changes (fn.ca) apply.
	svc := newService(env.Cfg, env.App.Store, env.App.Bus, env.App.Log)
	svc.api = env.App.API
	return setup{env: env, fn: fn, svc: svc}
}

func (s setup) refreshNet() {
	s.svc.net = *s.fn.Net()
	s.svc.net.PublicGet = s.svc.net.Get
}

// goodZone publishes a fully correct setup for name (hosted here, with key).
func goodZone(t *testing.T, s setup, name string) *store.Domain {
	t.Helper()
	ctx := context.Background()
	d := s.env.Domain(name)
	key, err := dkimkeys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.env.App.Store.SetDomainDKIM(ctx, d.ID, "uplance1", key); err != nil {
		t.Fatal(err)
	}
	d, _ = s.env.App.Store.DomainByID(ctx, d.ID)
	txt, _ := dkimkeys.TXTRecord(key)
	// The MTA-STS policy this server serves, enforced (internal/domains/mailsec).
	if err := s.env.App.Store.SetSetting(ctx, mailsec.SettingKey, `{"mtaStsMode":"enforce"}`); err != nil {
		t.Fatal(err)
	}
	policy := mailsec.PolicyFor(ctx, s.env.App.Store, s.env.Cfg)
	z := s.fn.dns
	z.MX(name, 10, "mail.test")
	z.A("mail.test", ourIP)
	z.PTR(ourIP, "mail.test")
	z.TXT(name, "v=spf1 a:mail.test -all", "some-other=txt")
	z.TXT("uplance1._domainkey."+name, txt)
	z.TXT("_dmarc."+name, "v=DMARC1; p=reject; rua=mailto:dmarc@"+name+"; adkim=s")
	z.TXT("_mta-sts."+name, policy.TXT())
	z.TXT("_smtp._tls."+name, "v=TLSRPTv1; rua=mailto:tls@"+name)
	z.Add(name, TypeCAA, RR{Tag: "issue", Text: "letsencrypt.org"})
	z.Secure(name, true)
	z.A("openpgpkey."+name, ourIP) // WKD (dane.go)
	s.fn.url("https://mta-sts."+name+"/.well-known/mta-sts.txt", 200, policy.Text, nil)
	return d
}

func TestDomainAllGood(t *testing.T) {
	s := start(t)
	d := goodZone(t, s, "good.example")
	s.refreshNet()
	rep := s.svc.CheckDomain(context.Background(), d.Name, d)
	for _, c := range rep.Checks {
		if c.Status != OK {
			t.Errorf("%s: %s %s (found %v, fix %q)", c.ID, c.Status, c.Summary, c.Found, c.Fix)
		}
	}
	if rep.Status != OK {
		t.Errorf("overall %s", rep.Status)
	}
}

// A hosted domain's MTA-STS record must carry the id of the policy this
// server serves now; the policy file must be ours.
func TestDomainMTASTSOurs(t *testing.T) {
	s := start(t)
	d := goodZone(t, s, "sts.example")
	s.fn.dns.Set("_mta-sts.sts.example", TypeTXT, RR{Text: "v=STSv1; id=20200101"})
	s.refreshNet()
	c := wantStatus(t, s.svc.CheckDomain(context.Background(), d.Name, d), "mta-sts", Warn)
	if !strings.Contains(c.Summary, "outdated id") || !strings.Contains(c.Fix, mailsec.PolicyFor(context.Background(), s.env.App.Store, s.env.Cfg).ID) {
		t.Fatalf("outdated id: %+v", c)
	}
	s.fn.url("https://mta-sts.sts.example/.well-known/mta-sts.txt", 200, "version: STSv1\nmode: testing\nmx: mail.test\nmax_age: 86400\n", nil)
	s.refreshNet()
	if c := wantStatus(t, s.svc.CheckDomain(context.Background(), d.Name, d), "mta-sts", Warn); !strings.Contains(c.Summary, "reverse proxy") {
		t.Fatalf("foreign policy: %+v", c)
	}
}

func TestDomainProblems(t *testing.T) {
	s := start(t)
	ctx := context.Background()
	d := goodZone(t, s, "bad.example")
	z := s.fn.dns
	z.Set("bad.example", TypeMX)
	z.Set("bad.example", TypeTXT, RR{Text: "v=spf1 a:mail.test ~all"}, RR{Text: "v=spf1 include:_spf.google.com ~all"})
	z.Set("uplance1._domainkey.bad.example", TypeTXT, RR{Text: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwrong"})
	z.Set("_dmarc.bad.example", TypeTXT, RR{Text: "v=DMARC1; p=none; pct=50"})
	z.Set("_mta-sts.bad.example", TypeTXT)
	z.Set("_smtp._tls.bad.example", TypeTXT)
	z.Set("bad.example", TypeCAA, RR{Tag: "issue", Text: "digicert.com"})
	z.FailType("bad.example", TypeSOA, ErrServFail)
	s.refreshNet()
	rep := s.svc.CheckDomain(ctx, d.Name, d)
	if c := wantStatus(t, rep, "mx", Fail); !strings.Contains(c.Fix, "MX 10 mail.test.") {
		t.Errorf("mx fix %q", c.Fix)
	}
	if c := wantStatus(t, rep, "spf", Fail); !strings.Contains(c.Summary, "2 SPF records") {
		t.Errorf("spf summary %q", c.Summary)
	}
	if c := wantStatus(t, rep, "dkim", Fail); !strings.Contains(c.Fix, "uplance1._domainkey.bad.example. IN TXT \"v=DKIM1") {
		t.Errorf("dkim fix %q", c.Fix)
	}
	if c := wantStatus(t, rep, "dmarc", Warn); !strings.Contains(c.Fix, "p=quarantine; rua=mailto:postmaster@bad.example") {
		t.Errorf("dmarc fix %q", c.Fix)
	}
	wantStatus(t, rep, "mta-sts", Warn)
	wantStatus(t, rep, "tls-rpt", Warn)
	if c := wantStatus(t, rep, "caa", Warn); c.Fix != `bad.example. IN CAA 0 issue "letsencrypt.org"` {
		t.Errorf("caa fix %q", c.Fix)
	}
	wantStatus(t, rep, "dnssec", Fail)
	if rep.Status != Fail {
		t.Errorf("overall %s", rep.Status)
	}

	// One SPF record that does not authorize us, with +all and no DMARC.
	z.Set("bad.example", TypeTXT, RR{Text: "v=spf1 ip4:198.51.100.1 +all"})
	z.Set("bad.example", TypeMX, RR{Text: "mx.elsewhere.example", Pref: 10})
	z.A("mx.elsewhere.example", "198.51.100.7")
	z.Set("_dmarc.bad.example", TypeTXT)
	rep = s.svc.CheckDomain(ctx, d.Name, d)
	wantStatus(t, rep, "spf", OK)
	// +all authorizes everyone, so SPF passes; the policy check flags it.
	wantStatus(t, rep, "spf-authorized", OK)
	if c := wantStatus(t, rep, "spf-all", Fail); !strings.Contains(c.Fix, "-all") {
		t.Errorf("spf-all fix %q", c.Fix)
	}
	wantStatus(t, rep, "mx", Fail)
	wantStatus(t, rep, "mx-ptr", Warn) // foreign MX without PTR is a warning
	wantStatus(t, rep, "dmarc", Fail)

	z.Set("bad.example", TypeTXT, RR{Text: "v=spf1 ip4:198.51.100.1 -all"})
	rep = s.svc.CheckDomain(ctx, d.Name, d)
	if c := wantStatus(t, rep, "spf-authorized", Fail); c.Fix != `bad.example. IN TXT "v=spf1 ip4:198.51.100.1 include:_spf.mail.test -all"` {
		t.Errorf("spf-authorized fix %q", c.Fix)
	}
}

func TestSPFParsingAndLookups(t *testing.T) {
	if _, p := parseSPF("v=spf1 ip4:1.2.3 foo:bar -all"); len(p) != 2 {
		t.Errorf("problems %v", p)
	}
	if _, p := parseSPF("v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 a mx/24 include:x.example redirect=y.example exp=z.example"); len(p) != 0 {
		t.Errorf("problems %v", p)
	}
	z := NewFakeDNS()
	var inc []string
	for i := range 11 {
		n := "i" + string(rune('a'+i)) + ".example"
		inc = append(inc, "include:"+n)
		z.TXT(n, "v=spf1 ip4:192.0.2.1 -all")
	}
	terms, _ := parseSPF("v=spf1 " + strings.Join(inc, " ") + " -all")
	n, _, err := countLookups(context.Background(), dnsx{z}, terms, 0, map[string]bool{})
	if err != nil || n != 11 {
		t.Fatalf("lookups %d %v", n, err)
	}
	z.TXT("nested.example", "v=spf1 a mx include:ia.example ~all")
	terms, _ = parseSPF("v=spf1 include:nested.example mx -all")
	if n, _, _ := countLookups(context.Background(), dnsx{z}, terms, 0, map[string]bool{}); n != 5 {
		t.Errorf("nested lookups %d, want 5", n)
	}
	if got := mergeSPF("v=spf1 include:x ~all", "a:mail.test"); got != "v=spf1 include:x a:mail.test ~all" {
		t.Errorf("merge %q", got)
	}
	if got := mergeSPF("", "a:mail.test"); got != "v=spf1 a:mail.test -all" {
		t.Errorf("merge %q", got)
	}
}

func TestSPFLookupLimitInDomainReport(t *testing.T) {
	s := start(t)
	d := goodZone(t, s, "many.example")
	var inc []string
	for i := range 11 {
		n := "inc" + string(rune('a'+i)) + ".example"
		inc = append(inc, "include:"+n)
		s.fn.dns.TXT(n, "v=spf1 ip4:192.0.2.1 -all")
	}
	s.fn.dns.Set("many.example", TypeTXT, RR{Text: "v=spf1 a:mail.test " + strings.Join(inc, " ") + " -all"})
	s.refreshNet()
	rep := s.svc.CheckDomain(context.Background(), d.Name, d)
	wantStatus(t, rep, "spf-lookups", Fail)
}

func TestInterpretReturnCodes(t *testing.T) {
	cases := []struct {
		zone    string
		answers []string
		want    string
		reason  string
	}{
		{"zen.spamhaus.org", nil, Clean, ""},
		{"zen.spamhaus.org", []string{"127.0.0.2"}, Listed, "SBL"},
		{"zen.spamhaus.org", []string{"127.0.0.4"}, Listed, "XBL"},
		{"zen.spamhaus.org", []string{"127.0.0.11"}, Listed, "PBL"},
		{"zen.spamhaus.org", []string{"127.255.255.254"}, Unknown, "public/open resolvers"},
		{"zen.spamhaus.org", []string{"127.255.255.255"}, Unknown, "rate limited"},
		{"zen.spamhaus.org", []string{"127.255.255.252"}, Unknown, "typo"},
		{"dbl.spamhaus.org", []string{"127.0.1.2"}, Listed, "spam domain"},
		{"dbl.spamhaus.org", []string{"127.255.255.254"}, Unknown, ""},
		{"multi.uribl.com", []string{"127.0.0.1"}, Unknown, "blocked"},
		{"multi.uribl.com", []string{"127.0.0.2"}, Listed, "black"},
		{"multi.surbl.org", []string{"127.0.0.1"}, Unknown, "blocked"},
		{"multi.surbl.org", []string{"127.0.0.24"}, Listed, "malware+phishing"},
		{"bl.spamcop.net", []string{"127.0.0.2"}, Listed, "listed"},
		{"bl.spamcop.net", []string{"198.51.100.1"}, Unknown, "outside 127"},
	}
	for _, c := range cases {
		st, reason := interpret(c.zone, c.answers)
		if st != c.want || !strings.Contains(reason, c.reason) {
			t.Errorf("%s %v: %s %q, want %s containing %q", c.zone, c.answers, st, reason, c.want, c.reason)
		}
	}
	if got := reverseName(mustAddr("203.0.113.10"), "zen.spamhaus.org", "zen.spamhaus.org"); got != "10.113.0.203.zen.spamhaus.org" {
		t.Errorf("reverse %q", got)
	}
}

func TestBlocklistsRunHistoryAndEvent(t *testing.T) {
	s := start(t)
	ctx := context.Background()
	s.env.Domain("uplance.test")
	admin := s.env.Admin("root@uplance.test", pw)
	sub := s.env.App.Bus.Subscribe(admin.ID, 16)
	defer sub.Close()
	z := s.fn.dns
	z.A("10.113.0.203.zen.spamhaus.org", "127.0.0.2")
	z.TXT("10.113.0.203.zen.spamhaus.org", "https://check.spamhaus.org/sbl/query/SBL1")
	z.A("10.113.0.203.b.barracudacentral.org", "127.255.255.254")
	z.A("uplance.test.multi.uribl.com", "127.0.0.1")
	z.Fail("10.113.0.203.psbl.surriel.com", context.DeadlineExceeded)
	s.refreshNet()

	run, err := s.svc.RunBlocklists(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if run.Listed != 1 || run.Unknown != 3 || run.Clean != len(DefaultIPLists)+len(DefaultDomainLists)-4 {
		t.Fatalf("run %d listed / %d unknown / %d clean", run.Listed, run.Unknown, run.Clean)
	}
	for _, r := range run.Results {
		if r.Zone == "zen.spamhaus.org" && (!strings.Contains(r.Reason, "SBL1") || !strings.Contains(r.DelistURL, "check.spamhaus.org")) {
			t.Errorf("zen result %+v", r)
		}
	}
	select {
	case ev := <-sub.C:
		if ev.Type != EventBlocklisted {
			t.Fatalf("event %s", ev.Type)
		}
		raw, _ := json.Marshal(ev.Data)
		if !strings.Contains(string(raw), "zen.spamhaus.org") {
			t.Errorf("event data %s", raw)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no diagnostics.blocklisted event")
	}

	// Still listed: no new event, same episode.
	if _, err := s.svc.RunBlocklists(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-sub.C:
		t.Fatalf("unexpected event %s", ev.Type)
	case <-time.After(100 * time.Millisecond):
	}
	// Delisted: the episode is closed.
	z.Set("10.113.0.203.zen.spamhaus.org", TypeA)
	if _, err := s.svc.RunBlocklists(ctx); err != nil {
		t.Fatal(err)
	}
	ls, err := s.svc.listings(ctx, 10)
	if err != nil || len(ls) != 1 || ls[0].ClearedAt == nil {
		t.Fatalf("listings %+v %v", ls, err)
	}
	h, _ := s.svc.runHistory(ctx, 10)
	if len(h) != 3 || h[0].Listed != 0 || h[2].Listed != 1 {
		t.Errorf("history %+v", h)
	}
}

// A user's own domain found on a domain blocklist gets its owner a notice
// with the list, what it means and how to get removed; once per listing
// episode, at most one a week per domain, never for platform domains.
func TestBlocklistedUserDomainTellsOwner(t *testing.T) {
	s := start(t)
	ctx := context.Background()
	st := s.env.App.Store
	s.env.Domain("uplance.test")
	owner := s.env.User("owner@uplance.test", pw)
	if _, err := st.CreateDomain(ctx, store.CreateDomainParams{Name: "shop.example", Kind: store.DomainUser, OwnerUserID: owner.ID, Verified: true}); err != nil {
		t.Fatal(err)
	}
	z := s.fn.dns
	z.A("shop.example.dbl.spamhaus.org", "127.0.1.2")
	z.TXT("shop.example.dbl.spamhaus.org", "https://check.spamhaus.org/listed/?searchterm=shop.example")
	z.A("uplance.test.dbl.spamhaus.org", "127.0.1.2")
	s.refreshNet()

	count := func() (n int, kind, title, body string) {
		t.Helper()
		if err := st.Reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM notices_items WHERE user_id = ?`, owner.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			if err := st.Reader().QueryRowContext(ctx, `SELECT kind, title, body FROM notices_items WHERE user_id = ? ORDER BY id DESC LIMIT 1`, owner.ID).Scan(&kind, &title, &body); err != nil {
				t.Fatal(err)
			}
		}
		return
	}
	if _, err := s.svc.RunBlocklists(ctx); err != nil {
		t.Fatal(err)
	}
	n, kind, title, body := count()
	if n != 1 || kind != "domain_blocklisted" || !strings.Contains(title, "shop.example") {
		t.Fatalf("notices %d %q %q", n, kind, title)
	}
	for _, want := range []string{"dbl.spamhaus.org", "Spamhaus DBL spam domain", "https://check.spamhaus.org/results/?query=shop.example", "{base}/domains"} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "127.0.1.2") || strings.Contains(body, "searchterm") {
		t.Errorf("body carries the raw answer or TXT:\n%s", body)
	}
	var platform int
	if err := st.Reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM notices_items WHERE kind = 'domain_blocklisted' AND user_id <> ?`, owner.ID).Scan(&platform); err != nil || platform != 0 {
		t.Errorf("notices to others: %d %v", platform, err)
	}

	// Still listed, then delisted and listed again within the week: no
	// second notice.
	if _, err := s.svc.RunBlocklists(ctx); err != nil {
		t.Fatal(err)
	}
	z.Set("shop.example.dbl.spamhaus.org", TypeA)
	if _, err := s.svc.RunBlocklists(ctx); err != nil {
		t.Fatal(err)
	}
	z.A("shop.example.dbl.spamhaus.org", "127.0.1.2")
	if _, err := s.svc.RunBlocklists(ctx); err != nil {
		t.Fatal(err)
	}
	if n, _, _, _ := count(); n != 1 {
		t.Errorf("%d notices after relisting within a week, want 1", n)
	}

	// A listing older than the last notice and the week (an episode that
	// started before this feature): told once, then not again.
	if err := st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM notices_items WHERE user_id = ?`, owner.ID)
		if err == nil {
			_, err = tx.ExecContext(ctx, `UPDATE diagnostics_dnsbl_listings SET first_seen = ? WHERE target = 'shop.example'`, time.Now().Add(-30*24*time.Hour).UnixMilli())
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := s.svc.RunBlocklists(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if n, _, _, _ := count(); n != 1 {
		t.Errorf("%d notices for an old open listing, want 1", n)
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

func serverFixture(t *testing.T, s setup, notAfter time.Time) {
	t.Helper()
	ca, cert := testPKI(t, notAfter, "mail.test")
	s.fn.ca = ca
	z := s.fn.dns
	z.A("mail.test", ourIP)
	z.PTR(ourIP, "mail.test")
	z.TXT("mail.test", "v=spf1 a -all")
	z.MX("gmail.com", 5, "gmail-smtp-in.l.google.com")
	z.A("ietf.org", "104.16.44.99")
	z.Secure("ietf.org", true)
	z.Fail("dnssec-failed.org", ErrServFail)
	s.fn.handle("mail.test:25", smtpServer(&cert, true, 550))
	s.fn.handle("mail.test:587", smtpServer(&cert, true, 550))
	s.fn.handle("mail.test:465", implicitServer(&cert, "220 mail.test ESMTP"))
	s.fn.handle("mail.test:143", imapServer(&cert))
	s.fn.handle("mail.test:993", implicitServer(&cert, "* OK IMAP ready"))
	s.fn.handle("gmail-smtp-in.l.google.com:25", bannerServer("220 mx.google.com ESMTP ready"))
	s.fn.handle("clamav:3310", clamdServer("ClamAV 1.4.1/27470/Tue Nov 24 09:23:00 2026"))
	s.fn.url("https://time.test/", 200, "", map[string]string{"Date": s.fn.now.Add(-time.Second).Format(http.TimeFormat)})
	s.refreshNet()
}

func TestServerAllGood(t *testing.T) {
	s := start(t)
	goodZone(t, s, "uplance.test")
	serverFixture(t, s, s.fn.now.Add(60*24*time.Hour))
	rep := s.svc.CheckServer(context.Background())
	for _, id := range []string{"public-ip", "hostname", "fcrdns-" + ourIP, "tls-25", "tls-465", "tls-587", "tls-143", "tls-993",
		"open-relay", "egress-25", "helo-spf", "dkim-keys", "clamd", "resolver", "dnssec-validation", "clock", "data-size"} {
		wantStatus(t, rep, id, OK)
	}
	// The outbound module is not linked into this test binary: no queue tables.
	wantStatus(t, rep, "queue", Unknown)
	byID(t, rep, "disk-free")
}

func TestServerProblems(t *testing.T) {
	s := start(t)
	ctx := context.Background()
	d := s.env.Domain("nokey.test") // verified, no DKIM key
	serverFixture(t, s, s.fn.now.Add(5*24*time.Hour))
	_, other := testPKI(t, s.fn.now.Add(60*24*time.Hour), "other.test")
	s.fn.handle("mail.test:25", smtpServer(&other, true, 250)) // wrong name + open relay
	s.fn.handle("mail.test:587", smtpServer(nil, false, 550))  // no STARTTLS
	delete(s.fn.svc, "mail.test:143")                          // closed port
	s.fn.handle("clamav:3310", clamdServer("ClamAV 1.4.1/27000/Mon Nov  9 09:23:00 2026"))
	s.fn.dns.Set(reverseName(mustAddr(ourIP), "in-addr.arpa", "ip6.arpa"), TypePTR, RR{Text: "static.provider.example"})
	s.fn.dns.Set("ietf.org", TypeA, RR{Text: "104.16.44.99"})
	s.fn.dns.Secure("ietf.org", false)
	s.fn.url("https://time.test/", 200, "", map[string]string{"Date": s.fn.now.Add(-5 * time.Minute).Format(http.TimeFormat)})
	delete(s.fn.svc, "gmail-smtp-in.l.google.com:25")
	s.refreshNet()

	rep := s.svc.CheckServer(ctx)
	wantStatus(t, rep, "tls-25", Fail)
	wantStatus(t, rep, "tls-465", Warn) // expires in 5 days
	wantStatus(t, rep, "tls-587", Fail)
	wantStatus(t, rep, "tls-143", Unknown)
	if c := wantStatus(t, rep, "open-relay", Fail); !strings.Contains(c.Summary, "OPEN RELAY") {
		t.Errorf("open relay summary %q", c.Summary)
	}
	wantStatus(t, rep, "fcrdns-"+ourIP, Fail)
	wantStatus(t, rep, "egress-25", Fail)
	if c := wantStatus(t, rep, "dkim-keys", Fail); !strings.Contains(c.Summary, d.Name) {
		t.Errorf("dkim-keys %q", c.Summary)
	}
	wantStatus(t, rep, "clamd", Fail) // signatures 16 days old
	wantStatus(t, rep, "dnssec-validation", Warn)
	wantStatus(t, rep, "clock", Fail)
}

func TestOfflineIsUnknown(t *testing.T) {
	env := apptest.Start(t) // offline, no fake network
	svc := newService(env.Cfg, env.App.Store, env.App.Bus, env.App.Log)
	rep := svc.CheckServer(context.Background())
	for _, c := range rep.Checks {
		if c.Status == Fail && c.ID != "disk-free" {
			t.Errorf("%s failed offline: %s", c.ID, c.Summary)
		}
	}
	env.Domain("off.test")
	d, _ := env.App.Store.DomainByName(context.Background(), "off.test")
	rep = svc.CheckDomain(context.Background(), "off.test", d)
	for _, c := range rep.Checks {
		if c.Status != Unknown && c.ID != "dkim" {
			t.Errorf("%s offline: %s %s", c.ID, c.Status, c.Summary)
		}
	}
	run, err := svc.RunBlocklists(context.Background())
	if err != nil || run.Listed != 0 {
		t.Errorf("offline blocklists %+v %v", run, err)
	}
}

func TestHTTP(t *testing.T) {
	s := start(t)
	ctx := context.Background()
	s.env.Domain("uplance.test")
	s.env.Admin("root@uplance.test", pw)
	ann := s.env.User("ann@uplance.test", pw)
	bob := s.env.User("bob@uplance.test", pw)
	own, err := s.env.App.Store.CreateDomain(ctx, store.CreateDomainParams{Name: "ann.example", Kind: store.DomainUser, OwnerUserID: ann.ID, Verified: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.env.App.Store.CreateDomain(ctx, store.CreateDomainParams{Name: "bob.example", Kind: store.DomainUser, OwnerUserID: bob.ID}); err != nil {
		t.Fatal(err)
	}
	s.fn.dns.MX(own.Name, 10, "mail.test")

	user := s.env.Login("ann@uplance.test", pw)
	var rep Report
	if st := user.Post("/api/diagnostics/domains/ANN.example./run", nil, &rep); st != http.StatusOK || rep.Subject != "ann.example" {
		t.Fatalf("own run: %d %+v", st, rep)
	}
	var cached struct {
		Report *Report `json:"report"`
	}
	if st := user.Get("/api/diagnostics/domains/ann.example", &cached); st != http.StatusOK || cached.Report == nil || len(cached.Report.Checks) == 0 {
		t.Fatalf("cached: %d %+v", st, cached)
	}
	if st := user.Post("/api/diagnostics/domains/ann.example/run", nil, nil); st != http.StatusTooManyRequests {
		t.Errorf("throttle: %d", st)
	}
	for _, p := range []string{"/api/diagnostics/domains/bob.example", "/api/diagnostics/domains/google.com"} {
		if st := user.Get(p, nil); st != http.StatusNotFound {
			t.Errorf("GET %s as user: %d", p, st)
		}
	}
	if st := user.Get("/api/admin/diagnostics/server", nil); st != http.StatusForbidden {
		t.Errorf("admin route as user: %d", st)
	}

	adm := s.env.Login("root@uplance.test", pw)
	if st := adm.Post("/api/diagnostics/domains/foreign.example/run", nil, &rep); st != http.StatusOK || rep.Subject != "foreign.example" {
		t.Errorf("admin foreign: %d", st)
	}
	if st := adm.Post("/api/diagnostics/domains/not_a domain/run", nil, nil); st != http.StatusUnprocessableEntity {
		t.Errorf("bad name: %d", st)
	}
	var list []domainDTO
	if st := adm.Get("/api/admin/diagnostics/domains", &list); st != http.StatusOK || len(list) != 3 {
		t.Fatalf("domains: %d %+v", st, list)
	}
	for _, d := range list {
		if (d.Name == "ann.example") != (d.CheckedAt != nil) {
			t.Errorf("summary %+v", d)
		}
	}
	var srv struct {
		Report  *Report `json:"report"`
		Running bool    `json:"running"`
	}
	if st := adm.Get("/api/admin/diagnostics/server", &srv); st != http.StatusOK || srv.Report != nil {
		t.Fatalf("server before run: %d %+v", st, srv)
	}
	if st := adm.Post("/api/admin/diagnostics/server/run", nil, &rep); st != http.StatusOK || len(rep.Checks) == 0 {
		t.Fatalf("server run: %d", st)
	}
	if st := adm.Get("/api/admin/diagnostics/server", &srv); st != http.StatusOK || srv.Report == nil {
		t.Fatalf("server after run: %d", st)
	}

	var set BlocklistSettings
	if st := adm.Put("/api/admin/diagnostics/blocklists/settings", map[string]any{"ipLists": []string{"Zen.Spamhaus.org.", "zen.spamhaus.org", ""}, "domainLists": []string{}}, &set); st != http.StatusOK ||
		len(set.IPLists) != 1 || set.IPLists[0] != "zen.spamhaus.org" || len(set.DomainLists) != 0 {
		t.Fatalf("settings: %d %+v", st, set)
	}
	if st := adm.Put("/api/admin/diagnostics/blocklists/settings", map[string]any{"ipLists": []string{"bad zone!"}}, nil); st != http.StatusUnprocessableEntity {
		t.Errorf("bad settings: %d", st)
	}
	var run BlocklistRun
	if st := adm.Post("/api/admin/diagnostics/blocklists/run", nil, &run); st != http.StatusOK || len(run.Results) != 1 {
		t.Fatalf("blocklists run: %d %+v", st, run)
	}
	var bl struct {
		Settings BlocklistSettings `json:"settings"`
		Latest   *BlocklistRun     `json:"latest"`
		Listings []Listing         `json:"listings"`
	}
	if st := adm.Get("/api/admin/diagnostics/blocklists", &bl); st != http.StatusOK || bl.Latest == nil || bl.Latest.ID != run.ID || bl.Listings == nil {
		t.Fatalf("blocklists: %d %+v", st, bl)
	}
	var hist []RunSummary
	if st := adm.Get("/api/admin/diagnostics/blocklists/history?limit=5", &hist); st != http.StatusOK || len(hist) != 1 {
		t.Fatalf("history: %d %+v", st, hist)
	}
}

// UPLANCEMAIL_INBOUND_CLAMD_ADDR=off (the RAM-only host) is a choice, not a
// fault: the check passes and never dials, even if the settings still hold
// an address from an older host.
func TestClamdOff(t *testing.T) {
	s := start(t, apptest.WithEnv("UPLANCEMAIL_INBOUND_CLAMD_ADDR", "off"))
	ctx := context.Background()
	if err := s.env.App.Store.SetSetting(ctx, "inbound.settings", `{"clamdAddr":"clamav:3310"}`); err != nil {
		t.Fatal(err)
	}
	c := s.svc.checkClamd(ctx)
	if c.Status != OK || !strings.Contains(c.Summary, "turned off") {
		t.Fatalf("clamd off: %s %q", c.Status, c.Summary)
	}
}
