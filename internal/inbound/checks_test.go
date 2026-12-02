package inbound

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-message/textproto"
	"github.com/emersion/go-msgauth/dkim"

	"uplancemail/internal/mailmsg"
	"uplancemail/internal/smtpin"
)

// testService is a service without an app: local domains are fixed, no
// store (checks that need one are covered by the integration tests).
func testService(dns Resolver, mutate func(*Settings), local ...string) *service {
	s := &service{
		log:      slog.New(slog.DiscardHandler),
		hostname: "mail.test",
		getenv:   func(string) string { return "" },
		dns:      dns,
		now:      time.Now,
		conns:    newConnLimiter(),
		domains:  map[string]bool{},
		// cached "forever"
		domainsAt: time.Now().Add(24 * time.Hour),
	}
	for _, d := range local {
		s.domains[d] = true
	}
	s.stats = newStats(nil, s.now)
	set := defaultSettings(s.getenv)
	set.TrustedNetworks = nil
	if mutate != nil {
		mutate(set)
	}
	if errs := set.normalize(); errs != nil {
		panic(errs)
	}
	s.cur = set
	return s
}

func reasons(l []score) []string {
	out := []string{}
	for _, s := range l {
		out = append(out, s.Reason)
	}
	return out
}

func TestHeloVerdict(t *testing.T) {
	local := func(d string) bool { return d == "mail.test" || d == "example.test" }
	ip := netip.MustParseAddr("203.0.113.5")
	for _, tc := range []struct {
		helo   string
		forged bool
		want   []string
	}{
		{"mx.remote.example", false, []string{}},
		{"MAIL.TEST.", true, []string{"helo=forged"}},
		{"example.test", true, []string{"helo=forged"}},
		{"localhost", false, []string{"helo=not-fqdn"}},
		{"203.0.113.5", false, []string{"helo=bare-ip"}},
		{"[203.0.113.5]", false, []string{}},
		{"[203.0.113.9]", false, []string{"helo=literal-mismatch"}},
		{"[nonsense]", false, []string{"helo=bad-literal"}},
		{"", false, []string{"helo=empty"}},
	} {
		v := heloVerdict(tc.helo, ip, local)
		if v.forged != tc.forged || !reflect.DeepEqual(reasons(v.scores), tc.want) {
			t.Errorf("%q: forged=%v scores=%v, want %v %v", tc.helo, v.forged, reasons(v.scores), tc.forged, tc.want)
		}
	}
}

func TestHeloCheck(t *testing.T) {
	dns := newFakeDNS()
	dns.ptr["203.0.113.7"] = []string{"mx.remote.example."}
	svc := testService(dns, nil, "example.test")
	s := &smtpin.Session{ID: "a", HELO: "example.test", RemoteIP: netip.MustParseAddr("203.0.113.5")}
	if d := (&heloCheck{svc}).CheckConnect(context.Background(), s); d.Action != smtpin.ActionReject {
		t.Fatalf("forged HELO accepted: %+v", d)
	}
	s = &smtpin.Session{ID: "b", HELO: "mx.remote.example", RemoteIP: netip.MustParseAddr("203.0.113.5")}
	(&heloCheck{svc}).CheckConnect(context.Background(), s)
	if got := reasons(s.Get(connScoresKey{}).([]score)); !reflect.DeepEqual(got, []string{"rdns=none"}) {
		t.Errorf("no PTR: %v", got)
	}
	s = &smtpin.Session{ID: "c", HELO: "mx.remote.example", RemoteIP: netip.MustParseAddr("203.0.113.7")}
	(&heloCheck{svc}).CheckConnect(context.Background(), s)
	if s.Get(connScoresKey{}) != nil {
		t.Errorf("PTR present but scored: %v", s.Get(connScoresKey{}))
	}
	// Forged HELO only scored when rejection is off.
	svc = testService(dns, func(s *Settings) { s.RejectForgedHELO = false }, "example.test")
	s = &smtpin.Session{ID: "d", HELO: "example.test", RemoteIP: netip.MustParseAddr("203.0.113.7")}
	if d := (&heloCheck{svc}).CheckConnect(context.Background(), s); d.Action != smtpin.ActionContinue {
		t.Fatalf("rejected although disabled: %+v", d)
	}
}

func TestConnLimits(t *testing.T) {
	svc := testService(nil, func(s *Settings) { s.MaxConnectionsPerIP = 2; s.ConnectionsPerMinute = 3 })
	c := &limitsCheck{svc}
	ctx := context.Background()
	sess := func(id, ip string) *smtpin.Session {
		return &smtpin.Session{ID: id, RemoteIP: netip.MustParseAddr(ip)}
	}
	a, b, x := sess("1", "198.51.100.1"), sess("2", "198.51.100.1"), sess("3", "198.51.100.1")
	for _, s := range []*smtpin.Session{a, b} {
		if d := c.CheckConnect(ctx, s); d.Action != smtpin.ActionContinue {
			t.Fatalf("session %s refused: %+v", s.ID, d)
		}
	}
	if d := c.CheckConnect(ctx, x); d.Action != smtpin.ActionTempFail || d.Code != 421 || !strings.Contains(d.Message, "concurrent") {
		t.Fatalf("third concurrent session: %+v", d)
	}
	c.SessionClosed(x) // never counted: must not free a slot
	if n := svc.conns.activeFor(a.RemoteIP); n != 2 {
		t.Fatalf("active = %d", n)
	}
	c.SessionClosed(a)
	c.SessionClosed(a) // idempotent
	// The 4th connection in this minute exceeds the rate (3 allowed).
	if d := c.CheckConnect(ctx, sess("4", "198.51.100.1")); d.Action != smtpin.ActionTempFail || !strings.Contains(d.Message, "slow down") {
		t.Fatalf("rate: %+v", d)
	}
	// IPv6 clients are grouped per /64; other clients are unaffected.
	if d := c.CheckConnect(ctx, sess("5", "2001:db8::1")); d.Action != smtpin.ActionContinue {
		t.Fatalf("v6: %+v", d)
	}
	if d := c.CheckConnect(ctx, sess("6", "2001:db8::2")); d.Action != smtpin.ActionContinue {
		t.Fatalf("v6: %+v", d)
	}
	if d := c.CheckConnect(ctx, sess("7", "2001:db8::3")); d.Action != smtpin.ActionTempFail {
		t.Fatalf("v6 /64 not grouped: %+v", d)
	}
	c.SessionClosed(b)
	// Trusted networks bypass the limits.
	svc = testService(nil, func(s *Settings) { s.MaxConnectionsPerIP = 1; s.TrustedNetworks = []string{"10.0.0.0/8"} })
	c = &limitsCheck{svc}
	for i := 0; i < 5; i++ {
		if d := c.CheckConnect(ctx, sess(string(rune('a'+i)), "10.1.2.3")); d.Action != smtpin.ActionContinue {
			t.Fatalf("trusted client limited: %+v", d)
		}
	}
	if got := svc.stats.pending[dayOf(time.Now())]; got != nil {
		t.Errorf("trusted counted: %v", got)
	}
}

func TestDNSBL(t *testing.T) {
	if got := dnsblQuery(netip.MustParseAddr("192.0.2.99"), "zen.example"); got != "99.2.0.192.zen.example." {
		t.Errorf("v4 query %q", got)
	}
	if got := dnsblQuery(netip.MustParseAddr("2001:db8::567:89ab"), "bl.example"); got != "b.a.9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.bl.example." {
		t.Errorf("v6 query %q", got)
	}
	dns := newFakeDNS()
	ip := netip.MustParseAddr("203.0.113.66")
	dns.a["66.113.0.203.listed.example"] = []string{"127.0.0.2"}
	dns.a["66.113.0.203.refused.example"] = []string{"127.255.255.254"}
	dns.a["66.113.0.203.weird.example"] = []string{"10.0.0.1"}
	dns.fail["66.113.0.203.broken.example"] = true
	lists := []DNSBL{{Zone: "listed.example", Weight: 4}, {Zone: "refused.example", Weight: 4}, {Zone: "weird.example", Weight: 4},
		{Zone: "broken.example", Weight: 4}, {Zone: "clean.example", Weight: 4}}
	var refused []string
	hits := lookupDNSBL(context.Background(), dns, ip, lists, func(z, _ string) { refused = append(refused, z) })
	if len(hits) != 1 || hits[0].Zone != "listed.example" || hits[0].Answer != "127.0.0.2" {
		t.Errorf("hits = %+v", hits)
	}
	if !reflect.DeepEqual(refused, []string{"refused.example"}) {
		t.Errorf("refused = %v", refused)
	}

	for _, tc := range []struct {
		name   string
		reject bool
		ip     string
		want   smtpin.Action
		scored bool
	}{
		{"score only", false, "203.0.113.66", smtpin.ActionContinue, true},
		{"reject list", true, "203.0.113.66", smtpin.ActionReject, true},
		{"clean", true, "203.0.113.67", smtpin.ActionContinue, false},
		{"private ip skipped", true, "192.168.1.66", smtpin.ActionContinue, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := testService(dns, func(s *Settings) { s.DNSBL = []DNSBL{{Zone: "listed.example", Weight: 4, Reject: tc.reject}} })
			s := &smtpin.Session{ID: "x", RemoteIP: netip.MustParseAddr(tc.ip)}
			d := (&dnsblCheck{svc}).CheckConnect(context.Background(), s)
			if d.Action != tc.want {
				t.Fatalf("decision %+v", d)
			}
			hits, _ := s.Get(dnsblKey{}).([]dnsblHit)
			if (len(hits) > 0) != tc.scored {
				t.Errorf("hits %+v", hits)
			}
		})
	}
	// Offline: no resolver, nothing happens.
	s := &smtpin.Session{ID: "y", RemoteIP: ip}
	if d := (&dnsblCheck{testService(nil, nil)}).CheckConnect(context.Background(), s); d.Action != smtpin.ActionContinue || s.Get(dnsblKey{}) != nil {
		t.Errorf("offline dnsbl ran")
	}
}

func TestSPF(t *testing.T) {
	dns := newFakeDNS()
	dns.txt["pass.example"] = []string{"v=spf1 ip4:203.0.113.0/24 -all"}
	dns.txt["fail.example"] = []string{"v=spf1 ip4:198.51.100.1 -all"}
	dns.txt["soft.example"] = []string{"v=spf1 ~all"}
	dns.txt["helo.example"] = []string{"v=spf1 ip4:203.0.113.5 -all"}
	dns.fail["temp.example"] = true
	svc := testService(dns, nil)
	for _, tc := range []struct {
		from, helo, want, domain string
		isHelo                   bool
	}{
		{"a@pass.example", "x.example", "pass", "pass.example", false},
		{"a@fail.example", "x.example", "fail", "fail.example", false},
		{"a@soft.example", "x.example", "softfail", "soft.example", false},
		{"a@none.example", "x.example", "none", "none.example", false},
		{"a@temp.example", "x.example", "temperror", "temp.example", false},
		{"", "helo.example", "pass", "helo.example", true},
	} {
		s := &smtpin.Session{ID: "s", HELO: tc.helo, MailFrom: tc.from, RemoteIP: netip.MustParseAddr("203.0.113.5")}
		(&spfCheck{svc}).CheckMail(context.Background(), s)
		got := spfOf(s)
		if got.Result != tc.want || got.Domain != tc.domain || got.Helo != tc.isHelo {
			t.Errorf("%q/%q: %+v, want %s %s", tc.from, tc.helo, got, tc.want, tc.domain)
		}
	}
	// Offline: "none", no lookups.
	s := &smtpin.Session{ID: "s", HELO: "x", MailFrom: "a@pass.example", RemoteIP: netip.MustParseAddr("203.0.113.5")}
	(&spfCheck{testService(nil, nil)}).CheckMail(context.Background(), s)
	if spfOf(s).Result != "none" {
		t.Errorf("offline spf: %+v", spfOf(s))
	}
}

// signed returns msg DKIM-signed for domain with selector "sel" and
// registers the public key in dns.
func signed(t *testing.T, dns *fakeDNS, domain, msg string) string {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dns.txt["sel._domainkey."+domain] = []string{"v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(pub)}
	var b bytes.Buffer
	if err := dkim.Sign(&b, strings.NewReader(msg), &dkim.SignOptions{Domain: domain, Selector: "sel", Signer: priv}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func headerOf(t *testing.T, msg string) textproto.Header {
	t.Helper()
	h, err := textproto.ReadHeader(bufioReader(msg))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestDKIMVerify(t *testing.T) {
	dns := newFakeDNS()
	msg := "From: a@sig.example\r\nTo: b@example.test\r\nSubject: hi\r\nDate: Mon, 02 Jan 2026 10:00:00 +0000\r\nMessage-ID: <1@sig.example>\r\n\r\nHello.\r\n"
	good := signed(t, dns, "sig.example", msg)
	tampered := strings.Replace(good, "Hello.", "Hello!", 1)
	h := headerOf(t, good)
	for _, tc := range []struct {
		name, msg, want string
	}{
		{"valid", good, "pass"},
		{"body changed", tampered, "fail"},
	} {
		sigs := verifyDKIM(context.Background(), dns, strings.NewReader(tc.msg), h.Values("DKIM-Signature"))
		if len(sigs) != 1 || sigs[0].Result != tc.want || sigs[0].Domain != "sig.example" || sigs[0].Selector != "sel" {
			t.Errorf("%s: %+v", tc.name, sigs)
		}
	}
	// Key gone from DNS: permerror (no key for signature).
	delete(dns.txt, "sel._domainkey.sig.example")
	sigs := verifyDKIM(context.Background(), dns, strings.NewReader(good), h.Values("DKIM-Signature"))
	if len(sigs) != 1 || sigs[0].Result == "pass" {
		t.Errorf("missing key: %+v", sigs)
	}
}

func TestDMARCEvaluate(t *testing.T) {
	dns := newFakeDNS()
	dns.txt["_dmarc.strict.example"] = []string{"v=DMARC1; p=reject; aspf=s; adkim=s"}
	dns.txt["_dmarc.relaxed.example"] = []string{"v=DMARC1; p=quarantine"}
	dns.txt["_dmarc.org.example"] = []string{"v=DMARC1; p=none; sp=reject"}
	dns.txt["_dmarc.half.example"] = []string{"v=DMARC1; p=reject; pct=0"}
	dns.fail["_dmarc.temp.example"] = true
	pass := func(d string) *spfOutcome { return &spfOutcome{Result: "pass", Domain: d} }
	for _, tc := range []struct {
		name       string
		from       string
		spf        *spfOutcome
		sigs       []dkimSig
		result     string
		policy     string
		spfA, dkiA bool
	}{
		{"spf aligned strict", "strict.example", pass("strict.example"), nil, "pass", "reject", true, false},
		{"spf subdomain not strict", "strict.example", pass("bounce.strict.example"), nil, "fail", "reject", false, false},
		{"dkim subdomain relaxed", "relaxed.example", pass("other.example"), []dkimSig{{Domain: "mail.relaxed.example", Result: "pass"}}, "pass", "quarantine", false, true},
		{"dkim failing sig", "relaxed.example", &spfOutcome{Result: "fail", Domain: "relaxed.example"}, []dkimSig{{Domain: "relaxed.example", Result: "fail"}}, "fail", "quarantine", false, false},
		{"helo spf never aligns", "relaxed.example", &spfOutcome{Result: "pass", Domain: "relaxed.example", Helo: true}, nil, "fail", "quarantine", false, false},
		{"subdomain policy", "news.org.example", pass("x.example"), nil, "fail", "reject", false, false},
		{"pct 0 downgrades", "half.example", pass("x.example"), nil, "fail", "quarantine", false, false},
		{"no record", "plain.example", pass("x.example"), nil, "none", "", false, false},
		{"dns failure", "temp.example", pass("temp.example"), nil, "temperror", "", false, false},
	} {
		out := &dmarcOutcome{FromDomain: tc.from}
		evaluateDMARC(context.Background(), dns, out, tc.spf, tc.sigs)
		if out.Result != tc.result || out.Policy != tc.policy || out.SPFAligned != tc.spfA || out.DKIMAligned != tc.dkiA {
			t.Errorf("%s: %+v", tc.name, out)
		}
	}
}

func TestEvaluateFrom(t *testing.T) {
	dns := newFakeDNS()
	dns.txt["_dmarc.ok.example"] = []string{"v=DMARC1; p=none"}
	dns.txt["_dmarc.bad.example"] = []string{"v=DMARC1; p=reject"}
	local := func(d string) bool { return d == "uplance.cloud" }
	sp := &spfOutcome{Result: "pass", Domain: "ok.example"}
	for _, tc := range []struct {
		name    string
		domains []string
		sigs    []dkimSig
		result  string
		policy  string
		from    string
	}{
		{"single pass", []string{"ok.example"}, nil, "pass", "none", "ok.example"},
		{"every author evaluated", []string{"ok.example", "bad.example"}, nil, "fail", "reject", "bad.example"},
		{"pass only if all pass", []string{"ok.example", "plain.example"}, nil, "none", "", "plain.example"},
		{"own domain unauthenticated, no record", []string{"ok.example", "uplance.cloud"}, nil, "fail", "quarantine", "uplance.cloud"},
		{"own domain authenticated", []string{"uplance.cloud"}, []dkimSig{{Domain: "uplance.cloud", Result: "pass"}}, "none", "", "uplance.cloud"},
	} {
		out := evaluateFrom(context.Background(), dns, tc.domains, sp, tc.sigs, local)
		if out.Result != tc.result || out.Policy != tc.policy || out.FromDomain != tc.from {
			t.Errorf("%s: %+v", tc.name, out)
		}
	}
}

func TestSingleFromAndAuthResults(t *testing.T) {
	for _, tc := range []struct {
		from []string
		want string
		ok   bool
	}{
		{[]string{"Bob <bob@Example.COM>"}, "example.com", true},
		{[]string{"=?utf-8?q?B=C3=B6b?= <bob@example.com>"}, "example.com", true},
		{[]string{"a@x.example, b@y.example, c@X.example"}, "x.example y.example", true},
		{[]string{"a@x.example", "b@x.example"}, "", false},
		{nil, "", false},
		{[]string{"garbage"}, "", false},
		{[]string{"undisclosed-recipients:;"}, "", false},
	} {
		d, err := fromDomains(tc.from)
		if strings.Join(d, " ") != tc.want || (err == nil) != tc.ok {
			t.Errorf("%v: %q %v", tc.from, d, err)
		}
	}
	for v, want := range map[string]string{
		"mail.test; spf=pass":              "mail.test",
		" MAIL.TEST. 1; dkim=pass":         "mail.test",
		"other.test;\r\n spf=pass":         "other.test",
		"mail.test.evil.example; spf=pass": "mail.test.evil.example",
	} {
		if got := authservID(v); got != want {
			t.Errorf("authservID(%q) = %q", v, got)
		}
	}
	ar := formatAuthResults("mail.test", &spfOutcome{Result: "pass", Domain: "a.example"},
		[]dkimSig{{Domain: "a.example", Selector: "s1", Result: "pass"}, {Domain: "b.example", Result: "fail", Reason: "bad (sig)"}},
		&dmarcOutcome{Result: "fail", Policy: "reject", Applied: "junk", FromDomain: "c.example"}, false)
	want := "mail.test;\n spf=pass smtp.mailfrom=a.example;\n dkim=pass header.d=a.example header.s=s1;\n dkim=fail (bad sig) header.d=b.example;\n dmarc=fail (p=reject dis=junk) header.from=c.example"
	if ar != want {
		t.Errorf("A-R:\n%s\nwant\n%s", ar, want)
	}
	if got := formatAuthResults("mail.test", &spfOutcome{}, nil, &dmarcOutcome{}, true); got != "mail.test; none" {
		t.Errorf("skipped A-R %q", got)
	}
}

func TestAuthScores(t *testing.T) {
	for _, tc := range []struct {
		name string
		spf  string
		sigs []dkimSig
		dm   string
		want []string
	}{
		{"all good", "pass", []dkimSig{{Result: "pass"}}, "pass", []string{"dmarc=pass"}},
		{"spf fail", "fail", nil, "none", []string{"spf=fail"}},
		{"softfail + bad sig", "softfail", []dkimSig{{Result: "fail"}}, "none", []string{"spf=softfail", "dkim=fail"}},
		{"one good sig wins", "neutral", []dkimSig{{Result: "fail"}, {Result: "pass"}}, "none", []string{}},
		{"no spf", "none", nil, "none", []string{"spf=none"}},
	} {
		got := reasons(authScores(&spfOutcome{Result: tc.spf}, tc.sigs, &dmarcOutcome{Result: tc.dm}))
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %v want %v", tc.name, got, tc.want)
		}
	}
}

func TestHeaderScores(t *testing.T) {
	local := func(d string) bool { return d == "uplance.cloud" || d == "mail.test" }
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	const ok = "Date: Tue, 24 Nov 2026 10:00:00 +0000\r\nMessage-ID: <x@y>\r\n"
	for _, tc := range []struct {
		name, head string
		want       []string
	}{
		{"clean", ok + "From: Bob <bob@remote.example>\r\n", []string{}},
		{"no date no id", "From: bob@remote.example\r\n", []string{"header=no-date", "header=no-message-id"}},
		{"future date", "Date: Tue, 01 Dec 2026 10:00:00 +0000\r\nMessage-ID: <x@y>\r\nFrom: bob@remote.example\r\n", []string{"header=future-date"}},
		{"bad from", ok + "From: not an address\r\n", []string{"header=bad-from"}},
		{"no from", ok, []string{"header=from-count"}},
		{"two from fields", ok + "From: a@x.example\r\nFrom: b@x.example\r\n", []string{"header=from-count"}},
		{"display name spoofs our domain", ok + "From: \"support@uplance.cloud\" <evil@phish.example>\r\n", []string{"from=display-name-spoofs-local"}},
		{"display name with foreign address", ok + "From: \"ceo@bigcorp.example\" <evil@phish.example>\r\n", []string{"from=display-name-address-mismatch"}},
		{"display name same org", ok + "From: \"news@mail.shop.example\" <news@shop.example>\r\n", []string{}},
		{"our own domain, real address", ok + "From: \"Uplance.cloud Team\" <team@uplance.cloud>\r\n", []string{}},
	} {
		h := headerOf(t, tc.head+"\r\n")
		if got := reasons(headerScores(h, now, local)); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %v want %v", tc.name, got, tc.want)
		}
	}

	h := headerOf(t, "From: Team <team@uplance.cloud>\r\n\r\n")
	if got := reasons(ownDomainScores(h, &spfOutcome{Result: "fail", Domain: "uplance.cloud"}, nil, local)); !reflect.DeepEqual(got, []string{"from=local-domain-unauthenticated"}) {
		t.Errorf("own domain unauthenticated: %v", got)
	}
	if got := ownDomainScores(h, &spfOutcome{Result: "pass", Domain: "uplance.cloud"}, nil, local); got != nil {
		t.Errorf("own domain with spf pass scored: %v", got)
	}
	if got := ownDomainScores(h, &spfOutcome{Result: "fail"}, []dkimSig{{Domain: "uplance.cloud", Result: "pass"}}, local); got != nil {
		t.Errorf("own domain with dkim pass scored: %v", got)
	}
}

func TestContentScores(t *testing.T) {
	for _, tc := range []struct {
		name string
		body mailmsg.Body
		want []string
	}{
		{"plain", mailmsg.Body{Text: "hello https://example.com/x"}, []string{}},
		{"html only", mailmsg.Body{HTML: "<p>hi</p>"}, []string{"body=html-only"}},
		{"ip link", mailmsg.Body{Text: "x", HTML: `<a href="http://192.0.2.1/login">here</a>`}, []string{"url=ip-address"}},
		{"numeric host", mailmsg.Body{Text: "go to http://3232235777/ now"}, []string{"url=ip-address"}},
		{"text shows other domain", mailmsg.Body{Text: "x", HTML: `<a href='https://evil.example/paypal'>https://www.paypal.com/signin</a>`}, []string{"url=text-mismatch"}},
		{"text shows bare domain", mailmsg.Body{Text: "x", HTML: `<a href="https://evil.example/">paypal.com</a>`}, []string{"url=text-mismatch"}},
		{"same org text", mailmsg.Body{Text: "x", HTML: `<a href="https://click.shop.example/t?u=1"><b>www.shop.example</b></a>`}, []string{}},
		{"plain words", mailmsg.Body{Text: "x", HTML: `<a href="https://evil.example/">Click here to read more.</a>`}, []string{}},
		{"userinfo", mailmsg.Body{Text: "x", HTML: `<a href="https://www.bank.example@evil.example/">bank</a>`}, []string{"url=userinfo"}},
		{"exe", mailmsg.Body{Text: "x", Attachments: []mailmsg.Part{{Filename: "Invoice.PDF.exe"}}}, []string{"attach=executable"}},
		{"iso", mailmsg.Body{Text: "x", Attachments: []mailmsg.Part{{Filename: "scan.iso"}}}, []string{"attach=executable"}},
		{"js trailing dot", mailmsg.Body{Text: "x", Attachments: []mailmsg.Part{{Filename: "a.js."}}}, []string{"attach=executable"}},
		{"macro", mailmsg.Body{Text: "x", Attachments: []mailmsg.Part{{Filename: "q3.xlsm"}}}, []string{"attach=macro"}},
		{"pdf ok", mailmsg.Body{Text: "x", Attachments: []mailmsg.Part{{Filename: "report.pdf"}}}, []string{}},
	} {
		b := tc.body
		if got := reasons(contentScores(&b)); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %v want %v", tc.name, got, tc.want)
		}
	}
}

func TestSettingsNormalize(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mut   func(*Settings)
		field string
	}{
		{"defaults", func(*Settings) {}, ""},
		{"bad network", func(s *Settings) { s.TrustedNetworks = []string{"nope"} }, "trustedNetworks"},
		{"single ip network", func(s *Settings) { s.TrustedNetworks = []string{"192.0.2.1"} }, ""},
		{"bad zone", func(s *Settings) { s.DNSBL = []DNSBL{{Zone: "no spaces allowed"}} }, "dnsbl"},
		{"dmarc action", func(s *Settings) { s.DMARCReject = "drop" }, "dmarcReject"},
		{"reject below junk", func(s *Settings) { s.RejectScore = 3 }, "rejectScore"},
		{"reject off", func(s *Settings) { s.RejectScore = 0 }, ""},
		{"clamd addr", func(s *Settings) { s.ClamdAddr = "localhost" }, "clamdAddr"},
		{"negative size", func(s *Settings) { s.MaxMessageBytes = -1 }, "maxMessageBytes"},
	} {
		s := defaultSettings(func(string) string { return "" })
		tc.mut(s)
		errs := s.normalize()
		if tc.field == "" && errs != nil || tc.field != "" && errs[tc.field] == "" {
			t.Errorf("%s: %v", tc.name, errs)
		}
	}
	s := defaultSettings(func(k string) string {
		return map[string]string{envDNSBL: "a.example:2, b.example:7:reject", envClamd: "127.0.0.1:3310"}[k]
	})
	if !reflect.DeepEqual(s.DNSBL, []DNSBL{{"a.example", 2, false}, {"b.example", 7, true}}) || s.ClamdAddr != "127.0.0.1:3310" {
		t.Errorf("env defaults: %+v %q", s.DNSBL, s.ClamdAddr)
	}
	s.normalize()
	if !s.isTrusted(netip.MustParseAddr("127.0.0.1")) || s.isTrusted(netip.MustParseAddr("192.0.2.1")) || s.isTrusted(netip.Addr{}) {
		t.Error("trusted networks")
	}
}

// fakeClamd answers one INSTREAM request per connection with reply(data).
func fakeClamd(t *testing.T, reply func(data []byte) string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				cmd := make([]byte, len("zINSTREAM\x00"))
				if _, err := io.ReadFull(c, cmd); err != nil || string(cmd) != "zINSTREAM\x00" {
					c.Write([]byte("UNKNOWN COMMAND\x00"))
					return
				}
				var data []byte
				for {
					var n [4]byte
					if _, err := io.ReadFull(c, n[:]); err != nil {
						return
					}
					size := int(n[0])<<24 | int(n[1])<<16 | int(n[2])<<8 | int(n[3])
					if size == 0 {
						break
					}
					chunk := make([]byte, size)
					if _, err := io.ReadFull(c, chunk); err != nil {
						return
					}
					data = append(data, chunk...)
				}
				c.Write([]byte(reply(data) + "\x00"))
			}(c)
		}
	}()
	return l.Addr().String()
}

const eicar = `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`

func clamdReply(data []byte) string {
	if bytes.Contains(data, []byte("EICAR-STANDARD")) {
		return "stream: Eicar-Test-Signature FOUND"
	}
	return "stream: OK"
}

func TestClamd(t *testing.T) {
	addr := fakeClamd(t, clamdReply)
	ctx := context.Background()
	big := strings.Repeat("clean data ", 20000) // several chunks
	if v, err := clamdScan(ctx, addr, strings.NewReader(big)); err != nil || v != "" {
		t.Errorf("clean: %q %v", v, err)
	}
	if v, err := clamdScan(ctx, addr, strings.NewReader(big+eicar)); err != nil || v != "Eicar-Test-Signature" {
		t.Errorf("eicar: %q %v", v, err)
	}
	errAddr := fakeClamd(t, func([]byte) string { return "INSTREAM size limit exceeded. ERROR" })
	if _, err := clamdScan(ctx, errAddr, strings.NewReader("x")); err == nil {
		t.Error("clamd error not reported")
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := l.Addr().String()
	l.Close()
	if _, err := clamdScan(ctx, dead, strings.NewReader("x")); err == nil {
		t.Error("unreachable clamd not reported")
	}
	for in, want := range map[string]string{"stream: OK": "", "stream: Win.Trojan.X-1 FOUND": "Win.Trojan.X-1"} {
		if v, err := parseClamdReply(in); err != nil || v != want {
			t.Errorf("%q: %q %v", in, v, err)
		}
	}
}

func bufioReader(s string) *bufio.Reader { return bufio.NewReader(strings.NewReader(s)) }
