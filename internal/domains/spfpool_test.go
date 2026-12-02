package domains_test

import (
	"context"
	"net"
	"net/http"
	"strings"
	"testing"

	"uplancemail/internal/domains"
)

// Customer domains are told to include _spf.<platform domain>; the older
// a:<mx host> still passes, unless the owner sends through a sending pool
// (its addresses are only in the include).
func TestSPFIncludeAndPools(t *testing.T) {
	s := start(t)
	ctx := context.Background()
	d := s.addVerified(t, "shop.example")
	s.dns.SetMX(d.Name, &net.MX{Host: "mail.test.", Pref: 10})
	check := func(spf string) record {
		t.Helper()
		s.dns.SetTXT(d.Name, d.VerifyToken, spf)
		var rep report
		if st := s.c.Post(path(d.ID, "/dns/check"), nil, &rep); st != http.StatusOK {
			t.Fatalf("check: HTTP %d", st)
		}
		return rep.get(t, "spf")
	}
	var rep report
	s.c.Get(path(d.ID, "/dns"), &rep)
	if r := rep.get(t, "spf"); !strings.Contains(r.Purpose, "include:_spf.mail.test") {
		t.Errorf("purpose %q", r.Purpose)
	}

	for spf, want := range map[string]string{
		"v=spf1 include:_spf.mail.test -all":    domains.StatusOK,
		"v=spf1 a:mail.test -all":               domains.StatusOK, // the old recommendation
		"v=spf1 mx ~all":                        domains.StatusOK, // MX points here
		"v=spf1 include:_spf.google.com -all":   domains.StatusError,
		"v=spf1 +include:_spf.mail.test ~all":   domains.StatusOK,
		"v=spf1 include:mail.test a:other -all": domains.StatusOK,
	} {
		if r := check(spf); r.Status != want {
			t.Errorf("%s: %s (%s), want %s", spf, r.Status, r.Problem, want)
		}
	}
	if r := check("v=spf1 include:_spf.google.com -all"); r.Value != "v=spf1 include:_spf.google.com include:_spf.mail.test -all" {
		t.Errorf("fix = %q", r.Value)
	}

	// The owner gets a sending pool: only the include covers it.
	ann, err := s.env.App.Store.UserByEmail(ctx, "ann@uplance.test")
	if err != nil {
		t.Fatal(err)
	}
	bulk := "bulk"
	if err := s.env.App.Store.SetUserSendPool(ctx, ann.ID, &bulk); err != nil {
		t.Fatal(err)
	}
	for spf, value := range map[string]string{
		"v=spf1 a:mail.test -all":      "v=spf1 include:_spf.mail.test -all",
		"v=spf1 mx a:mail.test ~all":   "v=spf1 include:_spf.mail.test ~all",
		"v=spf1 mx ip4:192.0.2.1 ~all": "v=spf1 include:_spf.mail.test ip4:192.0.2.1 ~all",
	} {
		r := check(spf)
		if r.Status != domains.StatusWarn || !strings.Contains(r.Problem, "bulk") || r.Value != value {
			t.Errorf("%s with a pool: %s %q %q", spf, r.Status, r.Value, r.Problem)
		}
	}
	if r := check("v=spf1 include:_spf.mail.test -all"); r.Status != domains.StatusOK {
		t.Errorf("include with a pool: %s %s", r.Status, r.Problem)
	}
}
