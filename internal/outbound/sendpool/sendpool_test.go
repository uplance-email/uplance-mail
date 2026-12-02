package sendpool

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	pools, err := Parse("bulk=203.0.113.57/out1.mail.example.com;203.0.113.58/OUT2.mail.example.com. news=192.0.2.9/news.example.net")
	if err != nil {
		t.Fatal(err)
	}
	if len(pools) != 2 || pools[0].Name != "bulk" || len(pools[0].IPs) != 2 || pools[1].Name != "news" {
		t.Fatalf("pools = %+v", pools)
	}
	if ip := pools[0].IPs[1]; ip.Addr.String() != "203.0.113.58" || ip.Host != "out2.mail.example.com" {
		t.Fatalf("second address = %+v", ip)
	}
	p, ok := Find(pools, "bulk")
	if !ok {
		t.Fatal("bulk not found")
	}
	if ip, ok := p.Host("out1.mail.example.com"); !ok || ip.Addr.String() != "203.0.113.57" {
		t.Fatalf("Host = %+v %v", ip, ok)
	}
	if _, ok := Find(pools, "nope"); ok {
		t.Fatal("found a pool that does not exist")
	}
	// The other separators.
	if pools, err := Parse("a=192.0.2.1/a.example.net,192.0.2.2/b.example.net|b=192.0.2.3/c.example.net"); err != nil || len(pools) != 2 || len(pools[0].IPs) != 2 {
		t.Fatalf("separators: %+v %v", pools, err)
	}
	if pools, err := Parse("  "); err != nil || len(pools) != 0 {
		t.Fatalf("empty: %+v %v", pools, err)
	}
}

func TestParseRefuses(t *testing.T) {
	for spec, want := range map[string]string{
		"bulk=2001:db8::1/out.example.net":                          "IPv4",
		"bulk=0.0.0.0/out.example.net":                              "IPv4",
		"bulk=192.0.2.1":                                            "ip/ehlo-host",
		"bulk=192.0.2.1/not_a_host":                                 "host name",
		"Bulk Pool=192.0.2.1/out.example.net":                       "come",
		"192.0.2.1/out.example.net":                                 "before any pool",
		"bulk=192.0.2.1/a.example.net;192.0.2.1/b.example.net":      "twice",
		"bulk=192.0.2.1/a.example.net;192.0.2.2/a.example.net":      "twice",
		"bulk=192.0.2.1/a.example.net bulk=192.0.2.2/b.example.net": "twice",
		"bulk=": "ip/ehlo-host",
	} {
		_, err := Parse(spec)
		if err == nil {
			t.Errorf("%q: no error", spec)
			continue
		}
		if want != "come" && !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v (want %q)", spec, err, want)
		}
	}
}

func TestSPFInclude(t *testing.T) {
	env := map[string]string{}
	get := func(k string) string { return env[k] }
	for host, want := range map[string]string{
		"mail.uplance.cloud": "_spf.uplance.cloud", "mail.test": "_spf.mail.test", "a.b.example.co.uk.": "_spf.b.example.co.uk", "": "",
	} {
		if got := SPFInclude(get, host); got != want {
			t.Errorf("SPFInclude(%q) = %q, want %q", host, got, want)
		}
	}
	env[SPFIncludeEnv] = "_SPF.Example.NET."
	if got := SPFInclude(get, "mail.uplance.cloud"); got != "_spf.example.net" {
		t.Fatalf("configured include = %q", got)
	}
}

func TestNames(t *testing.T) {
	env := map[string]string{Env: "bulk=192.0.2.1/a.example.net news=192.0.2.2/b.example.net"}
	if got := strings.Join(Names(func(k string) string { return env[k] }), ","); got != "bulk,news" {
		t.Fatalf("Names = %q", got)
	}
	env[Env] = "broken"
	if got := Names(func(k string) string { return env[k] }); len(got) != 0 {
		t.Fatalf("Names of a broken spec = %v", got)
	}
}
