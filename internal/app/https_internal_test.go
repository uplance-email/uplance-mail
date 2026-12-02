package app

import (
	"strings"
	"testing"

	"uplancemail/internal/config"
)

func TestCheckHTTPS(t *testing.T) {
	cfg := func(env map[string]string, edit func(c *config.Config)) *config.Config {
		c := config.ForTest(t.TempDir(), env)
		if edit != nil {
			edit(c)
		}
		return c
	}
	https := func(v string) map[string]string { return map[string]string{EnvHTTPSAddr: v} }

	// Unset or "off": proxy mode, nothing to check (the Docker setup).
	for _, v := range []string{"", "off", "  "} {
		if addr, err := checkHTTPS(cfg(https(v), nil)); addr != "" || err != nil {
			t.Errorf("%q: %q %v", v, addr, err)
		}
	}
	if addr, err := checkHTTPS(cfg(https(" :443 "), nil)); addr != ":443" || err != nil {
		t.Errorf(":443: %q %v", addr, err)
	}
	for _, tc := range []struct {
		name string
		env  map[string]string
		edit func(c *config.Config)
		want string
	}{
		{"no port", https("443"), nil, "host:port"},
		{"same as http", https(":8443"), func(c *config.Config) { c.HTTPAddr = ":8443" }, "must differ"},
		{"prod with http public url", https(":443"), func(c *config.Config) {
			c.Env, c.PublicURL = config.EnvProd, "http://mail.uplance.cloud"
		}, "https://"},
	} {
		if _, err := checkHTTPS(cfg(tc.env, tc.edit)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want an error about %q", tc.name, err, tc.want)
		}
	}
	// Valid prod setup; no trusted proxies needed. Port 0 (tests) on both is fine.
	ok := cfg(https(":443"), func(c *config.Config) {
		c.Env, c.PublicURL, c.HTTPAddr, c.TrustedProxies = config.EnvProd, "https://mail.uplance.cloud", ":80", nil
	})
	if _, err := checkHTTPS(ok); err != nil {
		t.Errorf("valid prod: %v", err)
	}
	if _, err := checkHTTPS(cfg(https("127.0.0.1:0"), nil)); err != nil {
		t.Errorf("both on port 0: %v", err)
	}
}

func TestRedirectHost(t *testing.T) {
	for in, want := range map[string]string{
		"mail.uplance.cloud":       "mail.uplance.cloud",
		"Mail.Uplance.Cloud.:80":   "mail.uplance.cloud",
		"mta-sts.casacloner.com":   "mta-sts.casacloner.com",
		"203.0.113.7":              "fallback.example",
		"203.0.113.7:80":           "fallback.example",
		"[2001:db8::1]:80":         "fallback.example",
		"":                         "fallback.example",
		"evil.example/@x":          "fallback.example",
		"a b":                      "fallback.example",
		strings.Repeat("a", 254):   "fallback.example",
		"localhost:8025":           "localhost",
		"xn--mnchen-3ya.example:8": "xn--mnchen-3ya.example",
	} {
		if got := redirectHost(in, "fallback.example"); got != want {
			t.Errorf("redirectHost(%q) = %q, want %q", in, got, want)
		}
	}
}
