package config

import (
	"io"
	"net/netip"
	"path/filepath"
	"testing"
)

// An unset environment must not quietly serve with the dev conveniences
// (self-signed TLS, IMAP login without TLS, no captcha): the admin commands
// keep the dev defaults, but RequireExplicitEnv refuses until it is chosen.
func TestEnvMustBeExplicitToServe(t *testing.T) {
	data := t.TempDir()
	for _, tc := range []struct {
		name     string
		args     []string
		env      string
		explicit bool
		want     string
	}{
		{"unset", nil, "", false, EnvDev},
		{"variable dev", nil, "dev", true, EnvDev},
		{"variable prod", nil, "prod", true, EnvProd},
		{"flag", []string{"-env", "dev"}, "", true, EnvDev},
		{"flag with =", []string{"-env=prod"}, "", true, EnvProd},
	} {
		vars := map[string]string{"UPLANCEMAIL_DATA_DIR": data, "UPLANCEMAIL_ENV": tc.env, "UPLANCEMAIL_HOSTNAME": "mail.example.com"}
		c, _, err := Load("serve", tc.args, func(k string) string { return vars[k] }, io.Discard)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if c.Env != tc.want || c.EnvExplicit != tc.explicit {
			t.Errorf("%s: env %q explicit %v, want %q %v", tc.name, c.Env, c.EnvExplicit, tc.want, tc.explicit)
		}
		if err := c.RequireExplicitEnv(); (err == nil) != tc.explicit {
			t.Errorf("%s: RequireExplicitEnv = %v", tc.name, err)
		}
	}
}

func TestTrustedProxies(t *testing.T) {
	trusted := func(c *Config, ip string) bool {
		a := netip.MustParseAddr(ip)
		for _, p := range c.TrustedProxies {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	for _, env := range []string{EnvDev, EnvProd} {
		c := Defaults(env)
		if !trusted(c, "127.0.0.1") || !trusted(c, "::1") {
			t.Errorf("%s: loopback not trusted", env)
		}
		for _, ip := range []string{"10.0.0.5", "172.18.0.2", "192.168.1.1", "fd00::1"} {
			if trusted(c, ip) {
				t.Errorf("%s: %s trusted by default", env, ip)
			}
		}
	}
	env := map[string]string{"UPLANCEMAIL_TRUSTED_PROXIES": "172.18.0.2", "UPLANCEMAIL_HOSTNAME": "mail.example.org"}
	c, _, err := Load("serve", []string{"-env", "prod"}, func(k string) string { return env[k] }, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !trusted(c, "172.18.0.2") || trusted(c, "172.18.0.3") || trusted(c, "127.0.0.1") {
		t.Fatalf("configured proxies = %v", c.TrustedProxies)
	}
}

func TestForTestSpoolUnderDataDir(t *testing.T) {
	dir := t.TempDir()
	c := ForTest(dir, nil)
	if want := filepath.Join(dir, "spool"); c.SpoolDir != want {
		t.Fatalf("SpoolDir = %q, want %q", c.SpoolDir, want)
	}
	if c.SpoolDir == Defaults(EnvDev).SpoolDir {
		t.Fatal("test config uses the shared default spool dir")
	}
}
