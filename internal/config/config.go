// Package config loads runtime configuration from flags and environment.
//
// Precedence: command-line flag > UPLANCEMAIL_* environment variable > default.
// Defaults depend on the environment: "dev" uses unprivileged ports and a
// self-signed certificate, "prod" the standard mail ports.
//
// Feature packages read their own settings with Config.Getenv using the
// naming scheme UPLANCEMAIL_<MODULE>_<NAME> (e.g. UPLANCEMAIL_OUTBOUND_WORKERS);
// they do not add fields here.
package config

import (
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	EnvDev  = "dev"
	EnvProd = "prod"
)

// Config is read-only after Load.
type Config struct {
	Env string // "dev" or "prod"
	// EnvExplicit is false when neither UPLANCEMAIL_ENV nor -env was given:
	// the admin commands then use the dev defaults, but RequireExplicitEnv
	// refuses, so a bare binary never serves with the dev conveniences.
	EnvExplicit bool
	DataDir     string // SQLite database + blobs
	// SpoolDir stages incoming plaintext mail outside the data volume; keep
	// it on RAM (docs/E2EE.md). Default: <os temp dir>/uplancemail-spool.
	SpoolDir string

	Hostname  string // public FQDN of this server (SMTP banner, HELO, Message-IDs)
	PublicURL string // external base URL of the web UI, e.g. https://uplance.email

	// WebRedirectFrom lists former web hosts, comma-separated (e.g.
	// "mail.uplance.cloud,mail.casacloner.com" after the move to
	// uplance.email): browser page loads on them are sent permanently to
	// PublicURL with the same path and query, while everything a program
	// calls there (/api, DAV, /.well-known, autoconfig) keeps working.
	// "" = no redirect. Read it with WebRedirectHosts; the first host is the
	// one customers' CNAMEs point at (mailsec.WebHost).
	WebRedirectFrom string

	// Listen addresses; "" or "off" disables a listener.
	HTTPAddr        string // web UI + API (plain HTTP; TLS terminates at the reverse proxy)
	SMTPAddr        string // inbound MX (STARTTLS)
	SubmissionAddr  string // 587, STARTTLS + AUTH   (internal/outbound)
	SubmissionsAddr string // 465, implicit TLS      (internal/outbound)
	IMAPAddr        string // 143, STARTTLS          (internal/imap)
	IMAPSAddr       string // 993, implicit TLS      (internal/imap)

	TLSMode     string // "selfsigned", "files", or a mode registered by a module (e.g. "acme")
	TLSCertFile string
	TLSKeyFile  string

	LogLevel  string // debug, info, warn, error
	LogFormat string // text, json

	MaxMessageBytes int64 // SMTP SIZE and append limit

	WebDir         string         // serve the SPA from this directory instead of the embedded build
	TrustedProxies []netip.Prefix // peers whose X-Forwarded-For is believed (default loopback; $UPLANCEMAIL_TRUSTED_PROXIES)
	CookieSecure   bool           // set the Secure attribute on cookies
	SessionTTL     time.Duration

	getenv func(string) string
}

// Getenv returns an environment variable as seen at Load time.
func (c *Config) Getenv(key string) string {
	if c.getenv == nil {
		return os.Getenv(key)
	}
	return c.getenv(key)
}

// EnvOffline is the variable behind Offline.
const EnvOffline = "UPLANCEMAIL_OFFLINE"

// Offline reports whether the process must not talk to the outside world:
// no DNS lookups, no outbound SMTP, no ACME. It is set by the test harness
// (internal/apptest) and can be set in dev with UPLANCEMAIL_OFFLINE=1.
// Modules that depend on the network must degrade to a neutral result
// (e.g. SPF "none") or queue without sending when it is true.
func (c *Config) Offline() bool { return c.Getenv(EnvOffline) == "1" }

// ForTest returns a dev configuration for tests: data under dataDir, every
// listener on a random loopback port (read the real ones with app.App.Addr),
// quiet logs, Offline() true, and env as the only environment (it overrides
// the defaults UPLANCEMAIL_OFFLINE=1; no process environment leaks in).
// The spool lives under dataDir: the shared default in the OS temp dir
// would let one test's start-up sweep of stale spool files (smtpin) delete
// what a test running in parallel, or a dev server, is still writing.
func ForTest(dataDir string, env map[string]string) *Config {
	c := Defaults(EnvDev)
	c.DataDir = dataDir
	c.SpoolDir = filepath.Join(dataDir, "spool")
	c.Hostname = "mail.test"
	c.LogLevel = "error"
	const any = "127.0.0.1:0"
	c.HTTPAddr, c.SMTPAddr, c.SubmissionAddr, c.SubmissionsAddr, c.IMAPAddr, c.IMAPSAddr = any, any, any, any, any, any
	c.PublicURL = ""
	c.getenv = func(k string) string {
		if v, ok := env[k]; ok {
			return v
		}
		if k == EnvOffline {
			return "1"
		}
		return ""
	}
	return c
}

// PublicHost is the lowercase host name (no port) of a public URL, "" if
// it has none.
func PublicHost(publicURL string) string {
	u, err := url.Parse(publicURL)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
}

// WebRedirectHosts returns the former web hosts of WebRedirectFrom in their
// configured order, lowercase, without duplicates; nil if none.
func (c *Config) WebRedirectHosts() []string {
	var out []string
	for _, h := range strings.Split(c.WebRedirectFrom, ",") {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h != "" && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out
}

// PublicURLHost is PublicHost of the configured public URL.
func (c *Config) PublicURLHost() string { return PublicHost(c.PublicURL) }

// WebURL is the absolute URL of a page of the web app (path starts with
// "/"): under the public URL, else https:// and the hostname.
func (c *Config) WebURL(path string) string {
	base := strings.TrimRight(c.PublicURL, "/")
	if base == "" {
		base = "https://" + c.Hostname
	}
	return base + path
}

// FirstWebRedirectHost is the first of WebRedirectHosts, "" if none.
func (c *Config) FirstWebRedirectHost() string {
	if hosts := c.WebRedirectHosts(); len(hosts) > 0 {
		return hosts[0]
	}
	return ""
}

// validHostname reports whether h is a bare DNS host name (letters, digits,
// hyphens, dot-separated labels of at most 63 characters).
func validHostname(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

// IsDev reports whether development conveniences are on.
func (c *Config) IsDev() bool { return c.Env != EnvProd }

// RequireExplicitEnv fails unless the environment was chosen explicitly. The
// server calls it before it listens: dev means a self-signed certificate,
// IMAP LOGIN without TLS, no captcha and no Secure cookies, which must never
// be what an unconfigured production binary falls back to.
func (c *Config) RequireExplicitEnv() error {
	if c.EnvExplicit {
		return nil
	}
	return fmt.Errorf("config: UPLANCEMAIL_ENV is not set: use prod for a server, or dev for local development " +
		"(self-signed TLS, IMAP login without TLS, no captcha)")
}

// Enabled reports whether a listen address is configured.
func Enabled(addr string) bool { return addr != "" && addr != "off" }

// Defaults returns the default configuration for an environment.
func Defaults(env string) *Config {
	c := &Config{
		Env:             env,
		DataDir:         "data",
		SpoolDir:        filepath.Join(os.TempDir(), "uplancemail-spool"),
		Hostname:        "localhost",
		TLSMode:         "selfsigned",
		LogLevel:        "info",
		LogFormat:       "text",
		MaxMessageBytes: 50 << 20,
		SessionTTL:      30 * 24 * time.Hour,
		// Loopback only. Trusting every private range would let any container
		// or host on those networks forge X-Forwarded-For (and with it login
		// rate limits and audit IPs). Behind Traefik on a Docker network set
		// UPLANCEMAIL_TRUSTED_PROXIES to Traefik's exact address or the
		// network's subnet, e.g. "172.18.0.2" or "172.18.0.0/16".
		TrustedProxies: mustPrefixes("127.0.0.0/8", "::1/128"),
	}
	if env == EnvProd {
		c.HTTPAddr, c.SMTPAddr = ":8080", ":25"
		c.SubmissionAddr, c.SubmissionsAddr = ":587", ":465"
		c.IMAPAddr, c.IMAPSAddr = ":143", ":993"
		c.LogFormat = "json"
		c.CookieSecure = true
	} else {
		c.HTTPAddr, c.SMTPAddr = "127.0.0.1:8025", "127.0.0.1:2525"
		c.SubmissionAddr, c.SubmissionsAddr = "127.0.0.1:2587", "127.0.0.1:2465"
		c.IMAPAddr, c.IMAPSAddr = "127.0.0.1:2143", "127.0.0.1:2993"
		c.PublicURL = "http://localhost:8025"
	}
	return c
}

func mustPrefixes(list ...string) []netip.Prefix {
	out, err := parsePrefixes(strings.Join(list, ","))
	if err != nil {
		panic(err)
	}
	return out
}

func parsePrefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if !strings.Contains(part, "/") {
			addr, err := netip.ParseAddr(part)
			if err != nil {
				return nil, fmt.Errorf("trusted proxy %q: %w", part, err)
			}
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("trusted proxy %q: %w", part, err)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// Load builds the configuration for a command. args are the arguments after
// the subcommand; getenv is normally os.Getenv. Unparsed positional
// arguments are returned for the command to interpret.
func Load(name string, args []string, getenv func(string) string, errOut io.Writer) (*Config, []string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(errOut)
	c, err := Bind(fs, args, getenv)
	if err != nil {
		return nil, nil, err
	}
	if err := fs.Parse(args); err != nil {
		return nil, nil, err
	}
	if err := c.Finish(); err != nil {
		return nil, nil, err
	}
	return c, fs.Args(), nil
}

// Bind registers the configuration flags on fs so that a command can add its
// own flags before parsing. Call Finish after fs.Parse.
func Bind(fs *flag.FlagSet, args []string, getenv func(string) string) (*Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	// The environment decides the defaults, so it is resolved first.
	env := getenv("UPLANCEMAIL_ENV")
	for i, a := range args {
		a = strings.TrimLeft(a, "-")
		if v, ok := strings.CutPrefix(a, "env="); ok {
			env = v
		} else if a == "env" && i+1 < len(args) {
			env = args[i+1]
		}
	}
	explicit := env != ""
	if !explicit {
		env = EnvDev
	}
	if env != EnvDev && env != EnvProd {
		return nil, fmt.Errorf("config: env must be %q or %q, got %q", EnvDev, EnvProd, env)
	}
	c := Defaults(env)
	c.EnvExplicit = explicit
	c.getenv = getenv

	str := func(p *string, flagName, envName, usage string) {
		if v := getenv(envName); v != "" {
			*p = v
		}
		fs.StringVar(p, flagName, *p, usage+" [$"+envName+"]")
	}
	var envFlag string
	fs.StringVar(&envFlag, "env", env, "environment: dev or prod [$UPLANCEMAIL_ENV]")
	str(&c.DataDir, "data-dir", "UPLANCEMAIL_DATA_DIR", "data directory")
	str(&c.SpoolDir, "spool-dir", "UPLANCEMAIL_SPOOL_DIR", "staging directory for incoming plaintext (keep it on RAM)")
	str(&c.Hostname, "hostname", "UPLANCEMAIL_HOSTNAME", "public FQDN of this mail server")
	str(&c.PublicURL, "public-url", "UPLANCEMAIL_PUBLIC_URL", "external base URL of the web UI")
	str(&c.WebRedirectFrom, "web-redirect-from", "UPLANCEMAIL_WEB_REDIRECT_FROM", "former web hosts (comma-separated) whose page loads are redirected to the public URL")
	str(&c.HTTPAddr, "http-addr", "UPLANCEMAIL_HTTP_ADDR", "HTTP listen address")
	str(&c.SMTPAddr, "smtp-addr", "UPLANCEMAIL_SMTP_ADDR", "inbound SMTP listen address")
	str(&c.SubmissionAddr, "submission-addr", "UPLANCEMAIL_SUBMISSION_ADDR", "submission (STARTTLS) listen address")
	str(&c.SubmissionsAddr, "submissions-addr", "UPLANCEMAIL_SUBMISSIONS_ADDR", "submission (implicit TLS) listen address")
	str(&c.IMAPAddr, "imap-addr", "UPLANCEMAIL_IMAP_ADDR", "IMAP (STARTTLS) listen address")
	str(&c.IMAPSAddr, "imaps-addr", "UPLANCEMAIL_IMAPS_ADDR", "IMAP (implicit TLS) listen address")
	str(&c.TLSMode, "tls-mode", "UPLANCEMAIL_TLS_MODE", "TLS certificate source: selfsigned, files, ...")
	str(&c.TLSCertFile, "tls-cert", "UPLANCEMAIL_TLS_CERT", "certificate chain file (tls-mode=files)")
	str(&c.TLSKeyFile, "tls-key", "UPLANCEMAIL_TLS_KEY", "private key file (tls-mode=files)")
	str(&c.LogLevel, "log-level", "UPLANCEMAIL_LOG_LEVEL", "debug, info, warn or error")
	str(&c.LogFormat, "log-format", "UPLANCEMAIL_LOG_FORMAT", "text or json")
	str(&c.WebDir, "web-dir", "UPLANCEMAIL_WEB_DIR", "serve the web UI from this directory instead of the embedded build")

	var parseErr error
	num := func(p *int64, flagName, envName, usage string) {
		if v := getenv(envName); v != "" {
			if _, err := fmt.Sscan(v, p); err != nil && parseErr == nil {
				parseErr = fmt.Errorf("config: %s=%q: %w", envName, v, err)
			}
		}
		fs.Int64Var(p, flagName, *p, usage+" [$"+envName+"]")
	}
	num(&c.MaxMessageBytes, "max-message-bytes", "UPLANCEMAIL_MAX_MESSAGE_BYTES", "largest accepted message")

	if v := getenv("UPLANCEMAIL_COOKIE_SECURE"); v != "" {
		c.CookieSecure = v == "1" || strings.EqualFold(v, "true")
	}
	fs.BoolVar(&c.CookieSecure, "cookie-secure", c.CookieSecure, "mark cookies Secure [$UPLANCEMAIL_COOKIE_SECURE]")
	if v := getenv("UPLANCEMAIL_TRUSTED_PROXIES"); v != "" {
		p, err := parsePrefixes(v)
		if err != nil && parseErr == nil {
			parseErr = fmt.Errorf("config: UPLANCEMAIL_TRUSTED_PROXIES: %w", err)
		}
		c.TrustedProxies = p
	}
	fs.Func("trusted-proxies", "comma-separated CIDRs whose X-Forwarded-For is trusted [$UPLANCEMAIL_TRUSTED_PROXIES]", func(v string) error {
		p, err := parsePrefixes(v)
		c.TrustedProxies = p
		return err
	})
	return c, parseErr
}

// Finish validates the configuration after flags were parsed.
func (c *Config) Finish() error {
	c.Hostname = strings.ToLower(strings.TrimSuffix(c.Hostname, "."))
	c.PublicURL = strings.TrimSuffix(c.PublicURL, "/")
	if strings.TrimSpace(c.WebRedirectFrom) != "" {
		for _, h := range strings.Split(c.WebRedirectFrom, ",") {
			if h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), ".")); !validHostname(h) {
				return fmt.Errorf("config: web-redirect-from must be bare host names separated by commas, got %q", c.WebRedirectFrom)
			}
			// A former web host is a public DNS name: never an address,
			// localhost or a single label, and never the payment origin.
			switch {
			case net.ParseIP(h) != nil:
				return fmt.Errorf("config: web-redirect-from %q is an IP address, not a host name", h)
			case h == "localhost" || !strings.Contains(h, "."):
				return fmt.Errorf("config: web-redirect-from %q is not a public host name", h)
			case h == strings.ToLower(strings.TrimSuffix(strings.TrimSpace(c.Getenv("UPLANCEMAIL_PAY_HOST")), ".")):
				return fmt.Errorf("config: web-redirect-from %q is the payment host (UPLANCEMAIL_PAY_HOST)", h)
			case h == strings.ToLower(strings.TrimSuffix(strings.TrimSpace(c.Getenv("UPLANCEMAIL_CAPTCHA_HOST")), ".")):
				return fmt.Errorf("config: web-redirect-from %q is the captcha host (UPLANCEMAIL_CAPTCHA_HOST)", h)
			}
		}
		hosts := c.WebRedirectHosts()
		c.WebRedirectFrom = strings.Join(hosts, ",")
		if c.PublicURL == "" || PublicHost(c.PublicURL) == "" {
			return fmt.Errorf("config: web-redirect-from needs a public URL to redirect to")
		}
		if slices.Contains(hosts, PublicHost(c.PublicURL)) {
			return fmt.Errorf("config: web-redirect-from lists the public URL's own host %q", PublicHost(c.PublicURL))
		}
	} else {
		c.WebRedirectFrom = ""
	}
	if c.DataDir == "" {
		return fmt.Errorf("config: data-dir is required")
	}
	if c.Hostname == "" {
		return fmt.Errorf("config: hostname is required")
	}
	if c.Env == EnvProd && c.Hostname == "localhost" {
		return fmt.Errorf("config: set UPLANCEMAIL_HOSTNAME to the server's public name in prod")
	}
	if c.MaxMessageBytes <= 0 {
		return fmt.Errorf("config: max-message-bytes must be positive")
	}
	switch c.LogFormat {
	case "text", "json":
	default:
		return fmt.Errorf("config: log-format must be text or json")
	}
	if c.TLSMode == "files" && (c.TLSCertFile == "" || c.TLSKeyFile == "") {
		return fmt.Errorf("config: tls-mode=files needs tls-cert and tls-key")
	}
	return nil
}
