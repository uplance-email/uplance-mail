package backup

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"
)

// Environment variables (all read through config.Getenv).
const (
	EnvEndpoint    = "UPLANCEMAIL_BACKUP_S3_ENDPOINT"
	EnvBucket      = "UPLANCEMAIL_BACKUP_S3_BUCKET"
	EnvAccessKey   = "UPLANCEMAIL_BACKUP_S3_ACCESS_KEY"
	EnvSecretKey   = "UPLANCEMAIL_BACKUP_S3_SECRET_KEY"
	EnvRegion      = "UPLANCEMAIL_BACKUP_S3_REGION"
	EnvPathStyle   = "UPLANCEMAIL_BACKUP_S3_PATH_STYLE"
	EnvPrefix      = "UPLANCEMAIL_BACKUP_S3_PREFIX"
	EnvRecipients  = "UPLANCEMAIL_BACKUP_AGE_RECIPIENTS"
	EnvPassphrase  = "UPLANCEMAIL_BACKUP_PASSPHRASE"
	EnvSchedule    = "UPLANCEMAIL_BACKUP_SCHEDULE"
	EnvKeepDaily   = "UPLANCEMAIL_BACKUP_KEEP_DAILY"
	EnvKeepWeekly  = "UPLANCEMAIL_BACKUP_KEEP_WEEKLY"
	EnvKeepMonthly = "UPLANCEMAIL_BACKUP_KEEP_MONTHLY"
)

// ErrNotConfigured is returned by every operation that needs the bucket or
// the encryption key while the configuration is incomplete.
var ErrNotConfigured = errors.New("backup: not configured")

// Config is the backup configuration from the environment.
type Config struct {
	Endpoint  string // host[:port], scheme stripped
	Secure    bool   // https (default; "http://" endpoints turn it off)
	Bucket    string
	AccessKey string
	SecretKey string
	Region    string
	PathStyle bool
	Prefix    string

	Recipients    []age.Recipient
	RecipientKeys []string // the public keys as configured (safe to show)
	Passphrase    string

	ScheduleOff          bool
	ScheduleHour, Minute int

	Keep Keep

	Missing  []string // env vars that must still be set
	Problems []string // set but unusable values
}

// Keep is the retention policy: how many daily, weekly (ISO week) and
// monthly archives to keep. All zero keeps everything.
type Keep struct {
	Daily, Weekly, Monthly int
}

// LoadConfig reads the configuration. It never fails: what is missing or
// invalid is listed in Missing / Problems and Ready reports false.
func LoadConfig(getenv func(string) string) Config {
	env := func(k string) string { return strings.TrimSpace(getenv(k)) }
	c := Config{Secure: true, PathStyle: true, Prefix: "uplance-mail/", ScheduleHour: 3, Minute: 30,
		Keep: Keep{Daily: 7, Weekly: 4, Monthly: 6}}

	if ep := env(EnvEndpoint); ep != "" {
		if strings.Contains(ep, "://") {
			u, err := url.Parse(ep)
			if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || strings.Trim(u.Path, "/") != "" {
				c.Problems = append(c.Problems, EnvEndpoint+" must be https://host[:port] (no path)")
			} else if u.Scheme == "http" && !loopback(u.Hostname()) {
				// The bucket keys (and the archives) would cross the network in clear.
				c.Problems = append(c.Problems, EnvEndpoint+": http:// is only allowed for localhost; use https://")
			} else {
				c.Endpoint, c.Secure = u.Host, u.Scheme == "https"
			}
		} else {
			c.Endpoint = strings.TrimSuffix(ep, "/")
		}
	}
	c.Bucket = env(EnvBucket)
	c.AccessKey = env(EnvAccessKey)
	c.SecretKey = env(EnvSecretKey)
	c.Region = env(EnvRegion)
	if v := env(EnvPathStyle); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			c.Problems = append(c.Problems, EnvPathStyle+" must be true or false")
		} else {
			c.PathStyle = b
		}
	}
	if v, ok := lookup(getenv, EnvPrefix); ok {
		c.Prefix = strings.TrimLeft(v, "/")
		if c.Prefix != "" && !strings.HasSuffix(c.Prefix, "/") {
			c.Prefix += "/"
		}
	}

	if v := env(EnvRecipients); v != "" {
		pq, classic := 0, 0
		for _, k := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
			r, err := parseRecipient(k)
			if err != nil {
				c.Problems = append(c.Problems, fmt.Sprintf("%s: %q is not an age public key (age1pq1... or age1...)", EnvRecipients, short(k)))
				continue
			}
			if _, ok := r.(*age.HybridRecipient); ok {
				pq++
			} else {
				classic++
			}
			c.Recipients = append(c.Recipients, r)
			c.RecipientKeys = append(c.RecipientKeys, k)
		}
		// age refuses to encrypt to both kinds at once: a file readable with a
		// classic key would stay open to a future quantum computer. Say so
		// here instead of failing at the first backup.
		if pq > 0 && classic > 0 {
			c.Problems = append(c.Problems, EnvRecipients+": post-quantum (age1pq1...) and classic (age1...) keys can't be mixed; list only age1pq1 keys")
		}
	}
	c.Passphrase = getenv(EnvPassphrase)
	if len(c.Recipients) == 0 && c.Passphrase != "" {
		if len(c.Passphrase) < 16 {
			c.Problems = append(c.Problems, EnvPassphrase+" must be at least 16 characters")
		} else if r, err := age.NewScryptRecipient(c.Passphrase); err == nil {
			c.Recipients = []age.Recipient{r}
		}
	}

	switch v := strings.ToLower(env(EnvSchedule)); v {
	case "":
	case "off":
		c.ScheduleOff = true
	default:
		t, err := time.Parse("15:04", v)
		if err != nil {
			c.Problems = append(c.Problems, EnvSchedule+` must be HH:MM (server time) or "off"`)
			c.ScheduleOff = true
		} else {
			c.ScheduleHour, c.Minute = t.Hour(), t.Minute()
		}
	}
	for _, k := range []struct {
		name string
		dst  *int
	}{{EnvKeepDaily, &c.Keep.Daily}, {EnvKeepWeekly, &c.Keep.Weekly}, {EnvKeepMonthly, &c.Keep.Monthly}} {
		if v := env(k.name); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				c.Problems = append(c.Problems, k.name+" must be a number >= 0")
				continue
			}
			*k.dst = n
		}
	}

	for _, req := range []struct{ name, val string }{
		{EnvEndpoint, c.Endpoint}, {EnvBucket, c.Bucket}, {EnvAccessKey, c.AccessKey}, {EnvSecretKey, c.SecretKey},
	} {
		if req.val == "" && !(req.name == EnvEndpoint && env(EnvEndpoint) != "") {
			c.Missing = append(c.Missing, req.name)
		}
	}
	if env(EnvRecipients) == "" && c.Passphrase == "" {
		c.Missing = append(c.Missing, EnvRecipients+" or "+EnvPassphrase)
	}
	return c
}

// loopback reports whether host is localhost or a loopback address.
func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func lookup(getenv func(string) string, k string) (string, bool) {
	v := strings.TrimSpace(getenv(k))
	return v, v != ""
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12] + "…"
	}
	return s
}

// Ready reports whether backups can run: bucket, credentials and encryption
// are all configured. Nothing is ever uploaded unencrypted.
func (c Config) Ready() bool {
	return len(c.Missing) == 0 && len(c.Problems) == 0 && len(c.Recipients) > 0
}

// Encryption names the encryption in use: "age" (public keys),
// "passphrase" (age scrypt) or "".
func (c Config) Encryption() string {
	switch {
	case len(c.RecipientKeys) > 0:
		return "age"
	case len(c.Recipients) > 0:
		return "passphrase"
	}
	return ""
}

// Schedule is the daily time as HH:MM, or "off".
func (c Config) Schedule() string {
	if c.ScheduleOff {
		return "off"
	}
	return fmt.Sprintf("%02d:%02d", c.ScheduleHour, c.Minute)
}

// NextRun is the next scheduled time after now (zero when off).
func (c Config) NextRun(now time.Time) time.Time {
	if c.ScheduleOff {
		return time.Time{}
	}
	t := time.Date(now.Year(), now.Month(), now.Day(), c.ScheduleHour, c.Minute, 0, 0, now.Location())
	if !t.After(now) {
		t = t.AddDate(0, 0, 1)
	}
	return t
}

// parseRecipient reads one age public key: a hybrid post-quantum key
// (ML-KEM-768 + X25519, "age1pq1...", age v1.3+) or a classic X25519 key
// ("age1..."). New setups should use hybrid keys (age-keygen -pq).
func parseRecipient(k string) (age.Recipient, error) {
	if strings.HasPrefix(k, "age1pq1") {
		return age.ParseHybridRecipient(k)
	}
	return age.ParseX25519Recipient(k)
}
