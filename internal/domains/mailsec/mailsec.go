// Package mailsec holds the transport security settings the domains feature
// publishes and other packages act on, without registering a module (so
// internal/outbound and internal/diagnostics can use it without linking the
// domains module): the MTA-STS policy served for every hosted domain, the
// TLS-RPT destination suggested to domain owners, the DKIM rotation timing,
// and the extra (Ed25519) DKIM keys outbound signs with. The tables it reads
// (domains_dkim_keys) belong to internal/domains.
//
// Admins change the settings in the UI (setting SettingKey, PUT
// /api/domains/security); a field left at its zero value falls back to the
// environment (UPLANCEMAIL_DOMAINS_*), then to the built-in default.
package mailsec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/config"
	"uplancemail/internal/store"
)

// SettingKey holds Settings as JSON.
const SettingKey = "domains.security"

// ReportMailboxesSetting is dmarcreports.SettingMailboxes (a JSON array of
// local addresses that receive DMARC and TLS-RPT reports). Read here
// directly so this package does not link the dmarcreports module; a test in
// internal/domains keeps the two in sync.
const ReportMailboxesSetting = "dmarcreports.mailboxes"

// Settings is what an admin can change.
type Settings struct {
	MTASTSMode     string `json:"mtaStsMode"`     // testing | enforce | none; "" = UPLANCEMAIL_DOMAINS_MTA_STS_MODE, else testing
	DKIMMaxAgeDays int    `json:"dkimMaxAgeDays"` // remind to rotate after; 0 = UPLANCEMAIL_DOMAINS_DKIM_MAX_AGE, else 365
	DKIMGraceDays  int    `json:"dkimGraceDays"`  // keep a replaced key published; 0 = UPLANCEMAIL_DOMAINS_DKIM_GRACE, else 7
}

// Load reads the stored settings (zero values when none).
func Load(ctx context.Context, st *store.Store) Settings {
	var s Settings
	if v, ok, err := st.GetSetting(ctx, SettingKey); err == nil && ok {
		_ = json.Unmarshal([]byte(v), &s)
	}
	return s
}

// ValidMode reports whether m is an MTA-STS policy mode.
func ValidMode(m string) bool { return m == "testing" || m == "enforce" || m == "none" }

// Env reads UPLANCEMAIL_DOMAINS_<k>.
func Env(cfg *config.Config, k string) string {
	return strings.TrimSpace(cfg.Getenv("UPLANCEMAIL_DOMAINS_" + k))
}

// TrimDot lower-cases a host name and drops the trailing dot.
func TrimDot(s string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")) }

func firstNonEmpty(v ...string) string {
	for _, x := range v {
		if x != "" {
			return x
		}
	}
	return ""
}

// MXHost is the MX host domain owners are told to publish
// (UPLANCEMAIL_DOMAINS_MX_HOST, else the server's hostname).
func MXHost(cfg *config.Config) string {
	return TrimDot(firstNonEmpty(Env(cfg, "MX_HOST"), cfg.Hostname))
}

// WebHost is the CNAME target of the mta-sts., autoconfig. and
// autodiscover. hosts (UPLANCEMAIL_DOMAINS_WEB_HOST, else the former web
// host (the first of UPLANCEMAIL_WEB_REDIRECT_FROM), which keeps serving those files, so
// a move of the web app never changes what domain owners must publish;
// else the PublicURL host, else the MX host).
func WebHost(cfg *config.Config) string {
	web := Env(cfg, "WEB_HOST")
	if web == "" {
		web = cfg.FirstWebRedirectHost()
	}
	if web == "" && cfg.PublicURL != "" {
		if u, err := url.Parse(cfg.PublicURL); err == nil && u.Hostname() != "" && u.Hostname() != "localhost" &&
			net.ParseIP(u.Hostname()) == nil {
			web = u.Hostname()
		}
	}
	return TrimDot(firstNonEmpty(web, MXHost(cfg)))
}

// MTASTSPolicy is the policy served at https://mta-sts.<domain>/.well-known/mta-sts.txt
// for every hosted domain (RFC 8461 section 3.2).
type MTASTSPolicy struct {
	Mode   string   `json:"mode"`
	MX     []string `json:"mx"`
	MaxAge int      `json:"maxAge"` // seconds
	// Text is the file as served (CRLF line ends).
	Text string `json:"text"`
	// ID is the id= of the _mta-sts TXT record: a digest of Text, so it
	// changes whenever the policy changes (and senders then refetch it).
	ID string `json:"id"`
	// ModeSource says where Mode comes from: "setting", "env" or "default".
	ModeSource string `json:"modeSource"`
}

// TXT is the value of the _mta-sts.<domain> record for this policy.
func (p MTASTSPolicy) TXT() string { return "v=STSv1; id=" + p.ID }

// Matches reports whether host is allowed by one of the policy's mx
// patterns ("*.example.com" covers exactly one more label).
func (p MTASTSPolicy) Matches(host string) bool {
	for _, pat := range p.MX {
		if MXMatches(pat, host) {
			return true
		}
	}
	return false
}

// MXMatches reports whether host matches the MTA-STS mx pattern.
func MXMatches(pattern, host string) bool {
	pattern, host = TrimDot(pattern), TrimDot(host)
	if rest, ok := strings.CutPrefix(pattern, "*."); ok {
		_, h, ok := strings.Cut(host, ".")
		return ok && h == rest
	}
	return pattern != "" && pattern == host
}

// Default policy lifetimes: one day while testing so a change reaches
// senders soon, a week once enforced (RFC 8461 suggests weeks).
const (
	MaxAgeTesting = 86400
	MaxAgeEnforce = 604800
)

// BuildPolicy renders a policy and its id.
func BuildPolicy(mode string, mx []string, maxAge int) MTASTSPolicy {
	var b strings.Builder
	b.WriteString("version: STSv1\r\nmode: " + mode + "\r\n")
	for _, m := range mx {
		b.WriteString("mx: " + m + "\r\n")
	}
	b.WriteString("max_age: " + strconv.Itoa(maxAge) + "\r\n")
	sum := sha256.Sum256([]byte(b.String()))
	return MTASTSPolicy{Mode: mode, MX: mx, MaxAge: maxAge, Text: b.String(), ID: hex.EncodeToString(sum[:10])}
}

// PolicyFor returns the MTA-STS policy the server currently publishes:
// mode from the admin setting, else UPLANCEMAIL_DOMAINS_MTA_STS_MODE, else
// testing; mx = the MX host plus UPLANCEMAIL_DOMAINS_MTA_STS_MX (extra
// names or patterns such as mail.<platform domain> or backup MX hosts,
// comma separated); max_age = UPLANCEMAIL_DOMAINS_MTA_STS_MAX_AGE (seconds
// or a Go duration, 1 h .. 1 year), else one day while testing and one week
// when enforced.
func PolicyFor(ctx context.Context, st *store.Store, cfg *config.Config) MTASTSPolicy {
	set := Load(ctx, st)
	mode, src := strings.ToLower(set.MTASTSMode), "setting"
	if !ValidMode(mode) {
		mode, src = strings.ToLower(Env(cfg, "MTA_STS_MODE")), "env"
	}
	if !ValidMode(mode) {
		mode, src = "testing", "default"
	}
	mx := []string{MXHost(cfg)}
	for _, m := range strings.FieldsFunc(Env(cfg, "MTA_STS_MX"), func(r rune) bool { return r == ',' || r == ' ' }) {
		if m = TrimDot(m); m != "" && !contains(mx, m) {
			mx = append(mx, m)
		}
	}
	age := MaxAgeTesting
	if mode == "enforce" {
		age = MaxAgeEnforce
	}
	if v := Env(cfg, "MTA_STS_MAX_AGE"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 3600 && n <= 31557600 {
			age = n
		} else if d, err := time.ParseDuration(v); err == nil && d >= time.Hour && d <= 31557600*time.Second {
			age = int(d / time.Second)
		}
	}
	p := BuildPolicy(mode, mx, age)
	p.ModeSource = src
	return p
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// ReportMailboxes returns the report mailboxes an admin configured in the
// DMARC reports settings (never nil).
func ReportMailboxes(ctx context.Context, st *store.Store) []string {
	v, ok, err := st.GetSetting(ctx, ReportMailboxesSetting)
	if err != nil || !ok {
		return []string{}
	}
	var out []string
	if json.Unmarshal([]byte(v), &out) != nil || out == nil {
		return []string{}
	}
	return out
}

// TLSRPTRua returns the rua= URIs suggested for _smtp._tls.<domain>
// (RFC 8460): UPLANCEMAIL_DOMAINS_TLSRPT_RUA (addresses or mailto:/https:
// URIs, comma separated), else one report mailbox of the DMARC reports
// settings (internal/dmarcreports parses TLS-RPT reports too; one on the
// domain itself or a parent is preferred, else the first), else
// postmaster@<domain>.
func TLSRPTRua(ctx context.Context, st *store.Store, cfg *config.Config, domain string) []string {
	var list []string
	for _, f := range strings.Split(Env(cfg, "TLSRPT_RUA"), ",") {
		if f = strings.TrimSpace(f); f != "" {
			list = append(list, f)
		}
	}
	if len(list) == 0 {
		if boxes := ReportMailboxes(ctx, st); len(boxes) > 0 {
			pick := boxes[0]
			domain = TrimDot(domain)
			for _, b := range boxes {
				_, d, _ := strings.Cut(strings.ToLower(b), "@")
				if d != "" && (d == domain || strings.HasSuffix(domain, "."+d)) {
					pick = b
					break
				}
			}
			list = []string{pick}
		}
	}
	if len(list) == 0 {
		list = []string{"postmaster@" + domain}
	}
	out := make([]string, 0, len(list))
	for _, x := range list {
		if !strings.HasPrefix(x, "mailto:") && !strings.HasPrefix(x, "https:") {
			x = "mailto:" + x
		}
		out = append(out, x)
	}
	return out
}

// TLSRPTRecord is the value of the _smtp._tls.<domain> TXT record.
func TLSRPTRecord(ctx context.Context, st *store.Store, cfg *config.Config, domain string) string {
	return "v=TLSRPTv1; rua=" + strings.Join(TLSRPTRua(ctx, st, cfg, domain), ",")
}

// durationEnv parses "365d", "12mo", "2w" or Go durations like "8760h".
func durationEnv(v string) (time.Duration, bool) {
	v = strings.TrimSpace(strings.ToLower(v))
	if v == "" {
		return 0, false
	}
	for _, u := range []struct {
		suffix string
		unit   time.Duration
	}{{"mo", 30 * 24 * time.Hour}, {"d", 24 * time.Hour}, {"w", 7 * 24 * time.Hour}} {
		if n, ok := strings.CutSuffix(v, u.suffix); ok {
			if k, err := strconv.Atoi(n); err == nil && k > 0 {
				return time.Duration(k) * u.unit, true
			}
			return 0, false
		}
	}
	d, err := time.ParseDuration(v)
	return d, err == nil && d > 0
}

// DKIMTiming returns how old an active DKIM key may get before admins and
// owners are reminded to rotate it (UPLANCEMAIL_DOMAINS_DKIM_MAX_AGE,
// default 365 days), and how long a replaced key stays published
// (UPLANCEMAIL_DOMAINS_DKIM_GRACE, default 7 days); the admin setting wins.
func DKIMTiming(ctx context.Context, st *store.Store, cfg *config.Config) (maxAge, grace time.Duration) {
	set := Load(ctx, st)
	maxAge, grace = 365*24*time.Hour, 7*24*time.Hour
	if d, ok := durationEnv(Env(cfg, "DKIM_MAX_AGE")); ok && d >= 24*time.Hour {
		maxAge = d
	}
	if d, ok := durationEnv(Env(cfg, "DKIM_GRACE")); ok && d >= time.Hour {
		grace = d
	}
	if set.DKIMMaxAgeDays > 0 {
		maxAge = time.Duration(set.DKIMMaxAgeDays) * 24 * time.Hour
	}
	if set.DKIMGraceDays > 0 {
		grace = time.Duration(set.DKIMGraceDays) * 24 * time.Hour
	}
	return maxAge, grace
}

// ExtraSigningKey is a DKIM key outbound signs with next to the domain's
// RSA key (the core domains row): an active Ed25519 key (RFC 8463).
type ExtraSigningKey struct {
	Selector   string
	PrivateKey string // PEM (PKCS#8), parse with dkimkeys.Parse
}

// ExtraSigningKeys returns the active Ed25519 keys of a domain (normally
// zero or one). It fails when the domains module's table does not exist
// (the module is not linked), which callers treat as "none".
func ExtraSigningKeys(ctx context.Context, st *store.Store, domainID int64) ([]ExtraSigningKey, error) {
	rows, err := st.Reader().QueryContext(ctx, `SELECT selector, private_key FROM domains_dkim_keys
		WHERE domain_id = ? AND state = 'active' AND algorithm = 'ed25519' AND private_key <> '' ORDER BY id`, domainID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExtraSigningKey
	for rows.Next() {
		var k ExtraSigningKey
		if err := rows.Scan(&k.Selector, &k.PrivateKey); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}
