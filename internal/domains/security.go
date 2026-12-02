package domains

import (
	"context"
	"fmt"
	"strings"
	"time"

	"uplancemail/internal/config"
	"uplancemail/internal/domains/mailsec"
	"uplancemail/internal/store"
)

// Transport security settings: the MTA-STS policy this server publishes for
// every hosted domain, the TLS-RPT destination suggested to domain owners,
// and the DKIM rotation timing. The logic lives in internal/domains/mailsec
// (shared with outbound and diagnostics); these are the domains package's
// names for it.

// SecuritySetting holds SecuritySettings as JSON.
const SecuritySetting = mailsec.SettingKey

// SecuritySettings is what an admin can change (PUT /api/domains/security).
type SecuritySettings = mailsec.Settings

// MTASTSPolicy is the policy served for every hosted domain.
type MTASTSPolicy = mailsec.MTASTSPolicy

func loadSecurity(ctx context.Context, st *store.Store) SecuritySettings {
	return mailsec.Load(ctx, st)
}

func envOf(cfg *config.Config, k string) string { return mailsec.Env(cfg, k) }

func mxHostOf(cfg *config.Config) string { return mailsec.MXHost(cfg) }

func webHostOf(cfg *config.Config) string { return mailsec.WebHost(cfg) }

// PolicyFor returns the MTA-STS policy the server currently publishes (see
// mailsec.PolicyFor).
func PolicyFor(ctx context.Context, st *store.Store, cfg *config.Config) MTASTSPolicy {
	return mailsec.PolicyFor(ctx, st, cfg)
}

// TLSRPTRecord is the value of the _smtp._tls.<domain> TXT record (RFC 8460).
func TLSRPTRecord(ctx context.Context, st *store.Store, cfg *config.Config, domain string) string {
	return mailsec.TLSRPTRecord(ctx, st, cfg, domain)
}

func dkimTiming(ctx context.Context, st *store.Store, cfg *config.Config) (maxAge, grace time.Duration) {
	return mailsec.DKIMTiming(ctx, st, cfg)
}

// validateSecurity checks an admin's input; fields map to messages.
func validateSecurity(s *SecuritySettings) map[string]string {
	bad := map[string]string{}
	s.MTASTSMode = strings.ToLower(strings.TrimSpace(s.MTASTSMode))
	if s.MTASTSMode != "" && !mailsec.ValidMode(s.MTASTSMode) {
		bad["mtaStsMode"] = `Use "testing", "enforce" or "none" (or leave empty for the server default).`
	}
	if s.DKIMMaxAgeDays != 0 && (s.DKIMMaxAgeDays < 30 || s.DKIMMaxAgeDays > 3650) {
		bad["dkimMaxAgeDays"] = "Between 30 and 3650 days (0 = server default)."
	}
	if s.DKIMGraceDays != 0 && (s.DKIMGraceDays < 1 || s.DKIMGraceDays > 90) {
		bad["dkimGraceDays"] = "Between 1 and 90 days (0 = server default)."
	}
	return bad
}

func days(d time.Duration) int { return int(d / (24 * time.Hour)) }

func fmtDays(n int) string {
	if n == 1 {
		return "1 day"
	}
	return fmt.Sprintf("%d days", n)
}
