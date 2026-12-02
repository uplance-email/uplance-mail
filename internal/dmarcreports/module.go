// Package dmarcreports receives DMARC aggregate reports (RFC 7489 appendix C)
// and SMTP TLS reports (TLS-RPT, RFC 8460) for our domains, stores them and
// serves them to admins and domain owners.
// Owner: the dmarcreports feature agent, together with
// web/src/features/admin/dmarc and web/src/features/domains/dmarc.
//
// Ingestion: an admin names "report mailboxes" (existing local mailboxes such
// as dmarc-reports@uplance.cloud, the rua= targets of our DMARC records).
// A background job reads new messages in their INBOX every few minutes and
// shortly after a message.added event for one of them, extracts the reports
// (attachments .xml, .xml.gz, .zip; TLS-RPT JSON as application/tlsrpt+gzip,
// application/tlsrpt+json, .json.gz or .json; several per mail; sizes
// limited, see parse.go and tlsrpt.go), stores each report once (unique by
// org + report id, scoped by the authenticated sender; only mail that passed
// DMARC at our MX counts, see auth.go) and marks the message with the
// keyword $DmarcParsed.
// Messages are never deleted. TLS reports are stored without any IP address
// (sending-mta-ip and receiving-ip are dropped, IP literals in free text are
// replaced by "[ip]").
// Source IPs get reverse DNS in the background (cached in dmarcreports_rdns;
// skipped when a.Cfg.Offline()).
//
// Privacy: dmarcreports_records.source_ip and dmarcreports_rdns.ip are the
// one documented exception to "no IP address on disk" (docs/ARCHITECTURE.md
// 5a). They are the addresses of the sending mail servers that the
// receivers (Google, Microsoft, ...) report, never of users, and the admin
// needs them to see which server fails SPF or DKIM.
//
// Routes:
//
//	GET  /api/admin/dmarc/settings    report mailboxes, rua hint, ingest status
//	PUT  /api/admin/dmarc/settings    {mailboxes: []} (each an existing local mailbox)
//	POST /api/admin/dmarc/run         scan the report mailboxes now
//	GET  /api/dmarc/domains           domains with reports the caller may see (admin: all; owners: their domains)
//	GET  /api/dmarc/overview?domain=&days=7|30   volume, DMARC pass rate, per day, top failing sources
//	GET  /api/dmarc/sources?domain=&days=        per source IP: rDNS, reporters, count, aligned SPF/DKIM
//	GET  /api/dmarc/reports?domain=&limit=&cursor=  report list (newest first)
//	GET  /api/dmarc/reports/{id}      one report with its records
//	GET  /api/dmarc/tls/overview?domain=&days=7|30  TLS sessions, success rate, per day, failures by result type and MX
//	GET  /api/dmarc/tls/reports?domain=&limit=&cursor=  TLS report list (newest first)
//	GET  /api/dmarc/tls/reports/{id}  one TLS report with its policies and failure details
//
// The /api/dmarc/* routes share one access model: admins see everything,
// other users the reports of their verified own domains and subdomains.
//
// Settings: dmarcreports.mailboxes (JSON array of addresses);
// dmarcreports.retention_days (stored reports are deleted after this many
// days, default 90, at most 365; checked hourly, see retention.go).
// Environment: UPLANCEMAIL_DMARCREPORTS_INTERVAL (scan interval, default 5m; "off" disables the job).
package dmarcreports

import (
	"context"
	"embed"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/store"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// SettingMailboxes is the settings key holding the report mailboxes.
const SettingMailboxes = "dmarcreports.mailboxes"

// Keyword marks a message as handled (parsed, or found to hold no report).
const Keyword = "$DmarcParsed"

func init() {
	app.Register(app.Module{
		Name:       "dmarcreports",
		Migrations: app.SubFS(migrationsFS, "migrations"),
		Init: func(a *app.App) error {
			s := newService(a)
			s.routes()
			current = s
			return nil
		},
		Start: func(ctx context.Context, a *app.App) error {
			s := current
			if s == nil || s.interval <= 0 {
				return nil
			}
			a.Go("dmarcreports.ingest", func() error { s.loop(ctx); return nil })
			return nil
		},
	})
}

// current is the service of the running app (one per process; tests run
// apps one after another).
var current *service

// Resolver does reverse DNS lookups (net.Resolver; a fake in tests).
type Resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

// resolverOverride replaces the system resolver, also when offline (tests).
var resolverOverride Resolver

type service struct {
	a        *app.App
	st       *store.Store
	dns      Resolver // nil = no lookups
	interval time.Duration
	kick     chan struct{}

	runMu sync.Mutex // one scan at a time

	mu      sync.Mutex
	watched map[int64]bool // user ids of the report mailboxes
	status  Status
}

// Status is what the last scans did (in memory; reset at restart).
type Status struct {
	LastRunAt  *time.Time `json:"lastRunAt"`
	Running    bool       `json:"running"`
	Scanned    int64      `json:"scanned"`    // messages looked at since start
	Stored     int64      `json:"stored"`     // new DMARC reports
	Duplicates int64      `json:"duplicates"` // DMARC reports seen before
	// TLSStored and TLSDuplicates count TLS-RPT reports the same way.
	TLSStored     int64        `json:"tlsStored"`
	TLSDuplicates int64        `json:"tlsDuplicates"`
	Failed        int64        `json:"failed"` // messages with unusable attachments
	RecentError   []IngestFail `json:"recentErrors"`
}

type IngestFail struct {
	At      time.Time `json:"at"`
	Mailbox string    `json:"mailbox"`
	Subject string    `json:"subject"`
	Error   string    `json:"error"`
}

func newService(a *app.App) *service {
	s := &service{a: a, st: a.Store, interval: 5 * time.Minute, kick: make(chan struct{}, 1), watched: map[int64]bool{}}
	switch v := strings.TrimSpace(a.Cfg.Getenv("UPLANCEMAIL_DMARCREPORTS_INTERVAL")); v {
	case "":
	case "off", "0":
		s.interval = 0
	default:
		if d, err := time.ParseDuration(v); err == nil && d >= 10*time.Second {
			s.interval = d
		}
	}
	switch {
	case resolverOverride != nil:
		s.dns = resolverOverride
	case !a.Cfg.Offline():
		s.dns = net.DefaultResolver
	}
	s.status.RecentError = []IngestFail{}
	return s
}

// mailboxes returns the configured report mailboxes.
func (s *service) mailboxes(ctx context.Context) ([]string, error) { return ReportMailboxes(ctx, s.st) }

// ReportMailboxes returns the report mailboxes an admin configured (setting
// SettingMailboxes), in order; never nil. They receive DMARC aggregate
// reports and TLS-RPT reports alike, so internal/domains suggests them as
// the rua= of the _smtp._tls records too.
func ReportMailboxes(ctx context.Context, st *store.Store) ([]string, error) {
	v, ok, err := st.GetSetting(ctx, SettingMailboxes)
	if err != nil || !ok {
		return []string{}, err
	}
	var out []string
	if json.Unmarshal([]byte(v), &out) != nil || out == nil {
		return []string{}, nil
	}
	return out, nil
}

func (s *service) Kick() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

func (s *service) snapshot() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.status
	st.RecentError = append([]IngestFail{}, s.status.RecentError...)
	return st
}
