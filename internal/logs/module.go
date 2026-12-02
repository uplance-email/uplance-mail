// Package logs is the delivery log and the per-user activity log.
//
// Delivery log (admins): one searchable timeline of mail flow.
//   - Inbound SMTP transactions arrive as smtpin.EventTransaction on the bus
//     (HELO, TLS, envelope, Message-ID, size, the refusing check and reply,
//     spam verdict, per-recipient mailbox / Junk / discarded, forwards and
//     over-quota recipients).
//   - Outbound mail is mirrored from the outbound queue tables (read only):
//     a "queued" row per accepted message and an "attempt" row whenever a
//     recipient's attempt count or status changes (remote MX host, reply
//     code, diagnostic; local deliveries, forwards and DSNs included).
//
// No IP address is stored: not the connecting server's, not the submitting
// or signing-in client's (HELO address literals are masked too).
//
// Activity log (each user, and admins for any user): logins from
// auth.EventLogin (web / IMAP / SMTP / DAV, success or failure, client,
// method; aggregated per day and client), plus the
// security-relevant audit_log entries (password changes, app passwords,
// sessions, settings, admin actions on the account), and messages received
// and sent per day.
//
// The module installs the bus on the core emitters (smtpin.Pipeline and
// auth.Service SetPublisher) and consumes everything with one SubscribeAll
// subscription; writes are batched (one store transaction per second at
// most). Retention: settings "logs.retention_days" (delivery log, default
// 7, at most 30) and "logs.activity_retention_days" (activity and daily counts,
// default 90), pruned hourly.
//
// Routes:
//
//	GET  /api/logs/activity                       own activity  ?type=logins|security&cursor=&limit=
//	GET  /api/logs/stats                          own messages per day  ?days=
//	GET  /api/admin/logs/delivery                 ?address=&role=from|to&status=&direction=in|out&from=&to=&msgid=&session=&queue=&cursor=&limit=
//	GET  /api/admin/logs/delivery/{id}            one entry + related entries (same session, queue id or Message-ID)
//	GET  /api/admin/logs/users/{id}/activity      as /api/logs/activity for any user
//	GET  /api/admin/logs/users/{id}/stats         as /api/logs/stats for any user
//	GET  /api/admin/logs/settings  PUT /api/admin/logs/settings  {retentionDays, activityRetentionDays}
package logs

import (
	"context"
	"embed"
	"log/slog"

	"uplancemail/internal/app"
	"uplancemail/internal/events"
	"uplancemail/internal/store"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

const (
	settingRetention         = "logs.retention_days"
	settingActivityRetention = "logs.activity_retention_days"
	defaultRetention         = 7  // delivery log: traffic data, keep it short
	maxDeliveryRetention     = 30 // cap of the delivery log setting
	defaultActivityRetention = 90
	maxRetention             = 365
)

func init() {
	var m *module
	app.Register(app.Module{
		Name:       "logs",
		Migrations: app.SubFS(migrationsFS, "migrations"),
		Init: func(a *app.App) error {
			m = &module{a: a, st: a.Store, log: a.Log.With("pkg", "logs")}
			// Subscribe before anything listens so no early event is missed.
			m.sub = a.Bus.SubscribeAll(4096)
			a.Inbound.SetPublisher(a.Bus)
			a.Auth.SetPublisher(a.Bus)
			m.routes()
			return nil
		},
		Start: func(ctx context.Context, a *app.App) error {
			a.Go("logs", func() error { m.run(ctx); return nil })
			return nil
		},
	})
}

type module struct {
	a   *app.App
	st  *store.Store
	log *slog.Logger
	sub *events.Subscription

	hasOutbound bool // outbound tables seen (they exist only if that module is linked)
}
