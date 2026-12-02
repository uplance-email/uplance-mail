// Package aliases is "hide my email": random addresses on a platform domain
// that deliver into the user's mailbox, so a shop or newsletter never learns
// the real address. Owner: the aliases feature, together with
// web/src/features/settings (AliasesPage, /settings/aliases).
//
// An alias is an ordinary core address row (kind 'alias', user_id = owner):
// delivery, rules, sealing (docs/E2EE.md) and send-as need nothing special.
// This package adds the label and the counters (aliases_aliases), the
// register of issued addresses (aliases_issued, a tombstone that outlives
// the alias and the account), the per-tier cap (aliases_tier_limits) and the
// identity: every enabled alias is a send-as identity of its owner, so a
// reply to mail received on an alias can go out from the alias.
//
//   - Create: one click, POST /api/aliases {label?, domain?}; the local part is
//     <adjective>.<noun>.<4 digits> (words.go), collision-checked, and checked
//     against the reserved names.
//   - Disable: the address row is disabled, so SMTP refuses it at RCPT with
//     the same neutral "550 5.1.1 Recipient rejected" as an unknown address,
//     and its identity is removed. Enable restores both (within the cap).
//   - Delete: the address row and its identity go; aliases_issued keeps the
//     address, so it is never issued or registered again.
//   - Counters: delivery.ReceiptHook counts mail per alias (count and time of
//     the last one). No sender, no subject, nothing else.
//
// Limits: at most aliases.max_active enabled aliases per user (default 50,
// per tier in aliases_tier_limits, -1 = unlimited; set on /admin/tiers), and
// creations per user per hour / day (aliases.create_per_hour, default 10;
// aliases.create_per_day, default 30) counted in memory only.
// aliases.domains (JSON array) restricts the domains offered; unset = every
// verified platform domain. An alias blocked for sending by the outbound
// spam block (sendblock.go) is a strike; aliases.send_block_strikes
// (default 3) strikes within 30 days pause alias creation.
//
// Routes:
//
//	GET    /api/aliases        user: {items, active, limit, domains, defaultDomain}
//	POST   /api/aliases        user: {label?, domain?} → 201 alias (409 alias_limit, 429 rate_limited,
//	                           403 alias_creation_suspended)
//	PATCH  /api/aliases/{id}   user: {label?, enabled?} → alias
//	DELETE /api/aliases/{id}   user: → 204 (the address is never reused)
//
// Another user's alias is 404 everywhere. The admin user page shows only the
// counts (Counts); the tiers page edits the cap (AllMaxActive, SetMaxActive).
package aliases

import (
	"context"
	"embed"

	"uplancemail/internal/app"
	"uplancemail/internal/delivery"
	"uplancemail/internal/store"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Instance settings.
const (
	SettingMaxActive     = "aliases.max_active"
	SettingCreatePerHour = "aliases.create_per_hour"
	SettingCreatePerDay  = "aliases.create_per_day"
	SettingDomains       = "aliases.domains"
)

// Defaults of the settings above.
const (
	DefaultMaxActive     = 50
	DefaultCreatePerHour = 10
	DefaultCreatePerDay  = 30
)

func init() {
	app.Register(app.Module{
		Name:       "aliases",
		Migrations: app.SubFS(migrationsFS, "migrations"),
		Init: func(a *app.App) error {
			s := &service{a: a, st: a.Store}
			a.Delivery.SetReceiptHook(func(ctx context.Context, tx *store.Tx, d delivery.Delivered) error {
				return countReceipt(ctx, tx, d.UserID, d.Rcpt)
			})
			// An alias always wins the delivered-to address of a copy that
			// several of the user's addresses reached (delivery.bestRoute).
			a.Delivery.SetHiddenCheck(func(ctx context.Context, rcpt string) (bool, error) {
				return Issued(ctx, a.Store, rcpt)
			})
			s.routes()
			return nil
		},
	})
}
