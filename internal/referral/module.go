// Package referral is the "invite friends" program: every account can make
// a personal invite link <PUBLIC_URL>/r/<code>; an account made through it
// remembers who invited it, and once the new account qualifies both get
// extra storage (store.Tx.AddQuotaBonus: on top of the tier's quota, kept
// through plan changes). Owner: the referral feature, together with
// web/src/features/settings (InvitePage on /settings/invite), the /r/:code
// route and the sign-up note in web/src/features/auth, and the referral
// sections of web/src/features/admin (user page, /admin/tiers).
//
// We never send invitations ourselves (no spam vector): users share their
// link. The web app keeps the code of an opened link in sessionStorage for
// the sign-up only (first party, no cookie, no tracking) and sends it as
// signupIn.referralCode; accounts.signup calls Attach after the account is
// made. A code that does not exist (or was replaced) is ignored silently.
//
// Qualification (worker, every hour; Evaluate): a pending referral
// qualifies when the new account
//   - is at least referral.qualify_days old (default 14),
//   - is active (not suspended; a deleted account refuses the referral),
//   - was really used: a web sign-in or session activity at least a day
//     after the sign-up (users.last_login_at, sessions.last_seen_at), or mail
//     handed to the outbound queue on a day after the first 24 hours
//     (logs_daily.sent, a count per day; a message put into Sent does not
//     count). Only timestamps and counts are read: nothing of the mail itself
//     (docs/E2EE.md),
//   - is not a domain owner's mailbox (nor is the referrer),
//
// and the referrer is still active and not blocked. A referral that has not
// qualified qualify_days + 90 days after the sign-up is refused ("expired").
// On qualifying, the new account gets referral.referred_bytes (1 GiB) and
// the referrer referral.referrer_bytes (1 GiB), the referrer at most
// referral.referrer_cap_bytes in all (10 GiB; beyond it a referral still
// qualifies, with 0 for the referrer). A qualified referral whose new
// account is suspended later is revoked: both bonuses are taken back.
//
// Self-referrals: no new data is collected for this. At sign-up a referral
// is refused (recorded as refused, never shown to the referrer) when the
// browser is signed in to the referrer's account (the session cookie the
// request carries anyway), when the recovery address is the referrer's
// (CanonicalAddress: case, +tag, Gmail dots), or when the referrer already
// brought referral.per_referrer_day referrals in the last 24 hours (counted
// from the stored rows). Bonuses taken back never bring a quota below its
// base or the account's current usage. The sign-up's own safeguards stay
// in force (captcha, sign-ups per network a day, in memory). The web app also
// drops a link to the device's own account (localStorage of that device).
//
// Privacy: the referrer sees counts only (pending, qualified, bonus earned),
// never who signed up. Administrators see on a user page who invited the
// account and the counts of its own invitations, and can revoke a bonus or
// take a referrer out of the program. Refused and revoked rows are deleted
// 90 days after the decision, rows whose two accounts are both gone at once.
//
//	GET    /api/referral                         user: the link, counts and rules
//	POST   /api/referral/code                    user: makes the code, or a new one (the old one stops working)
//	GET    /api/admin/referral                   admin: settings and totals
//	PUT    /api/admin/referral                   admin: {enabled, referrerBytes, referredBytes, referrerCapBytes, qualifyDays}
//	GET    /api/admin/users/{id}/referral        staff (users, SeeAccount): who invited the account, its invitations (not naming them)
//	POST   /api/admin/users/{id}/referral/revoke admin: revokes the account's own referral (both bonuses)
//	POST   /api/admin/referrals/{id}/revoke      admin: revokes one referral by id (also when the invited account is gone)
//	PUT    /api/admin/users/{id}/referral/blocked admin: {blocked}: takes the account out of the program as referrer
//
// Settings: referral.enabled ("0" = off; on by default), referral.referrer_bytes,
// referral.referred_bytes, referral.referrer_cap_bytes, referral.qualify_days,
// referral.per_referrer_day.
package referral

import (
	"context"
	"embed"
	"log/slog"
	"sync"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/store"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Instance settings.
const (
	SettingEnabled        = "referral.enabled"            // "0" = off
	SettingReferrerBytes  = "referral.referrer_bytes"     // bonus for the referrer per qualified referral
	SettingReferredBytes  = "referral.referred_bytes"     // bonus for the new account
	SettingReferrerCap    = "referral.referrer_cap_bytes" // the referrer's bonus in all at most
	SettingQualifyDays    = "referral.qualify_days"       // minimum age of the new account
	SettingPerReferrerDay = "referral.per_referrer_day"   // sign-ups per referrer and 24 hours
)

// Defaults while a setting is unset.
const (
	GiB                   = int64(1) << 30
	DefaultReferrerBytes  = 1 * GiB
	DefaultReferredBytes  = 1 * GiB
	DefaultReferrerCap    = 10 * GiB
	DefaultQualifyDays    = 14
	DefaultPerReferrerDay = 10
)

// Limits of the admin settings.
const (
	maxBonusBytes  = int64(1) << 40 // 1 TiB
	maxQualifyDays = 365
	maxPerDay      = 1000
)

const (
	// expireAfter: a referral still pending this long after the qualifying
	// age is refused.
	expireAfter = 90 * 24 * time.Hour
	// keepDecided: refused and revoked rows are deleted this long after the
	// decision.
	keepDecided = 90 * 24 * time.Hour
	// usedAfter: activity this long after the sign-up shows the account is used.
	usedAfter = 24 * time.Hour
)

// Test hook (export_test.go): how often the worker runs.
var tickTime = time.Hour

func init() {
	app.Register(app.Module{
		Name:       "referral",
		Migrations: app.SubFS(migrationsFS, "migrations"),
		Init: func(a *app.App) error {
			s := &service{a: a, st: a.Store, log: a.Log.With("module", "referral")}
			services.Store(a, s)
			s.routes()
			return nil
		},
		Start: func(ctx context.Context, a *app.App) error {
			if v, ok := services.Load(a); ok {
				s := v.(*service)
				a.Go("referral", func() error { s.run(ctx); return nil })
			}
			return nil
		},
		Stop: func(ctx context.Context) error { return nil },
	})
}

// services maps each running app to its service (tests run several servers).
var services sync.Map

type service struct {
	a   *app.App
	st  *store.Store
	log *slog.Logger
	mu  sync.Mutex // one evaluation at a time
}

func (s *service) run(ctx context.Context) {
	t := time.NewTicker(tickTime)
	defer t.Stop()
	for {
		if _, err := s.evaluate(ctx, time.Now()); err != nil && ctx.Err() == nil {
			s.log.Warn("evaluating referrals failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
