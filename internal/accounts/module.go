// Package accounts is the HTTP API for everything a user does to their own
// account: signup, password change and recovery, app passwords, sessions,
// profile, and the mail settings (identities, signatures, vacation,
// forwarding, filters, preferences). Owner: the "accounts" feature agent,
// together with web/src/features/auth and web/src/features/settings.
//
// Routes (this package owns these prefixes; login/logout/me are core):
//
//	/api/auth/signup*  /api/auth/password*  /api/auth/recover*
//	/api/account/*     /api/settings/*
//	/api/admin/documents*  /api/admin/signatures*  (the owner's; esign.go)
//
// Signup rules, all enforced here: store.SignupEnabled; the domain is a
// verified platform domain with Domain.SignupOpen; the local part passes
// store.ValidNewLocalPart, the stricter signup rules (validSignupLocal) and
// !store.IsReservedName; auth.ValidatePassword; Cloudflare Turnstile when a
// secret is configured; per-client and global rate limits. The account is
// created on the default tier (or the tier named by the instance setting
// "accounts.signup.tier_id") and signed in right away, by its account number:
// the answer's user carries it, and the web app shows it once ("I have saved
// it" = POST /api/account/account-number/confirm). No name is required.
//
// Password recovery (POST /api/auth/recover {identifier}) accepts the account
// number, the confirmed recovery address or the mailbox address; the link
// goes to the recovery address and its page shows the account number.
//
// Privacy: no client IP address is stored or logged. Every limit below is
// counted in memory (auth.Service.Allow/Hit) and forgotten on restart;
// Turnstile is asked without the client's address.
//
// Configuration (environment, see config.Getenv):
//
//	UPLANCEMAIL_ACCOUNTS_TURNSTILE_SECRET   Turnstile secret; empty = no captcha
//	UPLANCEMAIL_ACCOUNTS_TURNSTILE_SITEKEY  Turnstile site key handed to the web app
//	UPLANCEMAIL_ACCOUNTS_SIGNUP_PER_IP_DAY  signups per client per 24 h (default 3)
//	UPLANCEMAIL_ACCOUNTS_SIGNUP_PER_HOUR    signups per hour, whole instance (default 30)
//	UPLANCEMAIL_ACCOUNTS_TERMS_URL          link shown next to the terms checkbox (default /nutzungsbedingungen)
//	UPLANCEMAIL_ACCOUNTS_CLIENT_HOST        host shown in "Connect your apps" (default: hostname)
//	UPLANCEMAIL_ACCOUNTS_BRAND              product name in system mail (default "Uplance Mail")
//
// The two limits can also be changed at runtime through the instance settings
// "accounts.signup.per_ip_day" and "accounts.signup.per_hour".
//
// Mailed links (password reset, recovery address and forwarding target
// confirmation) carry a random single-use token whose hash lives in
// accounts_tokens; mail goes out as submit.KindSystem from
// noreply@<platform domain>.
package accounts

import (
	"embed"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/auth"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

func init() {
	app.Register(app.Module{
		Name:       "accounts",
		Migrations: app.SubFS(migrationsFS, "migrations"),
		Init: func(a *app.App) error {
			h := newHandler(a)
			h.routes()
			return nil
		},
	})
}

// Token lifetimes.
const (
	resetTTL    = 30 * time.Minute
	recoveryTTL = 48 * time.Hour
	forwardTTL  = 7 * 24 * time.Hour
)

// Default abuse limits (buckets are prefixed "accounts:").
var (
	limitSignupTry     = auth.Limit{Max: 20, Window: time.Hour}        // signup POSTs per client, failed or not
	limitCheck         = auth.Limit{Max: 30, Window: 10 * time.Minute} // availability checks per client (typing is debounced)
	limitRecoverClient = auth.Limit{Max: 5, Window: time.Hour}         // reset requests per client
	limitRecoverUser   = auth.Limit{Max: 3, Window: time.Hour}         // reset mails per account
	limitResetClient   = auth.Limit{Max: 20, Window: time.Hour}        // reset/confirm submissions per client
	limitPassword      = auth.Limit{Max: 10, Window: 15 * time.Minute} // wrong current passwords per user
	limitMail          = auth.Limit{Max: 10, Window: 24 * time.Hour}   // verification mails per user
)

type settings struct {
	turnstileSecret  string
	turnstileSiteKey string
	signupPerIPDay   int
	signupPerHour    int
	termsURL         string
	clientHost       string
	brand            string
}

func loadSettings(a *app.App) settings {
	env := func(k string) string { return strings.TrimSpace(a.Cfg.Getenv("UPLANCEMAIL_ACCOUNTS_" + k)) }
	num := func(k string, def int) int {
		if n, err := strconv.Atoi(env(k)); err == nil && n >= 0 {
			return n
		}
		return def
	}
	s := settings{
		turnstileSecret:  env("TURNSTILE_SECRET"),
		turnstileSiteKey: env("TURNSTILE_SITEKEY"),
		signupPerIPDay:   num("SIGNUP_PER_IP_DAY", 3),
		signupPerHour:    num("SIGNUP_PER_HOUR", 30),
		termsURL:         env("TERMS_URL"),
		clientHost:       env("CLIENT_HOST"),
		brand:            env("BRAND"),
	}
	if s.termsURL == "" {
		s.termsURL = "/nutzungsbedingungen" // web/src/features/legal
	}
	if s.clientHost == "" {
		s.clientHost = a.Cfg.Hostname
	}
	if s.brand == "" {
		s.brand = "Uplance Mail"
	}
	return s
}
