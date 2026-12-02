package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"uplancemail/internal/accountnum"
	"uplancemail/internal/events"
	"uplancemail/internal/store"
)

var (
	// ErrInvalidCredentials is deliberately vague: unknown account, wrong
	// password and suspended account are indistinguishable to the client.
	ErrInvalidCredentials = errors.New("auth: invalid credentials")
	ErrNoSession          = errors.New("auth: no valid session")
	// ErrEmailLoginDisabled: an email address was typed into the web sign-in
	// while SettingWebEmailLogin is off. It concerns the instance, not the
	// account, so it reveals nothing about whether the address exists.
	ErrEmailLoginDisabled = errors.New("auth: sign in with your account number")
	// ErrPasswordRequired: a web sign-in sent an auth key alone for an account
	// still on sign-in v1 (prelogin answers version 2 for every account). The
	// browser signs in again with the password and the auth key, which
	// switches the account to v2. It is counted like a failed attempt: it
	// tells that the account exists and is on v1, only behind the limits.
	ErrPasswordRequired = errors.New("auth: this sign-in needs the password once")
)

// RateLimitedError is returned when too many failed attempts were made.
type RateLimitedError struct{ RetryAfter time.Duration }

func (e *RateLimitedError) Error() string {
	return fmt.Sprintf("auth: too many attempts, retry in %s", e.RetryAfter.Round(time.Second))
}

// Limit is "at most Max events per Window".
type Limit struct {
	Max    int
	Window time.Duration
}

// SessionMaxAge caps a web session from its creation, however active it
// stays: after it, the user signs in again.
const SessionMaxAge = 90 * 24 * time.Hour

// sessionExpiry is the sliding expiry from now, capped at SessionMaxAge
// after the session was created.
func (s *Service) sessionExpiry(created, now time.Time) time.Time {
	exp := now.Add(s.opts.SessionTTL)
	if limit := created.Add(SessionMaxAge); exp.After(limit) {
		return limit
	}
	return exp
}

// Options tunes the service; zero values select the defaults.
type Options struct {
	SessionTTL time.Duration // sliding; default 30 days, never past SessionMaxAge
	Logger     *slog.Logger

	// Failed-attempt limits, all kept in memory only (limits.go). Defaults:
	// 10/15min per (login, client), 50/15min per client, 200/h per
	// (account, login name) and five times that per account over all its
	// login names (accountWideFactor). The per-account limits are a
	// backoff, not a hard block (see accountDelay), and they do not apply to
	// app-password logins or to clients that logged in to the account
	// before.
	PerClientAccount, PerClient, PerAccount Limit

	// Wrong second factors (see mfa.go). Defaults: 5/15min and 30/24h per
	// account (hard caps: an authenticator code has only six digits),
	// 30/15min per client (also counts passkey failures). Reauth limits wrong
	// passwords when confirming a 2FA change: 10/15min per account. In memory
	// like the rest.
	MFAPerAccount, MFAPerAccountDay, MFAPerClient, Reauth Limit

	// HashConcurrency bounds concurrent password hashing process-wide
	// (default 2 x NumCPU; see SetHashConcurrency). 0 leaves it unchanged.
	HashConcurrency int

	// DisableAccountPasswordForProtocols makes IMAP/SMTP accept only app
	// passwords. Default false: migrated Poste.io users keep logging in with
	// their existing password.
	DisableAccountPasswordForProtocols bool
}

// Service is the single entry point for authenticating users.
type Service struct {
	st   *store.Store
	log  *slog.Logger
	opts Options
	now  func() time.Time
	pub  events.Publisher // optional; receives EventLogin

	wa    atomic.Pointer[waConfig] // passkey relying parties (ConfigureWebAuthn)
	mem   memLimiter               // every rate limit and lockout; never persisted
	known knownClients             // clients that signed in to an account; never persisted

	prelogin atomic.Pointer[[]byte] // SettingPreloginSecret, once read
	kdfMix   atomic.Pointer[kdfMix] // KDFs in use, for fake prelogin answers
}

// EventLogin is published (UserID 0, so it never reaches a user's event
// stream) for every evaluated login attempt, web or protocol, successful or
// not. Data is a *LoginEvent. Attempts that fail for internal reasons
// (database, overload) are not reported.
const EventLogin events.Type = "auth.login"

// LoginEvent describes one login attempt. It deliberately carries no IP
// address: subscribers persist it (internal/logs).
type LoginEvent struct {
	At     time.Time
	UserID int64 // 0 when the account does not exist or was not looked up (rate limited)
	// Login is what was typed (the email address lowercased, an account
	// number in canonical form), at most 320 bytes. Only for resolving
	// UserID; never stored.
	Login     string
	Protocol  string // "web", "imap", "smtp", "dav"
	UserAgent string // web only
	Success   bool
	// Method (success only): "password", "app_password"; web sign-ins with 2FA:
	// "password+totp", "password+recovery_code", "password+passkey", "passkey".
	Method string
	// Reason (failure): "invalid_credentials", "suspended", "rate_limited",
	// "app_password_required" (right account password from a mail client
	// while 2FA is on), "second_factor_failed", "passkey_failed".
	Reason string
}

// SetPublisher installs the bus that receives EventLogin. Call it before
// the server starts (from a module's Init).
func (s *Service) SetPublisher(p events.Publisher) { s.pub = p }

func (s *Service) emitLogin(ev LoginEvent) {
	if s.pub == nil {
		return
	}
	ev.At = s.now()
	ev.Login = canonicalLogin(ev.Login)
	if len(ev.UserAgent) > 300 {
		ev.UserAgent = ev.UserAgent[:300]
	}
	s.pub.Publish(events.Event{Type: EventLogin, Data: &ev})
}

func New(st *store.Store, opts Options) *Service {
	if opts.SessionTTL <= 0 {
		opts.SessionTTL = 30 * 24 * time.Hour
	}
	def := func(l *Limit, max int, w time.Duration) {
		if l.Max <= 0 || l.Window <= 0 {
			*l = Limit{max, w}
		}
	}
	def(&opts.PerClientAccount, 10, 15*time.Minute)
	def(&opts.PerClient, 50, 15*time.Minute)
	def(&opts.PerAccount, 200, time.Hour)
	def(&opts.MFAPerAccount, 5, 15*time.Minute)
	def(&opts.MFAPerAccountDay, 30, 24*time.Hour)
	def(&opts.MFAPerClient, 30, 15*time.Minute)
	def(&opts.Reauth, 10, 15*time.Minute)
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.HashConcurrency > 0 {
		SetHashConcurrency(opts.HashConcurrency)
	}
	return &Service{st: st, log: opts.Logger, opts: opts, now: time.Now}
}

// SetClock replaces the service's time source (tests: stepping through TOTP
// time steps and token lifetimes). Not for use while requests are served.
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// ---------------------------------------------------------------- rate limiting

// Allow reports whether a bucket has had fewer than l.Max events within
// l.Window (at most 48 hours). Buckets live in memory only, so they may be
// named after client addresses (ClientKey) or what someone typed: nothing of
// it reaches the disk, and a restart forgets it. Feature packages may use
// Allow/Hit for their own limits (sign-up, recovery) with bucket names
// prefixed by their package name. Limits that must survive a restart and
// name no client (sending quotas) use the store's rate_limit_events instead.
func (s *Service) Allow(_ context.Context, bucket string, l Limit) (bool, error) {
	now := s.now()
	if shared, sl, ok := onionShared(bucket, l); ok && s.mem.count(shared, sl.Window, now) >= sl.Max {
		return false, nil
	}
	return s.mem.count(bucket, l.Window, now) < l.Max, nil
}

// Take is Allow and Hit in one step: it records an event in bucket unless
// l.Max of them happened within l.Window (ok is false then). Requests that
// arrive together cannot overshoot a limit this way, as they can between an
// Allow and a later Hit. undo takes the event back when it turns out not to
// count (the attempt succeeded, or failed for another reason).
func (s *Service) Take(bucket string, l Limit) (undo func(), ok bool) {
	return s.mem.take(bucket, l, s.now())
}

// Hit records one event in a bucket (see Allow).
func (s *Service) Hit(_ context.Context, bucket string) error {
	now := s.now()
	if shared, _, ok := onionShared(bucket, Limit{}); ok {
		s.mem.hit(shared, now)
	}
	s.mem.hit(bucket, now)
	return nil
}

// ClientKey reduces an IP to its rate-limit identity: the address itself for
// IPv4, the /64 for IPv6 (one customer line). Unparseable input is used as is.
// torCircuits are the circuit ids tor puts in the PROXY header of an onion
// service connection (internal/app/onion.go).
var torCircuits = netip.MustParsePrefix("fc00:dead:beef:4dad::/64")

// A Tor circuit is its own client ("onion/<circuit>/"), but a new circuit
// costs nothing: every bucket named after one is also counted in a bucket
// shared by all circuits ("onion/*/" in its place) with onionShare times the
// limit, so one anonymous client cannot multiply a per-client limit without
// end. Per-account limits name no client and hold as they are.
const (
	onionKeyPrefix = "onion/"
	onionShare     = 20
)

// IsOnionClient reports whether a ClientKey names a Tor circuit.
func IsOnionClient(key string) bool { return strings.HasPrefix(key, onionKeyPrefix) }

// onionShared returns the shared bucket and limit for a bucket named after a
// Tor circuit (ok false for any other bucket).
func onionShared(bucket string, l Limit) (string, Limit, bool) {
	i := strings.Index(bucket, onionKeyPrefix)
	if i < 0 {
		return "", l, false
	}
	rest := bucket[i+len(onionKeyPrefix):]
	j := strings.IndexByte(rest, '/')
	if j <= 0 || rest[:j] == "*" {
		return "", l, false
	}
	return bucket[:i] + onionKeyPrefix + "*/" + rest[j+1:], Limit{Max: l.Max * onionShare, Window: l.Window}, true
}

func ClientKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	// A Tor circuit from the onion listener (internal/app/onion.go): each
	// circuit is its own client, not the whole /64 they share.
	if torCircuits.Contains(addr) {
		return onionKeyPrefix + addr.String() + "/"
	}
	if addr.Is6() {
		p, _ := addr.Prefix(64)
		return p.String()
	}
	return addr.String()
}

type buckets struct{ pair, client string }

// canonicalLogin is the form of a login identifier used for limits, the
// ghost backoff and the fake prelogin salt. It must name one form for every
// spelling the account lookup (ResolveLogin) takes as the same login, or an
// unknown login would answer differently per spelling where an account
// answers the same, which tells them apart: an account number in canonical
// form (however it was typed), an address as store.SplitAddress reads it
// (lowercase, trailing dot of the domain dropped, IDN as punycode), anything
// else trimmed, lowercased and cut to 320 bytes.
func canonicalLogin(login string) string {
	if n, ok := accountnum.Normalize(login); ok {
		return n
	}
	if local, domain, err := store.SplitAddress(login); err == nil {
		login = local + "@" + domain
	}
	login = strings.ToLower(strings.TrimSpace(login))
	if len(login) > 320 {
		login = login[:320]
	}
	return login
}

// foldLogin is canonicalLogin with the domain of a paired platform domain
// (internal/store/paired.go) folded to one of the pair: name@uplance.cloud
// and name@uplance.email name one account, so they share the fake prelogin
// salt, the login limits and the ghost backoff. Without it, two spellings
// answering alike would tell an existing paired account from a name nobody
// has.
func (s *Service) foldLogin(login string) string {
	c := canonicalLogin(login)
	local, domain, ok := strings.Cut(c, "@")
	if !ok || s.st == nil {
		return c
	}
	if p := s.st.DomainPartner(domain); p != "" && p < domain {
		return local + "@" + p
	}
	return c
}

// loginBuckets takes the folded login (foldLogin).
func loginBuckets(login, ip string) buckets {
	c := ClientKey(ip)
	return buckets{pair: "auth:pair:" + c + "|" + login, client: "auth:client:" + c}
}

// accountBucket limits password guesses on one account, however it was
// named, with accountWide: the cap a guesser cannot get around by naming
// the account in several ways.
func accountBucket(userID int64) string { return "auth:account:" + strconv.FormatInt(userID, 10) }

// accountLoginBucket is the backoff of one account by one login name
// (foldLogin's form): the account number, the address or another address of
// its own. Failures under one name (an old mail app retrying a stale
// password on the address) do not slow down a sign-in under another (the
// account number on the web), and the backoff an account answers with
// matches the ghostBucket of an unknown login under the same Limit.
func accountLoginBucket(userID int64, login string) string {
	return "auth:account:" + strconv.FormatInt(userID, 10) + ":" + loginKey(login)
}

// accountWideFactor is how many times Options.PerAccount the shared
// account bucket allows, over all of its login names together.
const accountWideFactor = 5

func accountWide(l Limit) Limit { return Limit{Max: l.Max * accountWideFactor, Window: l.Window} }

// ghostKey is a per-process random key for ghostBucket.
var ghostKey = func() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return k
}()

// ghostBucket is the per-account backoff of a login that names no account:
// without it, only existing accounts would ever answer "slow down", which
// tells them apart. The key is an HMAC of the login under a process-random
// key, so the bucket names no login (limits.go keeps it in memory, capped
// with every other bucket, and keeps it as long as the buckets of real
// accounts: evicting it first would tell the two apart under a key flood).
func ghostBucket(login string) string { return "auth:ghost:" + loginKey(login) } // login: foldLogin's form

// loginKey names a login (foldLogin's form) in a bucket key without
// spelling it out: a keyed hash under ghostKey.
func loginKey(login string) string {
	m := hmac.New(sha256.New, ghostKey)
	m.Write([]byte(login))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

// knownClientTTL is how long a successful login keeps exempting a client
// from the per-account bucket.
const knownClientTTL = 90 * 24 * time.Hour

type check struct {
	bucket  string
	l       Limit
	backoff bool // exponential delay between attempts instead of a hard cap
}

// accountDelay is the minimum gap between two attempts on an account that
// already has n failures in the window: none below a tenth of l.Max, then
// 1s, doubling every further tenth, capped at 5 minutes (and the window).
func accountDelay(n int, l Limit) time.Duration {
	soft := max(l.Max/10, 1)
	if n < soft {
		return 0
	}
	steps := min((n-soft)/soft, 20)
	return min(time.Second<<steps, 5*time.Minute, l.Window)
}

// reserve atomically checks the buckets and, if all allow another attempt,
// records one event in each (before the password is verified, so parallel
// guesses cannot overshoot a limit). The returned ids take the attempt back
// via release. In memory only (limits.go).
func (s *Service) reserve(_ context.Context, checks ...check) ([]int64, error) {
	return s.mem.reserve(s.now(), checks)
}

// release takes reserved attempts back (success, or no guess was made).
func (s *Service) release(ids []int64) { s.mem.release(ids) }

// ---------------------------------------------------------------- login identifiers

// SettingWebEmailLogin is the instance setting that still lets people sign
// in to the web app with their email address instead of their account number
// ("1" = on, "0" = off; unset = on). It exists for the move to account
// numbers: an administrator turns it off once users have saved theirs.
const SettingWebEmailLogin = "auth.web_email_login"

// WebEmailLogin reports whether the web sign-in accepts email addresses.
func (s *Service) WebEmailLogin(ctx context.Context) (bool, error) {
	v, ok, err := s.st.GetSetting(ctx, SettingWebEmailLogin)
	if err != nil || !ok {
		return true, err
	}
	return strings.TrimSpace(v) != "0", nil
}

// SetWebEmailLogin switches SettingWebEmailLogin.
func (s *Service) SetWebEmailLogin(ctx context.Context, on bool) error {
	v := "0"
	if on {
		v = "1"
	}
	return s.st.SetSetting(ctx, SettingWebEmailLogin, v)
}

// ResolveLogin maps what a person types into a login field to their account.
// It is the one place that knows what a login identifier is; everything that
// signs someone in by identifier goes through it. Unknown identifiers yield
// store.ErrNotFound.
//
//   - web (the web app's sign-in): the account number, typed in any case,
//     with or without spaces and dashes (internal/accountnum); also the email
//     address while SettingWebEmailLogin is on.
//   - otherwise (IMAP, SMTP, DAV): the email address (primary or another of
//     the user's own mailbox addresses), as mail clients expect.
func (s *Service) ResolveLogin(ctx context.Context, identifier string, web bool) (*store.User, error) {
	if !web {
		return s.st.UserByEmail(ctx, identifier)
	}
	if _, ok := accountnum.Normalize(identifier); ok {
		return s.st.UserByAccountNumber(ctx, identifier)
	}
	if !strings.Contains(identifier, "@") {
		return nil, store.ErrNotFound
	}
	on, err := s.WebEmailLogin(ctx)
	if err != nil {
		return nil, err
	}
	if !on {
		return nil, ErrEmailLoginDisabled
	}
	return s.st.UserByEmail(ctx, identifier)
}

// ---------------------------------------------------------------- passwords

// authenticate is the common credential check for web and protocol logins.
// actor is "web" or a protocol name ("imap", "smtp", "dav"); app passwords
// are accepted unless the actor is "web". The attempt is recorded before any
// password is verified and taken back on success. ip is used for the
// in-memory limits only and never stored or published.
//
// Two-factor authentication: for "web", mfa reports that the account has it
// on, in which case the password was only the first step and the caller must
// not open a session (no login event is emitted yet). For protocols the
// account password of such an account is refused with ErrAppPasswordRequired;
// that answer is only given when the password was right, so it tells nothing
// to someone who does not know it. Accounts on sign-in v2 accept app
// passwords only over protocols; anything else is ErrInvalidCredentials,
// counted and timed like a wrong password of an unknown account.
func (s *Service) authenticate(ctx context.Context, actor, login string, cr Credentials, ip, ua string) (_ *store.User, mfa bool, _ error) {
	password := cr.Password
	ev := LoginEvent{Login: login, Protocol: actor, UserAgent: ua}
	b := loginBuckets(s.foldLogin(login), ip)
	ids, err := s.reserve(ctx, check{b.pair, s.opts.PerClientAccount, false}, check{b.client, s.opts.PerClient, false})
	if err != nil {
		var rl *RateLimitedError
		if errors.As(err, &rl) {
			ev.Reason = "rate_limited"
			s.emitLogin(ev)
		}
		return nil, false, err
	}
	fail := func(u *store.User) (*store.User, bool, error) { // the reserved events stay: one failure recorded
		if ev.Reason == "" {
			ev.Reason = "invalid_credentials"
		}
		if u != nil {
			s.audit(ctx, store.AuditEntry{UserID: u.ID, Actor: actor, Action: "auth.login_failed"})
			ev.UserID = u.ID
		}
		s.emitLogin(ev)
		return nil, false, ErrInvalidCredentials
	}
	abort := func(err error) (*store.User, bool, error) { // no guess was evaluated
		s.release(ids)
		var rl *RateLimitedError
		if errors.As(err, &rl) && rl != ErrBusy {
			ev.Reason = "rate_limited"
			s.emitLogin(ev)
		}
		return nil, false, err
	}

	// The cost of a guess depends on the credentials alone, never on the
	// account (unknown, v1 or v2), so response time tells nothing: a
	// password costs one Argon2id (the real hash of a v1 account, a dummy
	// one otherwise), an auth key alone one SHA-256.
	dummyWork := func() error {
		if password == "" {
			checkVerifier(cr.AuthKey, dummyVerifier[:])
			return nil
		}
		_, _, err := VerifyPasswordContext(ctx, dummyHash(), password)
		return err
	}

	u, err := s.ResolveLogin(ctx, login, actor == "web")
	if errors.Is(err, store.ErrNotFound) {
		if actor != "web" && s.opts.DisableAccountPasswordForProtocols {
			return fail(nil) // as for an account: refused before any check
		}
		// The per-account backoff, as for an account that exists.
		more, err := s.reserve(ctx, check{ghostBucket(s.foldLogin(login)), s.opts.PerAccount, true})
		if err != nil {
			return abort(err)
		}
		ids = append(ids, more...)
		if err := dummyWork(); err != nil {
			return abort(err)
		}
		return fail(nil)
	} else if err != nil {
		return abort(err)
	}
	ev.UserID = u.ID

	ok := false
	if actor != "web" && looksLikeAppPassword(password) {
		ap, err := s.st.AppPasswordByHash(ctx, u.ID, HashAppPassword(password))
		switch {
		case err == nil && !ap.Allows(actor):
			// An app password made for other protocols (only calendars,
			// say): answered, counted and timed like a wrong password, so
			// it opens nothing here. The reason shows in the sign-in log
			// only.
			ev.Reason = "app_password_scope"
		case err == nil:
			ok, ev.Method = true, "app_password"
			if s.now().Sub(ap.LastUsedAt) > time.Minute {
				_ = s.st.TouchAppPassword(ctx, ap.ID)
			}
		case !errors.Is(err, store.ErrNotFound):
			return abort(err)
		}
	}
	client := ClientKey(ip)
	var knownAt time.Time
	if !ok {
		if actor != "web" && s.opts.DisableAccountPasswordForProtocols {
			return fail(u)
		}
		// Account password or auth key: the per-account buckets apply unless
		// this client has logged in to the account before. The backoff
		// counts per login name; the account-wide one only stops a
		// guesser who spreads over many names.
		knownAt = s.known.at(u.ID, client)
		if u.PasswordChangeRequired() && knownAt.Before(u.PasswordChangeRequiredAt) {
			// A reset by someone else forgets the clients known before it,
			// also when it was made in another process (the CLI).
			s.known.forgetUser(u.ID)
			knownAt = time.Time{}
		}
		if s.now().Sub(knownAt) >= knownClientTTL {
			more, err := s.reserve(ctx, check{accountLoginBucket(u.ID, s.foldLogin(login)), s.opts.PerAccount, true},
				check{accountBucket(u.ID), accountWide(s.opts.PerAccount), true})
			if err != nil {
				return abort(err)
			}
			ids = append(ids, more...)
		}
		switch {
		case u.AuthVersion >= 2 && actor != "web":
			// Sign-in v2 (docs/E2EE.md): the server has nothing left to check
			// an account password against, and must never derive the
			// browser's keys from one. Anything but an app password fails
			// like a wrong password of an unknown account: counted, delayed
			// and with the same Argon2id cost, so a protocol login does not
			// tell whether an account exists or is on v2.
			if err := dummyWork(); err != nil {
				return abort(err)
			}
		case u.AuthVersion >= 2:
			// A password along with the auth key (a client that took this
			// account for v1) pays the Argon2id an unknown login pays.
			if password != "" {
				if err := dummyWork(); err != nil {
					return abort(err)
				}
			}
			ok = checkVerifier(cr.AuthKey, u.AuthVerifier)
		case password == "" && actor == "web":
			// An auth key alone for an account still on v1: the browser sends
			// the password once more, with the auth key, to switch. The
			// reserved attempts stay counted (docs/E2EE.md, residual oracle).
			ev.Reason = "password_required"
			s.emitLogin(ev)
			return nil, false, ErrPasswordRequired
		case password == "":
		default:
			var rehash bool
			ok, rehash, err = VerifyPasswordContext(ctx, u.PasswordHash, password)
			if err != nil {
				return abort(err)
			}
			if !fullCostHash(u.PasswordHash) {
				// An imported hash ($6$, bcrypt) or an older, cheaper
				// Argon2id profile answers in a fraction of the dummy
				// check: right or wrong, the guess pays that check too, so
				// response time does not tell that the account exists
				// (audit: timing oracle over IMAP/SMTP/DAV).
				if err := dummyWork(); err != nil {
					return abort(err)
				}
			}
			if ok && rehash && !NeedsSwitch(u, cr) {
				s.upgradeHash(ctx, u, password)
			}
		}
	}
	if !ok || u.Status != store.UserActive {
		if ok {
			ev.Reason = "suspended"
		}
		return fail(u)
	}
	if actor != "web" && u.PasswordChangeRequired() {
		// A reset by someone else (docs/E2EE.md): until the user set their
		// own password, no mail app signs in. The answer, its cost and its
		// count are those of a wrong password, so it tells nothing, not even
		// to whoever knows the password.
		ev.Reason = "password_change_required"
		return fail(u)
	}
	if actor != "web" {
		// Mail apps off (zero-access storage, docs/E2EE.md): no protocol
		// login at all. Like app_password_required below, the right
		// credentials are not counted as a wrong guess.
		on, err := s.st.MailApps(ctx, u.ID)
		if err != nil {
			return abort(err)
		}
		if !on {
			s.release(ids)
			ev.Reason = "mail_apps_off"
			s.audit(ctx, store.AuditEntry{UserID: u.ID, Actor: actor, Action: "auth.login_failed", Detail: map[string]any{"reason": ev.Reason}})
			s.emitLogin(ev)
			return nil, false, ErrMailAppsOff
		}
	}
	if ev.Method != "app_password" {
		if mfa, err = s.MFAEnabled(ctx, u.ID); err != nil {
			return abort(err)
		}
		if mfa && actor != "web" {
			// The right password, but on its own it no longer opens the mailbox.
			// Not a wrong guess: the reserved attempts are taken back, so a mail
			// client that keeps retrying does not lock out the app password the
			// user is about to give it.
			s.release(ids)
			ev.Reason = "app_password_required"
			s.audit(ctx, store.AuditEntry{UserID: u.ID, Actor: actor, Action: "auth.login_failed", Detail: map[string]any{"reason": ev.Reason}})
			s.emitLogin(ev)
			return nil, false, ErrAppPasswordRequired
		}
	}
	s.release(ids)
	ev.UserID, ev.Success, ev.Reason = u.ID, true, ""
	if ev.Method == "" {
		ev.Method = "password"
	}
	if !mfa { // with 2FA the sign-in is reported when the second step ends
		s.emitLogin(ev)
	}
	s.mem.clear(b.pair)
	// A Tor circuit is no device: it ends with the visit, and tor numbers
	// circuits afresh after a restart, so another visitor could get the id.
	if s.now().Sub(knownAt) > time.Hour && !IsOnionClient(client) {
		s.known.touch(u.ID, client, s.now())
	}
	return u, mfa, nil
}

// upgradeHash replaces a legacy or weak hash after a successful login. It
// does not change the auth epoch: the password is the same.
func (s *Service) upgradeHash(ctx context.Context, u *store.User, password string) {
	h, err := HashPasswordContext(ctx, password)
	if err != nil {
		return
	}
	if err := s.st.UpgradeUserPasswordHash(ctx, u.ID, u.PasswordHash, h); err != nil {
		s.log.Warn("password hash upgrade failed", "user", u.ID, "err", err)
	} else {
		s.log.Info("upgraded password hash to argon2id", "user", u.ID)
	}
}

// SetPassword validates and stores a new password (the user's own change, or
// their reset by email link through ResetPassword). It bumps the auth epoch, so open IMAP sessions end, and ends
// the user's web sessions except keepSessionID ("" ends all).
//
// Every app password goes too, with its key slot, in the same transaction
// (revokeAppPasswords): a password change is what a user does when someone
// else may know the password, and that person may have made one, which signs
// in without the second factor and opens the mailbox through its own slot.
// Mail apps need a new app password afterwards. The switch of an account to
// sign-in v2 at a sign-in is no change and keeps them (keyring.Service.SwitchV2).
//
// It is the user's own password: a "password change required" state left by
// a reset by someone else ends (clearRequired).
func (s *Service) SetPassword(ctx context.Context, userID int64, password, keepSessionID string) error {
	return s.setPassword(ctx, userID, password, keepSessionID, revokeAppPasswords(ctx, userID))
}

// setPassword is SetPassword with what else goes in its transaction (also).
func (s *Service) setPassword(ctx context.Context, userID int64, password, keepSessionID string, also ...func(tx *store.Tx) error) error {
	if err := ValidatePassword(password); err != nil {
		return err
	}
	h, err := HashPasswordContext(ctx, password)
	if err != nil {
		return err
	}
	var cleared bool
	also = append(also[:len(also):len(also)], s.clearRequired(ctx, userID, &cleared))
	if err := s.st.ChangeUserPassword(ctx, userID, h, keepSessionID, also...); err != nil {
		return err
	}
	s.afterClear(userID, cleared)
	return nil
}

// revokeAppPasswords is the write that ends every app password of the user
// (and, by trigger, its key slot) at the user's own password change. The
// change bumps the auth epoch in the same transaction, so mail apps signed
// in with one end at once.
func revokeAppPasswords(ctx context.Context, userID int64) func(tx *store.Tx) error {
	return func(tx *store.Tx) error { return tx.DeleteAppPasswords(ctx, userID) }
}

// revokeAll is the write of the account-recovery reset: every app password
// and web session goes (store.Tx.RevokeAllCredentials), in the transaction
// that sets the password, so the new password never stands next to
// credentials made with the old one.
func revokeAll(ctx context.Context, userID int64) func(tx *store.Tx) error {
	return func(tx *store.Tx) error { return tx.RevokeAllCredentials(ctx, userID) }
}

// clearRequired is the write that ends "password change required" at the
// user's own password change or reset by email link (docs/E2EE.md, "Reset
// by someone else"); cleared reports whether it was set.
func (s *Service) clearRequired(ctx context.Context, userID int64, cleared *bool) func(tx *store.Tx) error {
	return func(tx *store.Tx) error {
		var err error
		*cleared, err = tx.ClearPasswordChangeRequired(ctx, userID)
		return err
	}
}

// afterClear forgets the clients known to the account once the restricted
// state ended: whoever signed in with the password someone else set must
// not keep the exemption from the per-account limit.
func (s *Service) afterClear(userID int64, cleared bool) {
	if cleared {
		s.known.forgetUser(userID)
		s.log.Info("password change after a reset by someone else: account no longer restricted", "user", userID)
	}
}

// SetAuthV2 stores a new v2 credential (salt, KDF, sha256 of the auth key)
// instead of a password hash: a password change or a reset made in the
// browser (a password someone else set goes through
// keyring.Service.ResetByOther, which writes store.Tx.SetAuthV2 itself). It
// ends "password change required", as SetPassword does. Like
// SetPassword it bumps the auth epoch, ends the user's web sessions except
// keepSessionID and revokes every app password with its key slot. The also
// functions run in the same transaction (the key slots re-wrapped under the
// new password, keyring.Service.PasswordSlots).
func (s *Service) SetAuthV2(ctx context.Context, userID int64, salt []byte, kdf string, verifier []byte, keepSessionID string,
	also ...func(tx *store.Tx) error) error {
	var cleared bool
	clear := s.clearRequired(ctx, userID, &cleared)
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		if err := tx.SetAuthV2(ctx, userID, salt, kdf, verifier, keepSessionID); err != nil {
			return err
		}
		if err := revokeAppPasswords(ctx, userID)(tx); err != nil {
			return err
		}
		for _, f := range also {
			if err := f(tx); err != nil {
				return err
			}
		}
		return clear(tx)
	})
	if err == nil {
		s.afterClear(userID, cleared)
	}
	return err
}

// ResetAuthV2 is ResetPassword for sign-in v2.
func (s *Service) ResetAuthV2(ctx context.Context, userID int64, salt []byte, kdf string, verifier []byte, also ...func(tx *store.Tx) error) error {
	also = append(also[:len(also):len(also)], revokeAll(ctx, userID))
	if err := s.SetAuthV2(ctx, userID, salt, kdf, verifier, "", also...); err != nil {
		return err
	}
	s.known.forgetUser(userID)
	return nil
}

// ResetPassword is the account-recovery reset: besides setting the password
// it revokes every app password, web session and remembered client, since
// whoever had the old credentials may have created them. The credentials go
// in the transaction that sets the password: had they gone in a second one
// that failed, the reset would have left the app passwords valid.
func (s *Service) ResetPassword(ctx context.Context, userID int64, password string) error {
	if err := s.setPassword(ctx, userID, password, "", revokeAll(ctx, userID)); err != nil {
		return err
	}
	s.known.forgetUser(userID)
	return nil
}

// ---------------------------------------------------------------- web sessions

// Client describes the remote end of a login. IP feeds the in-memory rate
// limits only: it is never stored, logged or published.
type Client struct {
	IP        string
	UserAgent string
	// Host is the Host header of the request: the web host the user is on,
	// which decides the passkeys that can be used (see passkey.go).
	Host string
}

// Login verifies the login identifier (see ResolveLogin: the account number,
// or the email address while SettingWebEmailLogin is on) + account password
// and opens a web session. token is the cookie value; only its hash is
// stored.
//
// If the account has two-factor authentication on, no session is opened:
// the error is a *MFARequiredError whose challenge the caller hands to the
// client (HTTP 200), and the sign-in continues with CompleteMFA or
// CompleteMFAPasskey. Every caller gets this behaviour, including the ones
// that sign a user in right after a password reset.
func (s *Service) Login(ctx context.Context, login, password string, c Client) (token string, sess *store.Session, u *store.User, err error) {
	return s.LoginWith(ctx, login, Credentials{Password: password}, c)
}

// Credentials is what a web sign-in presents (docs/E2EE.md, sign-in v2): the
// auth key of a v2 account; the password of a v1 account, with the auth key
// too when the browser can switch the account to v2 (the caller does that
// once the sign-in is complete, see NeedsSwitch).
type Credentials struct {
	Password string
	AuthKey  []byte
}

// NeedsSwitch reports whether a sign-in of u with cr should move the account
// to sign-in v2 now.
func NeedsSwitch(u *store.User, cr Credentials) bool {
	return u != nil && u.AuthVersion < 2 && cr.Password != "" && len(cr.AuthKey) == 32
}

// LoginWith is Login with v2 credentials.
func (s *Service) LoginWith(ctx context.Context, login string, cr Credentials, c Client) (token string, sess *store.Session, u *store.User, err error) {
	u, mfa, err := s.authenticate(ctx, "web", login, cr, c.IP, c.UserAgent)
	if err != nil {
		return "", nil, nil, err
	}
	if mfa {
		ch, err := s.startMFA(ctx, u, c)
		if err != nil {
			return "", nil, nil, err
		}
		return "", nil, nil, &MFARequiredError{Challenge: *ch, User: u}
	}
	if token, sess, err = s.openSession(ctx, u, c); err != nil {
		return "", nil, nil, err
	}
	s.audit(ctx, store.AuditEntry{UserID: u.ID, Actor: "web", Action: "auth.login"})
	return token, sess, u, nil
}

// openSession creates the web session of an authenticated user.
func (s *Service) openSession(ctx context.Context, u *store.User, c Client) (token string, sess *store.Session, err error) {
	if token, err = randomToken(32); err != nil {
		return "", nil, err
	}
	csrf, err := randomToken(32)
	if err != nil {
		return "", nil, err
	}
	now := s.now()
	ua := c.UserAgent
	if len(ua) > 300 {
		ua = ua[:300]
	}
	sess = &store.Session{ID: tokenID(token), UserID: u.ID, CSRFToken: csrf, CreatedAt: now,
		ExpiresAt: s.sessionExpiry(now, now), LastSeenAt: now, UserAgent: ua}
	if err := s.st.CreateSession(ctx, sess); err != nil {
		return "", nil, err
	}
	_ = s.st.TouchUserLogin(ctx, u.ID)
	return token, sess, nil
}

// Session resolves a cookie token to its user. It slides the expiry forward
// (at most one write per session every few minutes), but never past
// SessionMaxAge after the session was created.
func (s *Service) Session(ctx context.Context, token string) (*store.User, *store.Session, error) {
	return s.session(ctx, token, true)
}

// Peek is Session without sliding the expiry: for looking at a session the
// request does not act as (the other accounts signed in in the same
// browser, httpapi accounts.go), so that looking never keeps an idle
// session alive.
func (s *Service) Peek(ctx context.Context, token string) (*store.User, *store.Session, error) {
	return s.session(ctx, token, false)
}

func (s *Service) session(ctx context.Context, token string, touch bool) (*store.User, *store.Session, error) {
	if token == "" {
		return nil, nil, ErrNoSession
	}
	sess, err := s.st.SessionByID(ctx, tokenID(token))
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil, ErrNoSession
	} else if err != nil {
		return nil, nil, err
	}
	now := s.now()
	if !now.Before(sess.CreatedAt.Add(SessionMaxAge)) {
		// Sessions from before the cap may still carry a later expiry.
		if err := s.st.DeleteSession(ctx, sess.ID); err != nil {
			s.log.Warn("expired session delete failed", "err", err)
		}
		return nil, nil, ErrNoSession
	}
	u, err := s.st.UserByID(ctx, sess.UserID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && u.Status != store.UserActive) {
		return nil, nil, ErrNoSession
	} else if err != nil {
		return nil, nil, err
	}
	if touch && now.Sub(sess.LastSeenAt) > 5*time.Minute {
		sess.LastSeenAt, sess.ExpiresAt = now, s.sessionExpiry(sess.CreatedAt, now)
		if err := s.st.TouchSession(ctx, sess.ID, sess.ExpiresAt); err != nil {
			s.log.Warn("session touch failed", "err", err)
		}
	}
	return u, sess, nil
}

// Logout ends the session identified by the cookie token.
func (s *Service) Logout(ctx context.Context, token string) error {
	if token == "" {
		return errNoToken
	}
	return s.st.DeleteSession(ctx, tokenID(token))
}

// ---------------------------------------------------------------- IMAP / SMTP

// AuthenticateProtocol verifies a login from a mail client. proto is "imap",
// "smtp" or "dav" (audit only). login is the email address (ResolveLogin).
// The password may be an app password or, unless disabled, the account
// password. Suspended accounts always fail. ip feeds the in-memory limits
// only.
//
// Accounts with two-factor authentication accept app passwords only: the
// right account password yields ErrAppPasswordRequired, which wraps
// ErrInvalidCredentials (treat it as a failed login) and should be shown to
// the client as AppPasswordRequiredMessage. Sessions
// that outlive the login must compare the returned User.AuthEpoch with
// Store.AuthState and end when it changed.
func (s *Service) AuthenticateProtocol(ctx context.Context, proto, login, password, ip string) (*store.User, error) {
	u, _, err := s.authenticate(ctx, proto, login, Credentials{Password: password}, ip, "")
	return u, err
}

// CreateAppPassword generates a credential for a mail client. plain is shown
// to the user exactly once. scopes names the protocols it signs in to
// (store.AppScopes); none given means all of them.
func (s *Service) CreateAppPassword(ctx context.Context, userID int64, name string, scopes ...string) (plain string, ap *store.AppPassword, err error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 {
		return "", nil, fmt.Errorf("%w: app password name", store.ErrInvalid)
	}
	plain, hash, err := GenerateAppPassword()
	if err != nil {
		return "", nil, err
	}
	ap, err = s.st.CreateAppPassword(ctx, userID, name, hash, scopes...)
	if err != nil {
		return "", nil, err
	}
	s.audit(ctx, store.AuditEntry{UserID: userID, Actor: "web", Action: "apppassword.create", Target: name,
		Detail: map[string]any{"scopes": ap.Scopes}})
	return plain, ap, nil
}

func (s *Service) audit(ctx context.Context, e store.AuditEntry) {
	if err := s.st.Audit(ctx, e); err != nil {
		s.log.Warn("audit write failed", "action", e.Action, "err", err)
	}
}
