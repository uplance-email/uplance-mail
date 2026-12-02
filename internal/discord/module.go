// Package discord links an Uplance account to a Discord account and gives
// the linked member roles on the community server ("guild"): "Verified" for
// every linked account, "Early Adopter" for the first N accounts ever
// created here, and the team roles after users.staff_role (store/staff.go):
// "Team" for owner and admin, "Moderator", "Support". Owner: the discord
// feature, together with web/src/features/settings (DiscordSection on
// /settings/account) and web/src/features/admin/discord (/admin/discord).
//
// Privacy: the only thing stored is the Discord user id (discord_links; and
// beside it the Uplance staff role its roles were last matched to). No
// username (fetched through the bot when the settings page asks, cached in
// memory for 10 minutes, a failed lookup for 1 minute), no token (the user's access token lives for the
// callback only and is revoked right after), no address is ever sent to
// Discord. Audit entries name the Uplance user only. Discord learns that the
// person has an Uplance account (the visible role), nothing else.
//
// OAuth2 authorization code flow, Discord as a confidential client:
//
//	POST   /api/account/discord/start  user: → {url} (scopes identify guilds.join, prompt=consent;
//	                                   state: 256 random bits, bound to the session, 10 minutes, single use)
//	GET    /api/discord/callback       public (the session middleware still runs, restricted sessions
//	                                   count as signed out): ?code&state → 303 /settings/account?discord=linked
//	                                   or ?discord=error&reason=state|session|denied|unavailable|discord|taken|join|rate|server
//	GET    /api/account/discord        user: {available, linked, username, linkedAt, roles}
//	DELETE /api/account/discord        user: → 204 (roles taken back, link deleted)
//	GET    /api/admin/discord          admin: configuration, the number of links (no list), role ids, last sync
//	PUT    /api/admin/discord          admin: {enabled, roleVerified, roleEarlyAdopter, earlyAdopterCount,
//	                                   roleTeam, roleModerator, roleSupport}
//	POST   /api/admin/discord/sync     admin: → 202, roles are matched to the rules in the background
//
// The callback exchanges the code at discord.com, reads /users/@me, adds the
// user to the guild (PUT /guilds/{g}/members/{id} with their access token and
// the bot token) and gives the roles (PUT …/roles/{role}, bot token). One
// Discord account per Uplance account: a Discord id linked elsewhere is
// refused (reason "taken").
//
// Every end of a link (the route, account deletion through any path by
// ON DELETE CASCADE, a relink) queues the Discord id in discord_unlinks (a
// trigger); the worker takes the roles back and drops the row. A daily
// resync, and one after every settings change, makes the roles of all
// linked members match the rules; a member who left the guild is skipped.
// Every five minutes the role check (audit.go) reads the guild's member list
// and corrects roles changed by hand on Discord: a linked member gets
// exactly the roles of the rules, a member who is not linked loses every
// managed role (never the guild's owner, never a bot). It needs the bot's
// Server Members Intent.
//
// Team roles: the feature only ever gives or takes the five role ids of the
// settings (and retired ones), never another role. A staff role counts
// while the account is active (a suspended staff member loses the Discord
// role) and the staff two-factor rule lets the member in (with
// auth.require_2fa_admins on, only with 2FA; staffSQL).
// discord_links.staff_synced keeps the staff role a member's roles were
// last matched to; store.EventRoleChanged wakes the worker, which matches
// every linked member whose staff role differs from it, and so does every
// minute's tick: a change the bus did not deliver (an overflow, the CLI
// while the server was down, 2FA turned on or off, the 2FA rule switched)
// still reaches Discord. A member Discord
// refuses waits (back-off), and the refusal is shown on the admin page. The
// bot can only manage roles below its own (403, code 50013 otherwise).
//
// Early adopters: the rank of an account is its users.id (AUTOINCREMENT:
// monotonic, never reused, so deleted accounts keep their slot) minus the
// accounts before it that are not people (discord_excluded: support and
// DMARC report mailboxes, role mailboxes such as postmaster@ whose local part
// is a reserved name). Rank ≤ discord.early_adopter_count (default 100).
//
// Environment: UPLANCEMAIL_DISCORD_CLIENT_ID, UPLANCEMAIL_DISCORD_CLIENT_SECRET,
// UPLANCEMAIL_DISCORD_BOT_TOKEN, UPLANCEMAIL_DISCORD_GUILD_ID (and the public
// URL: the redirect URI is <PUBLIC_URL>/api/discord/callback). Settings:
// discord.enabled, discord.role_verified, discord.role_early_adopter,
// discord.early_adopter_count, discord.role_team, discord.role_moderator,
// discord.role_support. Secrets are never logged, stored or returned.
package discord

import (
	"context"
	"embed"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/events"
	"uplancemail/internal/store"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Environment variables.
const (
	EnvClientID     = "UPLANCEMAIL_DISCORD_CLIENT_ID"
	EnvClientSecret = "UPLANCEMAIL_DISCORD_CLIENT_SECRET"
	EnvBotToken     = "UPLANCEMAIL_DISCORD_BOT_TOKEN"
	EnvGuildID      = "UPLANCEMAIL_DISCORD_GUILD_ID"
)

// Instance settings.
const (
	SettingEnabled       = "discord.enabled"             // "1" = users may link
	SettingRoleVerified  = "discord.role_verified"       // role id, "" = none
	SettingRoleEarly     = "discord.role_early_adopter"  // role id, "" = none
	SettingEarlyCount    = "discord.early_adopter_count" // N, default 100
	SettingRoleTeam      = "discord.role_team"           // role id for owner and admin, "" = none
	SettingRoleModerator = "discord.role_moderator"      // role id, "" = none
	SettingRoleSupport   = "discord.role_support"        // role id, "" = none
	settingLastSync      = "discord.last_sync"           // JSON syncResult
	settingRoleError     = "discord.role_error"          // JSON roleError, "" = none
)

// DefaultEarlyCount is the number of early adopters while the setting is unset.
const DefaultEarlyCount = 100

// CallbackPath is the fixed redirect path registered at Discord.
const CallbackPath = "/api/discord/callback"

const (
	stateTTL      = 10 * time.Minute
	maxStates     = 10000
	statesPerUser = 3 // live states of one user; a new start drops the oldest
	nameTTL       = 10 * time.Minute
	nameFailTTL   = time.Minute // a failed username lookup is not repeated before this
	maxNames      = 2000
	syncEvery     = 24 * time.Hour
	unlinkAfter   = 7 * 24 * time.Hour // a role removal Discord keeps refusing is given up after this
	unlinkRetry   = time.Minute        // first back-off of a refused removal, doubled each time
	unlinkMaxWait = 6 * time.Hour      // the longest back-off
	staffBuffer   = 1024               // events: the watcher only filters, so it keeps up
)

// Test hooks (export_test.go).
var (
	testLog  slog.Handler
	pace     = 250 * time.Millisecond // between calls of a resync (Discord's rate limits)
	tickTime = time.Minute
)

// config is the environment, read once.
type config struct {
	clientID, clientSecret, botToken, guildID string
	redirectURI                               string
	offline                                   bool
	missing                                   []string // variables not set
	problems                                  []string // set but invalid
}

func (c *config) ok() bool { return len(c.missing) == 0 && len(c.problems) == 0 }

func loadConfig(a *app.App) *config {
	get := func(k string) string { return strings.TrimSpace(a.Cfg.Getenv(k)) }
	c := &config{clientID: get(EnvClientID), clientSecret: get(EnvClientSecret), botToken: get(EnvBotToken),
		guildID: get(EnvGuildID), offline: a.Cfg.Offline()}
	for _, v := range []struct{ name, val string }{{EnvClientID, c.clientID}, {EnvClientSecret, c.clientSecret},
		{EnvBotToken, c.botToken}, {EnvGuildID, c.guildID}} {
		if v.val == "" {
			c.missing = append(c.missing, v.name)
		}
	}
	if c.clientID != "" && !snowflake(c.clientID) {
		c.problems = append(c.problems, EnvClientID+" is not a Discord id")
	}
	if c.guildID != "" && !snowflake(c.guildID) {
		c.problems = append(c.problems, EnvGuildID+" is not a Discord id")
	}
	if pub := strings.TrimSuffix(a.Cfg.PublicURL, "/"); pub == "" {
		c.problems = append(c.problems, "UPLANCEMAIL_PUBLIC_URL is not set")
	} else {
		c.redirectURI = pub + CallbackPath
	}
	return c
}

func init() {
	app.Register(app.Module{
		Name:       "discord",
		Migrations: app.SubFS(migrationsFS, "migrations"),
		Init: func(a *app.App) error {
			s := newService(a)
			services.Store(a, s)
			s.routes()
			return nil
		},
		Start: func(ctx context.Context, a *app.App) error {
			if v, ok := services.Load(a); ok {
				v.(*service).start(ctx)
			}
			return nil
		},
		Stop: func(ctx context.Context) error { return nil },
	})
}

// services maps each running app to its service (tests run several servers).
var services sync.Map

type pendingState struct {
	userID    int64
	sessionID string
	// slot is the browser's account slot that started the link
	// (internal/httpapi accounts.go): Discord's redirect back cannot name
	// it, so the callback checks that slot's session.
	slot    int
	expires time.Time
	seq     uint64 // order of creation (the clock may not tell two apart)
}

type cachedName struct {
	name  string // "" = the lookup failed
	until time.Time
}

// lookup is a username lookup in flight; concurrent askers wait for it.
type lookup struct {
	done chan struct{}
	name string
}

type service struct {
	a   *app.App
	st  *store.Store
	log *slog.Logger
	cfg *config
	cl  *client
	now func() time.Time
	// skew (ns) is added to the clock (tests).
	skew atomic.Int64

	mu      sync.Mutex
	states  map[string]pendingState
	seq     uint64 // last pendingState.seq
	names   map[string]cachedName
	lookups map[string]*lookup // username lookups in flight, by Discord id

	kick    chan struct{}
	syncing atomic.Bool
	// staffKick wakes the worker for the members whose staff role changed;
	// staffWait (guarded by mu) holds the ones Discord refused, by user id.
	staffKick chan struct{}
	staffWait map[int64]retry
	// linkedErr, when set, fails every link lookup of linked (tests).
	linkedErr atomic.Pointer[error]
}

// retry is the back-off of one member's staff role sync.
type retry struct {
	attempts int
	next     time.Time
}

func newService(a *app.App) *service {
	log := a.Log
	if testLog != nil {
		log = slog.New(testLog)
	}
	cfg := loadConfig(a)
	s := &service{a: a, st: a.Store, log: log.With("pkg", "discord"), cfg: cfg, cl: newClient(cfg),
		states: map[string]pendingState{}, names: map[string]cachedName{}, lookups: map[string]*lookup{},
		kick: make(chan struct{}, 1), staffKick: make(chan struct{}, 1), staffWait: map[int64]retry{}}
	s.now = func() time.Time { return time.Now().Add(time.Duration(s.skew.Load())) }
	s.cl.now = s.now
	return s
}

// start runs the worker: queued role removals and staff role changes every
// minute, the role check against the guild's member list every five minutes
// (audit.go), the daily resync, a resync whenever requested (kick), and the
// staff roles of a member whose role changed (staffKick, from the event
// watcher). Both goroutines end with ctx.
func (s *service) start(ctx context.Context) {
	if s.cfg.ok() && s.a.Bus != nil {
		// Subscribed before Start returns, so no change made later is missed.
		sub := s.a.Bus.SubscribeAll(staffBuffer)
		s.a.Go("discord-events", func() error {
			defer sub.Close()
			s.watchEvents(ctx, sub)
			return nil
		})
	}
	s.a.Go("discord", func() error {
		t := time.NewTicker(tickTime)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-s.kick:
				s.resync(ctx)
			case <-s.staffKick:
				s.syncStaff(ctx)
			case <-t.C:
				s.processUnlinks(ctx, "")
				s.syncStaff(ctx)
				if s.syncDue(ctx) {
					s.resync(ctx)
				} else if s.auditDue(ctx) {
					s.checkRoles(ctx)
				}
			}
		}
	})
}

// watchEvents wakes the worker when a staff role changed. Every event of
// every user passes here, so it only filters and never calls Discord (the
// worker does, rate limits and back-off included). Events lost to an
// overflow may have been role changes: the worker looks anyway, which costs
// one query (it compares with discord_links.staff_synced).
func (s *service) watchEvents(ctx context.Context, sub *events.Subscription) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-sub.C:
			if !ok {
				return
			}
			overflow := sub.Overflowed()
			if ev.Type == store.EventRoleChanged && ev.UserID > 0 {
				// A new change is tried at once, even while an earlier
				// refusal of the same member waits.
				s.mu.Lock()
				delete(s.staffWait, ev.UserID)
				s.mu.Unlock()
			} else if !overflow {
				continue
			}
			select {
			case s.staffKick <- struct{}{}:
			default:
			}
		}
	}
}

// requestSync asks the worker for a resync (at most one waits).
func (s *service) requestSync() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}
