// Package support is the support desk: mail to the support addresses becomes
// tickets, the team answers them on /admin/support, users write and follow
// their requests on /help, and the help articles (FAQ) live here too.
// Owner: the support feature, together with web/src/features/admin/support
// and web/src/features/help.
//
// Tickets are business data that the team reads. They are stored readable
// in this module's tables and never sealed (docs/E2EE.md, "Support"): mail
// to a support address is taken by delivery.Intake before any mailbox, and
// an account with such an address is never keyed (keyring.ExemptDMARC).
// Mail still passes every inbound check first; spam becomes a ticket with
// the status "spam" (hidden, no notification) so a false positive can be
// rescued. Mail with a null sender or Auto-Submitted is only kept when it
// threads into a ticket (as a "system" entry: bounces of our replies).
//
// Threading (intake.go): a message joins an existing ticket when
//  1. References/In-Reply-To name one of our replies' Message-IDs
//     (<support.<id>.<token>.<random>@host>), or
//  2. it is addressed to support+<id>-<token>@domain (our replies' Reply-To
//     and envelope sender, so bounces thread too), or
//  3. the subject carries "[#<id>]", the sender is the ticket's requester and
//     the From is verified (DMARC pass).
//
// Otherwise it opens a new ticket. The token is random per ticket. Spam never
// joins an existing ticket. Every customer message records whether its From
// was verified; the team sees "sender not verified" on those that were not.
//
// Notices of illegal content (report.go): the public form on /melden files
// a ticket with the category illegal_content (users may pick it in the app
// too) and priority high, which leads the open list. The notifier gets a
// receipt at once and, later, the team's decision; both thread like
// replies. A CSAM notice may be anonymous (no requester, nothing mailed).
// The form is limited in memory per client (5/h) and in all (200/h).
//
// Limits: new tickets by mail per sender address (10/h) and per client IP
// (30/h, kept in memory only); over them the mail is deferred (451). All
// kept files together are capped by UPLANCEMAIL_SUPPORT_ATTACHMENT_QUOTA_MB
// (default 2048); over it, files are dropped with a note, the text is kept.
//
// Routes:
//
//	GET    /api/support/public                  public: FAQ (de, en) and the support address
//	POST   /api/support/report                  public: notice of illegal content (DSA Art. 16, report.go) → {id, receipt}
//	GET    /api/support/me                      user: {staff, address, categories}
//	GET    /api/support/tickets                 user: own tickets
//	POST   /api/support/tickets                 user: {subject, message, category} → new ticket (rate-limited)
//	GET    /api/support/tickets/{id}            user: own ticket, conversation without notes
//	POST   /api/support/tickets/{id}/messages   user: {message} → reply (rate-limited)
//	GET    /api/admin/support/tickets           staff: ?filter=open|waiting|solved|spam|mine|all&q=&limit=&cursor=
//	GET    /api/admin/support/tickets/{id}      staff: ticket, conversation, customer card; marks it read
//	PATCH  /api/admin/support/tickets/{id}      staff: {status?, assigneeId?, tags?, unread?}
//	POST   /api/admin/support/tickets/{id}/reply  staff: {message, status?} → mail from the support address
//	POST   /api/admin/support/tickets/{id}/notes  staff: {message} → internal note, never sent
//	POST   /api/admin/support/tickets/{id}/decision  staff: {decision, text, automated, status?} → decision notice (Art. 16(5))
//	GET    /api/admin/support/attachments/{id}  staff: download
//	GET    /api/admin/support/team              staff: people who may be assigned
//	GET    /api/admin/support/snippets          staff: canned responses
//	POST   /api/admin/support/snippets          staff: {title, body}
//	PUT    /api/admin/support/snippets/{id}     staff
//	DELETE /api/admin/support/snippets/{id}     staff
//	GET    /api/admin/support/faq               staff: all articles
//	POST   /api/admin/support/faq               staff: {titleDe, bodyDe, titleEn, bodyEn, position}
//	PUT    /api/admin/support/faq/{id}          staff
//	DELETE /api/admin/support/faq/{id}          staff
//	GET    /api/admin/support/settings          admin: {addresses, effective, fromName, discord, telegram}
//	PUT    /api/admin/support/settings          admin: {addresses?, fromName?}
//
// "Staff" = the team roles with store.PermSupport: support, admin and owner
// (store/staff.go; given on /admin/team). Their routes are Staff routes, so
// "auth.require_2fa_admins" holds for them too. A role change that takes the
// desk away unassigns the person's tickets (watchRoles). The old list of
// desk accounts (support_staff) became role support in migration 0004.
//
// Settings: support.addresses (JSON array; unset = support@uplance.cloud,
// support@casacloner.com and support@uplance.email where those domains exist
// here).
// Environment (all optional; notifications are off when unset):
// UPLANCEMAIL_SUPPORT_DISCORD_WEBHOOK, UPLANCEMAIL_SUPPORT_TELEGRAM_BOT_TOKEN,
// UPLANCEMAIL_SUPPORT_TELEGRAM_CHAT_ID. They carry only the ticket number, the
// subject (truncated), the category and a link: no body, no address. At most
// 6 per minute; the rest are announced in one summary message.
package support

import (
	"context"
	"embed"
	"encoding/json"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/events"
	"uplancemail/internal/keyring"
	"uplancemail/internal/store"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// EnvAttachmentQuotaMB overrides DefaultAttachmentQuotaMB (0 = keep no files).
const EnvAttachmentQuotaMB = "UPLANCEMAIL_SUPPORT_ATTACHMENT_QUOTA_MB"

// SettingAddresses holds the support addresses (JSON array).
const SettingAddresses = keyring.SupportAddressesSetting

// SettingFromName holds the display name of the team's replies
// (DefaultFromName when unset or empty).
const (
	SettingFromName = "support.from_name"
	DefaultFromName = "Uplance Support"
	maxFromName     = 100
)

// Statuses of a ticket.
const (
	StatusOpen    = "open"
	StatusWaiting = "waiting" // answered, waiting for the customer
	StatusSolved  = "solved"
	StatusSpam    = "spam"
)

// Kinds of conversation entries.
const (
	KindCustomer = "customer"
	KindStaff    = "staff"
	KindNote     = "note"   // internal, never sent, never shown to the customer
	KindSystem   = "system" // bounces and auto-replies that threaded in
)

// Categories a user may pick in the app ("" = none). CategoryIllegal is
// also what the public notice form (report.go) files under.
var Categories = []string{"account", "mail", "domains", "security", CategoryIllegal, "other"}

// CategoryIllegal marks a notice of illegal content (DSA Art. 16): such
// tickets get PriorityHigh and may receive a decision notice.
const CategoryIllegal = "illegal_content"

// Priorities of a ticket: high ones lead the open list.
const (
	PriorityNormal = 0
	PriorityHigh   = 1
)

func init() {
	var s *service
	var cancel context.CancelFunc
	app.Register(app.Module{
		Name:       "support",
		Migrations: app.SubFS(migrationsFS, "migrations"),
		Init: func(a *app.App) error {
			s = newService(a)
			current = s
			a.Delivery.SetIntake(s)
			s.routes()
			return nil
		},
		Start: func(ctx context.Context, a *app.App) error {
			ctx, cancel = context.WithCancel(ctx)
			sub := a.Bus.SubscribeAll(256)
			a.Go("support-roles", func() error { s.watchRoles(ctx, sub); return nil })
			a.Go("support-retention", func() error { s.runRetention(ctx); return nil })
			return nil
		},
		Stop: func(context.Context) error {
			if cancel != nil {
				cancel()
			}
			return nil
		},
	})
}

// current is the running service (one per process; tests start one at a time).
var current *service

type service struct {
	a      *app.App
	st     *store.Store
	log    *slog.Logger
	now    func() time.Time
	notify *notifier

	attachmentQuota int64 // bytes of files the desk keeps in total

	mu        sync.Mutex
	addrs     []string // effective support addresses (cached)
	addrsTill time.Time
}

func newService(a *app.App) *service {
	log := a.Log.With("pkg", "support")
	quota := int64(DefaultAttachmentQuotaMB)
	if n, err := strconv.ParseInt(strings.TrimSpace(a.Cfg.Getenv(EnvAttachmentQuotaMB)), 10, 64); err == nil && n >= 0 {
		quota = n
	}
	return &service{a: a, st: a.Store, log: log, now: time.Now, notify: newNotifier(a.Cfg.Getenv, a.Cfg.PublicURL, log),
		attachmentQuota: quota << 20}
}

// addrCacheTTL bounds how long a change of domains takes to reach Claims
// (a settings change applies at once).
const addrCacheTTL = time.Minute

// addresses returns the effective support addresses (lower case): the
// setting, or the defaults whose domain is a verified local domain.
func (s *service) addresses(ctx context.Context) []string {
	s.mu.Lock()
	if s.addrs != nil && s.now().Before(s.addrsTill) {
		a := s.addrs
		s.mu.Unlock()
		return a
	}
	s.mu.Unlock()
	addrs := s.loadAddresses(ctx)
	s.mu.Lock()
	s.addrs, s.addrsTill = addrs, s.now().Add(addrCacheTTL)
	s.mu.Unlock()
	return addrs
}

func (s *service) forgetAddresses() {
	s.mu.Lock()
	s.addrs = nil
	s.mu.Unlock()
}

// fromName is the display name of the team's replies.
func (s *service) fromName(ctx context.Context) string {
	v, ok, err := s.st.GetSetting(ctx, SettingFromName)
	if v = clip(oneLine(v), maxFromName); err != nil || !ok || v == "" {
		return DefaultFromName
	}
	return v
}

// configured returns the saved list and whether one is saved.
func (s *service) configured(ctx context.Context) ([]string, bool) {
	v, ok, err := s.st.GetSetting(ctx, SettingAddresses)
	if err != nil || !ok {
		return nil, false
	}
	var addrs []string
	if json.Unmarshal([]byte(v), &addrs) != nil {
		return nil, false
	}
	return addrs, true
}

func (s *service) loadAddresses(ctx context.Context) []string {
	list, ok := s.configured(ctx)
	if !ok {
		list = keyring.SupportDefaultAddresses
	}
	domains := map[string]bool{}
	if ds, err := s.st.ListDomains(ctx, 0); err == nil {
		for _, d := range ds {
			if d.Verified() {
				domains[d.Name] = true
			}
		}
	}
	out := []string{}
	for _, a := range list {
		local, domain, err := store.SplitAddress(a)
		if err != nil || !domains[domain] {
			continue
		}
		out = append(out, local+"@"+domain)
	}
	return out
}

// publicAddress is the address shown to visitors ("" if none).
func (s *service) publicAddress(ctx context.Context) string {
	if a := s.addresses(ctx); len(a) > 0 {
		return a[0]
	}
	return ""
}

// isSupportAddress reports whether addr (any case, +tag allowed) is a
// support address; base is the address without the tag, tag the tag.
func (s *service) isSupportAddress(ctx context.Context, addr string) (base, tag string, ok bool) {
	local, domain, err := store.SplitAddress(addr)
	if err != nil {
		return "", "", false
	}
	if i := strings.IndexByte(local, '+'); i >= 0 {
		local, tag = local[:i], local[i+1:]
	}
	base = local + "@" + domain
	for _, a := range s.addresses(ctx) {
		if a == base {
			return base, tag, true
		}
	}
	return "", "", false
}

// ---------------------------------------------------------------- access

// isStaff reports whether u works the support desk (store.PermSupport). For
// the signed-in user pass httpapi.UserFrom: it has no role while the 2FA
// rule for staff keeps them out; for any other account, its stored role.
func isStaff(u *store.User) bool {
	return u != nil && u.Can(store.PermSupport)
}

// watchRoles keeps tickets assigned only to people who work the desk: when
// a role change (store.EventRoleChanged) takes it away, their tickets go
// back to the shared list, as removing a desk account used to, instead of
// waiting under a name that can no longer open them. It sweeps every
// assignment, so it also catches up at start (roles changed with the CLI
// publish nothing) and after the bus dropped events.
func (s *service) watchRoles(ctx context.Context, sub *events.Subscription) {
	defer sub.Close()
	s.sweepAssignees(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-sub.C:
			if !ok {
				return
			}
			if sub.Overflowed() || ev.Type == store.EventRoleChanged {
				s.sweepAssignees(ctx)
			}
		}
	}
}

// sweepAssignees unassigns the tickets of accounts without a desk role
// (store.PermSupport: support, admin, owner, as in getTeam).
func (s *service) sweepAssignees(ctx context.Context) {
	var n int64
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE support_tickets SET assignee_id = NULL WHERE assignee_id IS NOT NULL
			AND assignee_id NOT IN (SELECT id FROM users WHERE staff_role IN ('support', 'admin', 'owner'))`)
		if err != nil {
			return err
		}
		n, _ = res.RowsAffected()
		return nil
	})
	switch {
	case err != nil && ctx.Err() == nil:
		s.log.Warn("cannot unassign the tickets of former desk staff", "err", err)
	case n > 0:
		s.log.Info("tickets of former desk staff unassigned", "tickets", n)
	}
}
