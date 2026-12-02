package domains

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"uplancemail/internal/auth"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// Domain administrators.
//
// A domain can have administrators besides its owner. Who grants: global
// admins on any domain (platform domains included), the owner of a user
// domain on that domain. A domain administrator may, on that domain only,
// list/create/update/suspend/delete mailboxes, reset their passwords, set
// quotas, manage aliases, forwards and the catch-all, and view (and re-check)
// the DNS status. A domain administrator never: verifies or deletes the
// domain, manages its administrators (except resigning), touches protected
// accounts (see protected) or aliases delivering to them, or exceeds the
// limits that apply on the domain:
//
//   - user domain: the owner's tier limits and storage pool, exactly as when
//     the owner acts (external forward targets must be confirmed by the owner
//     or by the acting administrator);
//   - platform domain: the platform tier (setting "domains.platform_admin_tier"
//     or UPLANCEMAIL_DOMAINS_PLATFORM_ADMIN_TIER, a tier name; default the
//     signup tier): its quota caps each mailbox, its mailbox limit
//     (domains_tier_limits) and MaxAliases cap what administrators created
//     on the domain, and new mailboxes get that tier. Reserved names are
//     refused.
//
// Nobody becomes an administrator without consent: adding someone sends an
// invitation that the invited account accepts or declines (invites.go).
// Access is looked up on every request, so a removal takes effect at once.
//
//	GET    /api/domains/{id}/admins              owner, global admin, domain admin (read only)
//	POST   /api/domains/{id}/admins              {email}  owner of a user domain, global admin: invites (invites.go)
//	DELETE /api/domains/{id}/admins/{uid}        owner, global admin; a domain admin may remove themselves
//	GET    /api/domains/{id}/limits              the limits that apply on the domain for the caller

// Roles of the caller on a domain (DomainDTO.Role).
const (
	RoleOwner  = "owner"  // owns the user domain
	RoleAdmin  = "admin"  // domain administrator
	RoleGlobal = "global" // global admin, neither owner nor domain admin
)

// maxAdminsPerDomain caps the administrators of one domain.
const maxAdminsPerDomain = 50

// grantLimit caps invitations per caller (RAM): the endpoint takes any
// address and answers alike for all of them, and the limit keeps it from
// being used to spam invitations or to probe in bulk.
var grantLimit = auth.Limit{Max: 20, Window: time.Hour}

// PlatformAdminTierSetting names the tier whose limits apply to domain
// administrators on platform domains (value: tier name).
const PlatformAdminTierSetting = "domains.platform_admin_tier"

// access is a caller's resolved right on a domain.
type access struct {
	d    *store.Domain
	u    *store.User
	role string
}

// delegated reports whether the caller acts as domain administrator (and
// not as owner or global admin).
func (a *access) delegated() bool { return a.role == RoleAdmin }

// resolve loads {id} and the caller's role on it. claims: pending parallel
// claims resolve too (owner only). delegated: domain administrators are let
// in. Everyone else gets 404, so ids of other domains stay unknown.
func (s *service) resolve(r *http.Request, claims, delegated bool) (*access, error) {
	u := httpapi.UserFrom(r.Context())
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return nil, err
	}
	if id >= claimIDBase {
		if !claims {
			return nil, httpapi.ErrNotFound
		}
		c, err := s.claimByID(r.Context(), id-claimIDBase)
		if err != nil {
			return nil, err
		}
		switch {
		case c.UserID == u.ID:
			return &access{d: c.domain(), u: u, role: RoleOwner}, nil
		case u.IsAdmin:
			return &access{d: c.domain(), u: u, role: RoleGlobal}, nil
		}
		return nil, httpapi.ErrNotFound
	}
	d, err := s.st.DomainByID(r.Context(), id)
	if err != nil {
		return nil, err
	}
	switch {
	case d.Kind == store.DomainUser && d.OwnerUserID == u.ID:
		return &access{d: d, u: u, role: RoleOwner}, nil
	case u.IsAdmin:
		return &access{d: d, u: u, role: RoleGlobal}, nil
	}
	if delegated {
		ok, err := IsDomainAdmin(r.Context(), s.st, d.ID, u.ID)
		if err != nil {
			return nil, err
		}
		if ok {
			return &access{d: d, u: u, role: RoleAdmin}, nil
		}
	}
	return nil, httpapi.ErrNotFound
}

// manage resolves a verified-or-not real domain for mailbox and alias work:
// owner, global admin or domain administrator.
func (s *service) manage(r *http.Request) (*access, error) { return s.resolve(r, false, true) }

// IsDomainAdmin reports whether userID is an administrator of domainID.
func IsDomainAdmin(ctx context.Context, st *store.Store, domainID, userID int64) (bool, error) {
	var one int
	err := st.Reader().QueryRowContext(ctx, `SELECT 1 FROM domains_admins WHERE domain_id = ? AND user_id = ?`, domainID, userID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// HoldsDomain reports whether userID owns a domain or administers one.
func HoldsDomain(ctx context.Context, st *store.Store, userID int64) (bool, error) {
	var p bool
	err := st.Reader().QueryRowContext(ctx, `SELECT
		EXISTS (SELECT 1 FROM domains WHERE owner_user_id = ?1) OR
		EXISTS (SELECT 1 FROM domains_admins WHERE user_id = ?1) OR
		EXISTS (SELECT 1 FROM domains_claims WHERE user_id = ?1)`, userID).Scan(&p)
	return p, err
}

// ErrDomainHolder refuses a staff reset of the account of a domain owner
// or administrator to someone below administrator (GuardReset).
var ErrDomainHolder = httpapi.Forbidden("domain_owner",
	"This account owns or administers a domain. Only an administrator can reset its password or two-factor sign-in.")

// GuardReset is for the staff routes that reset another account's password
// or two-factor sign-in (internal/admin, internal/accounts): whoever gets
// in after a reset holds that account's domains too, so for a domain owner
// or administrator the reset needs store.PermAdmin; support helps
// customers without domain powers.
func GuardReset(ctx context.Context, st *store.Store, actor *store.User, targetID int64) error {
	if actor.Can(store.PermAdmin) {
		return nil
	}
	holds, err := HoldsDomain(ctx, st, targetID)
	if err != nil {
		return err
	}
	if holds {
		return ErrDomainHolder
	}
	return nil
}

// Staff resets of another account's sign-in (audit actions). Together they
// take the account over: a new password and no second factor.
const (
	AuditStaffPasswordReset = "admin.user.password"
	AuditStaffMFAReset      = "admin.user.2fa_reset"
)

// ResetPairWindow is how long after a staff reset of one factor the reset of
// the other needs an administrator (GuardResetPair).
const ResetPairWindow = 7 * 24 * time.Hour

// ErrResetPair refuses the second of the two resets to someone below
// administrator.
var ErrResetPair = httpapi.Forbidden("reset_needs_admin",
	"The team reset this account's other sign-in factor in the last 7 days. Only an administrator can reset this one too.")

// GuardResetPair: below administrator (support, moderators), a team member
// may reset the password or the two-factor sign-in of an account, but not
// both: when the other one (other: AuditStaffPasswordReset or
// AuditStaffMFAReset) was reset by the team, by anyone, within
// ResetPairWindow, this one needs an administrator. So one phished support
// account cannot take a customer account over on its own (docs/TEAM.md).
func GuardResetPair(ctx context.Context, st *store.Store, actor *store.User, targetEmail, other string) error {
	if actor.Can(store.PermAdmin) {
		return nil
	}
	var n int
	since := time.Now().Add(-ResetPairWindow).UnixMilli()
	if err := st.Reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action = ? AND target = ? COLLATE NOCASE AND at >= ?`,
		other, targetEmail, since).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrResetPair
	}
	return nil
}

// GrantAdmin makes userID an administrator of domainID (addedBy 0 = CLI or
// import). It reports whether the grant is new. Callers check who may grant.
func GrantAdmin(ctx context.Context, st *store.Store, domainID, userID, addedBy int64) (bool, error) {
	var n int64
	err := st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO domains_admins (domain_id, user_id, added_by, created_at) VALUES (?, ?, ?, ?)
			ON CONFLICT (domain_id, user_id) DO NOTHING`, domainID, userID, addedBy, tx.Now())
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return n > 0, err
}

// RevokeAdmin removes userID from the administrators of domainID.
func RevokeAdmin(ctx context.Context, st *store.Store, domainID, userID int64) (bool, error) {
	var n int64
	err := st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM domains_admins WHERE domain_id = ? AND user_id = ?`, domainID, userID)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return n > 0, err
}

// administeredDomains returns the ids of the domains userID administers.
func (s *service) administeredDomains(ctx context.Context, userID int64) ([]int64, error) {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT domain_id FROM domains_admins WHERE user_id = ? ORDER BY domain_id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// protected reports whether a domain administrator must leave account mu
// alone: themselves, the team (every staff role), and anyone who owns or
// administers a domain (or has a pending claim). Taking over such an account
// would reach beyond the administrator's one domain.
func (s *service) protected(ctx context.Context, caller *store.User, userID int64) (bool, error) {
	if userID == caller.ID {
		return true, nil
	}
	var p bool
	err := s.st.Reader().QueryRowContext(ctx, `SELECT
		EXISTS (SELECT 1 FROM users WHERE id = ?1 AND staff_role <> '') OR
		EXISTS (SELECT 1 FROM domains WHERE owner_user_id = ?1) OR
		EXISTS (SELECT 1 FROM domains_claims WHERE user_id = ?1) OR
		EXISTS (SELECT 1 FROM domains_admins WHERE user_id = ?1)`, userID).Scan(&p)
	return p, err
}

func errDomainLimit(what string) error {
	return &httpapi.Error{Status: http.StatusForbidden, Code: "limit_reached",
		Message: "Domain administrators can create no more " + what + " on this domain."}
}

var errProtected = &httpapi.Error{Status: http.StatusForbidden, Code: "protected_account",
	Message: "Only the domain owner or a server admin can change this account."}

// ---------------------------------------------------------------- platform domains

// platformTier is the tier whose limits apply to domain administrators on
// platform domains.
func (s *service) platformTier(ctx context.Context) (*store.Tier, error) {
	name, _, err := s.st.GetSetting(ctx, PlatformAdminTierSetting)
	if err != nil {
		return nil, err
	}
	if name = strings.TrimSpace(name); name == "" {
		name = s.platformTierName
	}
	if name != "" {
		tiers, err := s.st.ListTiers(ctx)
		if err != nil {
			return nil, err
		}
		for _, t := range tiers {
			if t.Name == name {
				return t, nil
			}
		}
		s.a.Log.Warn("domains: platform admin tier not found, using the default tier", "tier", name)
	}
	return s.st.DefaultTier(ctx)
}

// platformCounts counts what domain administrators created on a platform domain.
func (s *service) platformCounts(ctx context.Context, domainID int64) (mailboxes, aliases, external int64, err error) {
	err = s.st.Reader().QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM domains_platform_mailboxes WHERE domain_id = ?1),
		(SELECT count(*) FROM domains_platform_aliases p JOIN addresses a ON a.id = p.address_id
		  WHERE p.domain_id = ?1 AND a.kind = 'alias'),
		(SELECT count(*) FROM address_forwards f JOIN domains_platform_aliases p ON p.address_id = f.address_id
		  WHERE p.domain_id = ?1 AND `+externalForward+`)`, domainID).Scan(&mailboxes, &aliases, &external)
	return
}

func (s *service) trackPlatform(ctx context.Context, table string, id, domainID, by int64) error {
	col := map[string]string{"domains_platform_mailboxes": "user_id", "domains_platform_aliases": "address_id"}[table]
	return s.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO `+table+` (`+col+`, domain_id, created_by, created_at) VALUES (?, ?, ?, ?)`,
			id, domainID, by, tx.Now())
		return err
	})
}

// checkReserved refuses reserved local parts to domain administrators on
// platform domains (postmaster, abuse, admin, ...).
func (s *service) checkReserved(ctx context.Context, acc *access, local string) error {
	if !acc.delegated() || acc.d.Kind != store.DomainPlatform || local == "*" {
		return nil
	}
	res, err := s.st.IsReservedName(ctx, local)
	if err != nil {
		return err
	}
	if res {
		return httpapi.Invalid(map[string]string{"localPart": "This name is reserved."})
	}
	return nil
}

// ---------------------------------------------------------------- handlers

// AdminDTO is one administrator of a domain.
type AdminDTO struct {
	UserID      int64     `json:"userId"`
	Email       string    `json:"email"`
	DisplayName string    `json:"displayName"`
	AddedBy     string    `json:"addedBy"` // email of the granter; "" = CLI or import
	CreatedAt   time.Time `json:"createdAt"`
}

func (s *service) listAdmins(w http.ResponseWriter, r *http.Request) error {
	acc, err := s.manage(r)
	if err != nil {
		return err
	}
	rows, err := s.st.Reader().QueryContext(r.Context(), `SELECT u.id, u.email, u.display_name, COALESCE(b.email, ''), x.created_at
		FROM domains_admins x JOIN users u ON u.id = x.user_id LEFT JOIN users b ON b.id = x.added_by
		WHERE x.domain_id = ? ORDER BY u.email`, acc.d.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []AdminDTO{}
	for rows.Next() {
		var a AdminDTO
		var at int64
		if err := rows.Scan(&a.UserID, &a.Email, &a.DisplayName, &a.AddedBy, &at); err != nil {
			return err
		}
		a.CreatedAt = time.UnixMilli(at).UTC()
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, httpapi.Page[AdminDTO]{Items: out})
	return nil
}

func (s *service) removeAdmin(w http.ResponseWriter, r *http.Request) error {
	acc, err := s.manage(r)
	if err != nil {
		return err
	}
	uid, err := httpapi.PathInt64(r, "uid")
	if err != nil {
		return err
	}
	if acc.delegated() && uid != acc.u.ID {
		return httpapi.ErrForbidden
	}
	var email string
	if u, err := s.st.UserByID(r.Context(), uid); err == nil {
		email = u.Email
	}
	removed, err := RevokeAdmin(r.Context(), s.st, acc.d.ID, uid)
	if err != nil {
		return err
	}
	if !removed {
		return httpapi.ErrNotFound
	}
	s.auditAs(r, acc, "domain.admin.remove", acc.d.Name, map[string]any{"admin": email, "adminId": uid})
	httpapi.NoContent(w)
	return nil
}

// domainLimits is GET /api/domains/{id}/limits: what applies when the caller
// manages this domain (the owner's plan, the platform tier for domain
// administrators of platform domains, nothing for global admins).
func (s *service) domainLimits(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	acc, err := s.manage(r)
	if err != nil {
		return err
	}
	out := LimitsDTO{MaxDomains: store.Unlimited, MaxMailboxes: store.Unlimited, MaxAliases: store.Unlimited,
		MXHost: s.mxHost, ClientHost: s.client}
	switch {
	case acc.role == RoleGlobal:
	case acc.d.Kind == store.DomainUser:
		owner, err := s.owner(ctx, acc.d)
		if err != nil {
			return err
		}
		if out, err = s.limitsOf(ctx, owner); err != nil {
			return err
		}
	default:
		tier, err := s.platformTier(ctx)
		if err != nil {
			return err
		}
		mm, err := MaxMailboxes(ctx, s.st, tier.ID)
		if err != nil {
			return err
		}
		mb, al, _, err := s.platformCounts(ctx, acc.d.ID)
		if err != nil {
			return err
		}
		out.MaxMailboxes, out.MaxAliases, out.MaxQuotaBytes, out.Mailboxes, out.Aliases = mm, tier.MaxAliases, tier.QuotaBytes, mb, al
	}
	out.Role = acc.role
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

// auditAs records a change made through a domain, with the domain and the
// caller's role on it.
func (s *service) auditAs(r *http.Request, acc *access, action, target string, detail map[string]any) {
	if detail == nil {
		detail = map[string]any{}
	}
	detail["domain"] = acc.d.Name
	detail["role"] = acc.role
	s.audit(r, action, target, detail)
}
