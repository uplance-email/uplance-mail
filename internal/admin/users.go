package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/accountnum"
	"uplancemail/internal/aliases"
	"uplancemail/internal/auth"
	"uplancemail/internal/billing"
	"uplancemail/internal/domains"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/keyring"
	"uplancemail/internal/notices"
	"uplancemail/internal/outbound/sendpool"
	"uplancemail/internal/store"
)

// UserDTO is a user in the admin panel (web: features/admin/types.ts).
type UserDTO struct {
	ID          int64  `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"displayName"`
	// AccountNumber is the web sign-in (canonical form); confirmed = the
	// user said they saved it.
	AccountNumber          string `json:"accountNumber"`
	AccountNumberConfirmed bool   `json:"accountNumberConfirmed"`
	IsAdmin                bool   `json:"isAdmin"`
	StaffRole              string `json:"staffRole"` // team role (store/staff.go), "" for customers
	Status                 string `json:"status"`
	QuotaBytes             int64  `json:"quotaBytes"`
	// QuotaBonusBytes: bonus storage inside quotaBytes (referral program);
	// PATCH quotaBytes sets the base, the bonus comes on top.
	QuotaBonusBytes int64 `json:"quotaBonusBytes"`
	// QuotaGrantBytes: storage a plan grant (trial, referral month) adds
	// inside quotaBytes while it applies (store/grants.go); not part of the base.
	QuotaGrantBytes int64      `json:"quotaGrantBytes"`
	UsedBytes       int64      `json:"usedBytes"`
	TierID          int64      `json:"tierId"`
	TierName        string     `json:"tierName"`
	SendPerHour     *int64     `json:"sendPerHour"` // override; null = the tier's
	SendPerDay      *int64     `json:"sendPerDay"`
	CreatedAt       time.Time  `json:"createdAt"`
	LastLoginAt     *time.Time `json:"lastLoginAt"`
	Encrypted       bool       `json:"encrypted"` // has an active key (zero-access storage, docs/E2EE.md)
	// SetupPending: made by someone else and still without a password (the
	// setup link was not used yet, store.User.SetupPending).
	SetupPending bool `json:"setupPending"`
	// The latest accepted terms of use (store.LatestTermsAcceptance; the
	// detail only): version and time, "" / null when none was recorded
	// (accounts made by staff, the CLI, an import, or before v1.8).
	TermsVersion    string     `json:"termsVersion"`
	TermsAcceptedAt *time.Time `json:"termsAcceptedAt"`
}

func tptr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

func ms(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.UnixMilli(v).UTC()
}

const userSelect = `SELECT u.id, u.email, u.display_name, u.is_admin, u.status, u.quota_bytes, u.quota_bonus_bytes, u.quota_grant_bytes, u.used_bytes, u.tier_id,
	COALESCE(t.name, ''), u.send_per_hour, u.send_per_day, u.created_at, u.last_login_at,
	u.account_number, u.account_number_confirmed_at, u.staff_role,
	EXISTS(SELECT 1 FROM user_keys k WHERE k.user_id = u.id AND k.active = 1),
	u.auth_version >= 2 AND (u.auth_verifier IS NULL OR length(u.auth_verifier) = 0) AND u.password_hash = ''
	FROM users u LEFT JOIN tiers t ON t.id = u.tier_id`

func scanUser(row interface{ Scan(...any) error }) (*UserDTO, error) {
	var u UserDTO
	var ph, pd sql.NullInt64
	var created, login, confirmed int64
	if err := row.Scan(&u.ID, &u.Email, &u.DisplayName, &u.IsAdmin, &u.Status, &u.QuotaBytes, &u.QuotaBonusBytes, &u.QuotaGrantBytes, &u.UsedBytes, &u.TierID,
		&u.TierName, &ph, &pd, &created, &login, &u.AccountNumber, &confirmed, &u.StaffRole, &u.Encrypted, &u.SetupPending); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	if ph.Valid {
		u.SendPerHour = &ph.Int64
	}
	if pd.Valid {
		u.SendPerDay = &pd.Int64
	}
	u.CreatedAt, u.LastLoginAt = ms(created), tptr(ms(login))
	u.AccountNumberConfirmed = confirmed != 0
	return &u, nil
}

func (h *handlers) userDTO(ctx context.Context, id int64) (*UserDTO, error) {
	u, err := scanUser(h.st.Reader().QueryRowContext(ctx, userSelect+` WHERE u.id = ?`, id))
	if err != nil {
		return nil, err
	}
	a, err := h.st.LatestTermsAcceptance(ctx, id)
	if err != nil {
		return nil, err
	}
	if a != nil {
		u.TermsVersion, u.TermsAcceptedAt = a.Version, tptr(a.AcceptedAt)
	}
	return u, nil
}

func likeEscape(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + r.Replace(strings.ToLower(s)) + "%"
}

func (h *handlers) listUsers(w http.ResponseWriter, r *http.Request) error {
	limit, cursor, err := httpapi.PageParams(r, 50, 200)
	if err != nil {
		return err
	}
	q := r.URL.Query()
	where := []string{"1 = 1"}
	var args []any
	if s := strings.TrimSpace(q.Get("q")); s != "" {
		cond := `lower(u.email) LIKE ? ESCAPE '\' OR lower(u.display_name) LIKE ? ESCAPE '\'`
		args = append(args, likeEscape(s), likeEscape(s))
		// An account number, or the start of one (at least five characters,
		// typed in any of the forms people write it), finds its user.
		if p, ok := accountnum.Prefix(s); ok && len(p) >= accountnum.GroupSize && !strings.Contains(s, "@") {
			cond += ` OR u.account_number >= ? AND u.account_number < ?`
			args = append(args, p, p+"~") // '~' sorts after every account number character
		}
		where = append(where, "("+cond+")")
	}
	switch q.Get("status") {
	case store.UserActive, store.UserSuspended:
		where = append(where, "u.status = ?")
		args = append(args, q.Get("status"))
	}
	if q.Get("admin") == "1" {
		where = append(where, "u.is_admin = 1")
	}
	switch role := q.Get("role"); role {
	case "":
	case "staff":
		where = append(where, "u.staff_role <> ''")
	case "none":
		where = append(where, "u.staff_role = ''")
	default:
		if !store.ValidStaffRole(role) {
			return httpapi.Invalid(map[string]string{"role": "owner, admin, moderator, support, staff or none"})
		}
		where = append(where, "u.staff_role = ?")
		args = append(args, role)
	}
	if t, err := strconv.ParseInt(q.Get("tier"), 10, 64); err == nil && t > 0 {
		where = append(where, "u.tier_id = ?")
		args = append(args, t)
	}
	switch q.Get("signin") {
	case "":
	case "v1":
		// The accounts the admin overview counts (StatsDTO.SignInV1), for
		// those who see that count.
		if !httpapi.UserFrom(r.Context()).Can(store.PermAdmin) {
			return httpapi.Forbidden("forbidden", "Only administrators filter by sign-in version.")
		}
		cond, more := store.SignInV1Where("u.", keyring.ExemptUserIDs(r.Context(), h.st))
		where = append(where, cond)
		args = append(args, more...)
	default:
		return httpapi.Invalid(map[string]string{"signin": "v1"})
	}
	if cursor != "" {
		c, err := strconv.ParseInt(cursor, 10, 64)
		if err != nil {
			return httpapi.ErrInvalidCursor
		}
		where = append(where, "u.id < ?")
		args = append(args, c)
	}
	rows, err := h.st.Reader().QueryContext(r.Context(), userSelect+` WHERE `+strings.Join(where, " AND ")+
		` ORDER BY u.id DESC LIMIT ?`, append(args, limit+1)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var list []*UserDTO
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return err
		}
		list = append(list, u)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, httpapi.NewPage(list, limit, func(u *UserDTO) UserDTO { return *u },
		func(u *UserDTO) string { return strconv.FormatInt(u.ID, 10) }))
	return nil
}

// UserDetail is GET /api/admin/users/{id}.
type UserDetail struct {
	User      UserDTO      `json:"user"`
	Limits    LimitsDTO    `json:"limits"`
	Addresses []AddressDTO `json:"addresses"`
	Domains   []DomainDTO  `json:"domains"`
	Mailboxes int64        `json:"mailboxes"`
	Messages  int64        `json:"messages"`
	// Audit is the account's recent audit entries, for administrators only
	// (they include an administrator's own actions); [] for the rest of
	// the team.
	Audit []AuditDTO `json:"audit"`
	// Hide-my-email aliases (internal/aliases): counts only, the addresses
	// themselves are not listed in Addresses.
	HideAliases HideAliasesDTO `json:"hideAliases"`
	// Sending: pool, trusted flag, suppression list (docs/BULK.md).
	Sending SendingDTO `json:"sending"`
	// MissingDocuments: titles of the documents required before a team
	// role (roles.go) without a countersigned signature of their current
	// version; [] when none are required or all are signed.
	MissingDocuments []string `json:"missingDocuments"`
}

// SendingDTO is how the account's mail leaves the server (store.SendPolicy,
// internal/outbound pools.go and unsubscribe.go).
type SendingDTO struct {
	// Pool is the account's own setting: null = the tier's, "" = the main
	// address, else a pool name.
	Pool          *string `json:"pool"`
	TierPool      string  `json:"tierPool"`      // "" = the main address
	EffectivePool string  `json:"effectivePool"` // for mail from its own domains
	Trusted       bool    `json:"trusted"`
	// Recipients on its list: unsubscribed, and undeliverable (an earlier
	// permanent bounce of its pool mail; expire after a year).
	Unsubscribed  int64    `json:"unsubscribed"`
	Undeliverable int64    `json:"undeliverable"`
	Pools         []string `json:"pools"` // the configured pools, for the select
	// PoolLimits apply to its pool mail only (store.PoolLimits); the
	// account's other mail keeps the normal limits.
	PoolLimits PoolLimitsDTO `json:"poolLimits"`
	// OwnerOnly: a team member's account, whose pool, flag and pool limits
	// only the owner changes (docs/TEAM.md).
	OwnerOnly bool `json:"ownerOnly"`
	// PaidBy: a mailbox on a customer's domain sends its bulk mail as the
	// domain owner (pool, trusted flag and suppression list are the
	// owner's unless the mailbox has its own pool): the owner's address.
	PaidBy string `json:"paidBy,omitempty"`
}

// PoolLimitsDTO: the effective pool limits and the overrides (null = the
// normal limits). -1 = unlimited.
type PoolLimitsDTO struct {
	SendPerHour    int64  `json:"sendPerHour"`
	SendPerDay     int64  `json:"sendPerDay"`
	OwnSendPerHour *int64 `json:"ownSendPerHour"`
	OwnSendPerDay  *int64 `json:"ownSendPerDay"`
}

// HideAliasesDTO counts a user's hide-my-email aliases.
type HideAliasesDTO struct {
	Active int64 `json:"active"`
	Total  int64 `json:"total"`
	Limit  int64 `json:"limit"` // -1 = unlimited
}

type LimitsDTO struct {
	SendPerHour int64 `json:"sendPerHour"`
	SendPerDay  int64 `json:"sendPerDay"`
	MaxRcpts    int64 `json:"maxRcpts"`
	MaxDomains  int64 `json:"maxDomains"`
	MaxAliases  int64 `json:"maxAliases"`
}

type AddressDTO struct {
	ID       int64    `json:"id"`
	Email    string   `json:"email"`
	Kind     string   `json:"kind"`
	Forwards []string `json:"forwards"`
	Enabled  bool     `json:"enabled"`
}

func (h *handlers) getUser(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	u, err := h.userDTO(ctx, id)
	if err != nil {
		return err
	}
	l, err := h.st.UserLimits(ctx, id)
	if err != nil {
		return err
	}
	d := UserDetail{User: *u, Limits: LimitsDTO(l), Addresses: []AddressDTO{}, Domains: []DomainDTO{}, Audit: []AuditDTO{}, MissingDocuments: []string{}}
	if n, err := h.st.RequiredSignDocuments(ctx); err != nil {
		return err
	} else if n > 0 {
		missing, err := h.st.MissingSignatures(ctx, id)
		if err != nil {
			return err
		}
		d.MissingDocuments = signDocTitles(missing)
	}
	addrs, err := h.st.ListAddresses(ctx, store.AddressFilter{UserID: id})
	if err != nil {
		return err
	}
	hidden, err := aliases.AddressIDs(ctx, h.st, id)
	if err != nil {
		return err
	}
	if d.HideAliases.Active, d.HideAliases.Total, err = aliases.Counts(ctx, h.st, id); err != nil {
		return err
	}
	if full, err := h.st.UserByID(ctx, id); err != nil {
		return err
	} else if d.HideAliases.Limit, err = aliases.MaxActive(ctx, h.st, full); err != nil {
		return err
	}
	for _, a := range addrs {
		if hidden[a.ID] {
			continue
		}
		fw := a.Forwards
		if fw == nil {
			fw = []string{}
		}
		d.Addresses = append(d.Addresses, AddressDTO{ID: a.ID, Email: a.Email(), Kind: a.Kind, Forwards: fw, Enabled: a.Enabled})
	}
	doms, err := h.queryDomains(ctx, "d.owner_user_id = ?", []any{id}, 0, 500)
	if err != nil {
		return err
	}
	for _, x := range doms {
		d.Domains = append(d.Domains, *x)
	}
	if err := h.st.Reader().QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM mailboxes WHERE user_id = ?1), (SELECT count(*) FROM messages WHERE user_id = ?1)`, id).
		Scan(&d.Mailboxes, &d.Messages); err != nil {
		return err
	}
	pol, err := h.st.SendPolicy(ctx, id)
	if err != nil {
		return err
	}
	pl, err := h.st.PoolLimits(ctx, id)
	if err != nil {
		return err
	}
	d.Sending = SendingDTO{Pool: pol.UserPool, TierPool: pol.TierPool, EffectivePool: pol.Pool, Trusted: pol.Trusted,
		Pools: sendpool.Names(h.a.Cfg.Getenv), OwnerOnly: u.StaffRole != store.RoleNone,
		PoolLimits: PoolLimitsDTO{SendPerHour: pl.SendPerHour, SendPerDay: pl.SendPerDay, OwnSendPerHour: pl.OwnSendPerHour, OwnSendPerDay: pl.OwnSendPerDay}}
	// As internal/outbound sendPolicy decides it: a mailbox on a customer's
	// domain sends bulk mail as the domain owner.
	listOf := id
	payer, err := h.st.BillingUser(ctx, id)
	if err != nil {
		return err
	}
	if payer > 0 && payer != id {
		pp, err := h.st.SendPolicy(ctx, payer)
		switch {
		case err == nil:
			if pol.UserPool == nil {
				d.Sending.EffectivePool = pp.Pool
			}
			d.Sending.Trusted = d.Sending.Trusted || pp.Trusted
			listOf = payer
			if owner, err := h.st.UserByID(ctx, payer); err == nil {
				d.Sending.PaidBy = owner.Email
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
		case !errors.Is(err, store.ErrNotFound):
			return err
		}
	}
	if count := sendpool.CountSuppressions; count != nil {
		if d.Sending.Unsubscribed, d.Sending.Undeliverable, err = count(ctx, h.st.Reader(), listOf); err != nil {
			return err
		}
	}
	if httpapi.UserFrom(ctx).Can(store.PermAdmin) {
		entries, err := h.queryAudit(ctx, "(a.user_id = ? OR a.target = ?)", []any{id, u.Email}, 0, 10)
		if err != nil {
			return err
		}
		for _, e := range entries {
			d.Audit = append(d.Audit, *e)
		}
	}
	httpapi.JSON(w, http.StatusOK, d)
	return nil
}

// plusNotAllowed is the field error for a new address with a "+": that is
// subaddressing (name+tag@), never part of a new address (store.ValidNewLocalPart).
const plusNotAllowed = `"+" is not allowed in a new address: it is used for name+tag addresses.`

func (h *handlers) createUser(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in struct {
		Email       string `json:"email"`
		Password    string `json:"password"`
		DisplayName string `json:"displayName"`
		IsAdmin     bool   `json:"isAdmin"`
		TierID      int64  `json:"tierId"`
		QuotaBytes  int64  `json:"quotaBytes"` // 0 = the tier's; -1 = unlimited
		// Setup: "link" (the default) answers a setup link for the person
		// the account is for; "password" sets Password as the first one,
		// which they must change (keyring.Service.SetInitialByOther).
		Setup string `json:"setup"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	// The admin role is the owner's to give (roles.go), also to a new account.
	if in.IsAdmin && !httpapi.UserFrom(ctx).Can(store.PermOwner) {
		return httpapi.Forbidden("owner_only", "Only the owner creates administrators.")
	}
	// A new account has signed nothing: while documents are required
	// before a team role (roles.go), it is created without one.
	if in.IsAdmin {
		n, err := h.st.RequiredSignDocuments(ctx)
		if err != nil {
			return err
		}
		if n > 0 {
			docs, err := h.st.MissingSignatures(ctx, 0)
			if err != nil {
				return err
			}
			return signatureRequired("a new account", docs)
		}
	}
	fields := map[string]string{}
	codes := map[string]string{}
	local, dom, err := store.SplitAddress(in.Email)
	if err == nil && strings.Contains(local, store.SubaddressSeparator) {
		fields["email"] = plusNotAllowed
	} else if err != nil || !store.ValidNewLocalPart(local) {
		fields["email"] = "Enter a valid address."
	} else if _, err := h.st.DomainByName(ctx, dom); err != nil {
		fields["email"] = "The domain " + dom + " is not hosted here."
	}
	setup, err := SetupMode(in.Setup)
	if err != nil {
		fields["setup"] = err.Error()
	} else if setup == SetupPassword {
		if err := auth.ValidatePassword(in.Password, in.Email, in.DisplayName); err != nil {
			fields["password"] = err.Error()
			codes["password"] = httpapi.PasswordCode(err)
		}
	}
	if in.QuotaBytes < store.QuotaUnlimited {
		fields["quotaBytes"] = "Invalid quota."
	}
	if len(fields) > 0 {
		return httpapi.Invalid(fields).WithCodes(codes)
	}
	// Never a sign-in v1 account (docs/E2EE.md, "Account creation"): it
	// waits without a credential for the setup link or the first password.
	u, err := h.st.CreateUser(ctx, store.CreateUserParams{Email: local + "@" + dom, DisplayName: strings.TrimSpace(in.DisplayName),
		PendingSetup: true, AuthKDF: h.a.Keys.KDF().String(), IsAdmin: in.IsAdmin, TierID: in.TierID, QuotaBytes: in.QuotaBytes})
	if err != nil {
		if errors.Is(err, store.ErrExists) {
			return httpapi.Invalid(map[string]string{"email": "This address is already taken."})
		}
		return err
	}
	link, err := h.firstCredential(ctx, u, setup, in.Password)
	if err != nil {
		if errors.Is(err, store.ErrSetupDone) {
			return errAlreadySetUp
		}
		if httpapi.PasswordCode(err) != "" {
			return httpapi.InvalidPassword("password", err)
		}
		return err
	}
	h.audit(r, "admin.user.create", u.Email, map[string]any{"admin": in.IsAdmin, "setup": setup})
	dto, err := h.userDTO(ctx, u.ID)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusCreated, createdUser{UserDTO: dto, SetupURL: link})
	return nil
}

// Setup modes of a new account (createUser; domains has the same).
const (
	SetupLink     = "link"
	SetupPassword = "password"
)

// SetupMode reads the setup field: "" is the link.
func SetupMode(s string) (string, error) {
	switch s {
	case "", SetupLink:
		return SetupLink, nil
	case SetupPassword:
		return SetupPassword, nil
	}
	return "", errors.New(`"link" or "password"`)
}

// createdUser is the answer of createUser: the account, and its setup link
// once (setup "link"; the server keeps only its hash).
type createdUser struct {
	*UserDTO
	SetupURL string `json:"setupUrl,omitempty"`
}

// errAlreadySetUp: the account has a password already (its own, set through
// the setup link), which is never overwritten.
var errAlreadySetUp = httpapi.Conflict("already_set_up", "This account already has a password.")

// firstCredential gives a new account (made with PendingSetup) what its
// setup mode says: a setup link (returned as an absolute URL) or the given
// password. An account that gets neither is deleted again (never one that
// has a password of its own meanwhile: store.ErrSetupDone).
func (h *handlers) firstCredential(ctx context.Context, u *store.User, setup, password string) (string, error) {
	var link string
	var err error
	if setup == SetupPassword {
		err = h.a.Keys.SetInitialByOther(ctx, u, password)
	} else {
		var sl *store.SetupLink
		if sl, err = h.st.NewSetupToken(ctx, u.ID, httpapi.UserFrom(ctx).ID); err == nil {
			link = h.a.Cfg.WebURL(store.SetupPath(sl.Token))
		}
	}
	if err != nil && !errors.Is(err, store.ErrSetupDone) {
		if derr := h.st.DeleteUser(ctx, u.ID); derr != nil {
			h.a.Log.Warn("new account left without a credential", "user", u.ID, "err", derr)
		}
	}
	if err != nil {
		return "", err
	}
	return link, nil
}

// setupLinkDetail is the audit detail of a re-issued setup link: whether it
// replaced an unused one, and who had issued that (its address; "cli").
func setupLinkDetail(ctx context.Context, st *store.Store, sl *store.SetupLink) map[string]any {
	if !sl.Replaced {
		return nil
	}
	prev := "cli"
	if sl.PreviousIssuer != 0 {
		prev = strconv.FormatInt(sl.PreviousIssuer, 10)
		if u, err := st.UserByID(ctx, sl.PreviousIssuer); err == nil {
			prev = u.Email
		}
	}
	return map[string]any{"replaced": true, "previousIssuer": prev}
}

// setupLink answers POST /api/admin/users/{id}/setup-link: a new setup link
// for an account still waiting for its setup (the earlier one stops
// working), for someone who lost it or let it expire.
func (h *handlers) setupLink(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	if id == httpapi.UserFrom(ctx).ID {
		return httpapi.BadRequest("self", "You cannot do this for your own account.")
	}
	u, err := h.a.API.ActOn(ctx, id) // never the account of the same or a higher rank
	if err != nil {
		return err
	}
	sl, err := h.st.NewSetupToken(ctx, u.ID, httpapi.UserFrom(ctx).ID)
	if errors.Is(err, store.ErrSetupDone) {
		return errAlreadySetUp
	} else if err != nil {
		return err
	}
	h.audit(r, "admin.user.setup_link", u.Email, setupLinkDetail(ctx, h.st, sl))
	httpapi.JSON(w, http.StatusOK, map[string]string{"setupUrl": h.a.Cfg.WebURL(store.SetupPath(sl.Token))})
	return nil
}

func (h *handlers) updateUser(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	me := httpapi.UserFrom(ctx)
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		DisplayName *string `json:"displayName"`
		Status      *string `json:"status"`
		// A suspension's reason and whether automated checks helped to
		// detect it: the statement of reasons to the account (DSA Art. 17).
		StatusReason       string `json:"statusReason"`
		AutomatedDetection bool   `json:"automatedDetection"`
		IsAdmin            *bool  `json:"isAdmin"`
		QuotaBytes         *int64 `json:"quotaBytes"`
		TierID             *int64 `json:"tierId"`
		ApplyTierQuota     bool   `json:"applyTierQuota"`
		SendLimits         *struct {
			PerHour *int64 `json:"perHour"`
			PerDay  *int64 `json:"perDay"`
		} `json:"sendLimits"`
		// Bulk sending (docs/BULK.md): sendPool absent = keep, null = the
		// tier's, "" = the main address, else a configured pool;
		// trustedSender relaxes the outbound spam scan's bulk scores.
		SendPool      json.RawMessage `json:"sendPool"`
		TrustedSender *bool           `json:"trustedSender"`
		// Limits of the account's pool mail only; null fields = the normal
		// limits.
		PoolSendLimits *struct {
			PerHour *int64 `json:"perHour"`
			PerDay  *int64 `json:"perDay"`
		} `json:"poolSendLimits"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	setPool, pool, err := h.poolInput(in.SendPool)
	if err != nil {
		return err
	}
	bulk := setPool || in.TrustedSender != nil || in.PoolSendLimits != nil
	if bulk && !me.Can(store.PermAdmin) {
		return httpapi.Forbidden("forbidden", "Only administrators change the sending pool, its limits or the trusted-sender flag.")
	}
	// They weaken safeguards of the server's reputation: like every other
	// change of an account they need a higher rank, also for an
	// administrator's own account (only the owner, whom nobody outranks,
	// sets them on their own).
	if bulk && id == me.ID && !me.Can(store.PermOwner) {
		return httpapi.ErrRank
	}
	if in.IsAdmin != nil {
		// Roles have their own route with its own rules (roles.go).
		return httpapi.BadRequest("use_role", "Team roles are set with PUT /api/admin/users/{id}/role.")
	}
	if id == me.ID && in.Status != nil && *in.Status != store.UserActive {
		return httpapi.BadRequest("self", "You cannot suspend yourself.")
	}
	// Moderators suspend and unsuspend; the rest of the account is the
	// administrators'.
	if (in.DisplayName != nil || in.QuotaBytes != nil || in.TierID != nil || in.ApplyTierQuota || in.SendLimits != nil) && !me.Can(store.PermAdmin) {
		return httpapi.Forbidden("forbidden", "Only administrators change the name, storage, plan or send limits.")
	}
	// Their own name, storage, plan and send limits an administrator may
	// still set here (status is refused above); every other account needs
	// a higher rank.
	var target *store.User
	if id == me.ID && me.Can(store.PermAdmin) {
		target, err = h.st.UserByID(ctx, id)
	} else {
		target, err = h.a.API.ActOn(ctx, id)
	}
	if err != nil {
		return err
	}
	// A team member's sending pool, pool limits and trusted flag are the
	// owner's to change (docs/TEAM.md): an administrator must not route
	// a colleague's (or, through one, their own) mail around the safeguards.
	if bulk && target.IsStaff() && !me.Can(store.PermOwner) {
		return httpapi.Forbidden("owner_only", "Only the owner changes sending pools, pool limits or the trusted flag of team accounts.")
	}
	if len(in.StatusReason) > 1000 {
		return httpapi.Invalid(map[string]string{"statusReason": "At most 1000 characters."})
	}
	// A suspension states its reasons to the account (DSA Art. 17): none
	// without one (the panel asks for it too).
	if in.Status != nil && *in.Status == store.UserSuspended && target.Status != store.UserSuspended &&
		strings.TrimSpace(in.StatusReason) == "" {
		return httpapi.Invalid(map[string]string{"statusReason": "Give the reason for the suspension."})
	}
	if in.QuotaBytes != nil && *in.QuotaBytes < 0 {
		return httpapi.Invalid(map[string]string{"quotaBytes": "Use 0 for unlimited."})
	}
	// A typed quota is the base: the account's bonus storage stays on top.
	up := store.UserUpdate{DisplayName: in.DisplayName, Status: in.Status, QuotaBaseBytes: in.QuotaBytes}
	if err := h.st.UpdateUser(ctx, id, up); err != nil {
		return err
	}
	detail := map[string]any{}
	if in.Status != nil {
		detail["status"] = *in.Status
		if *in.Status == store.UserSuspended {
			_ = h.st.DeleteUserSessions(ctx, id, "")
			if target.Status != store.UserSuspended {
				h.suspensionNotice(ctx, target, in.StatusReason, in.AutomatedDetection)
			}
		}
		if *in.Status == store.UserActive && target.Status == store.UserSuspended {
			h.restoredNotice(ctx, target)
		}
	}
	if in.QuotaBytes != nil {
		detail["quotaBytes"] = *in.QuotaBytes
	}
	if in.TierID != nil {
		if err := h.st.SetUserTier(ctx, id, *in.TierID, in.ApplyTierQuota); err != nil {
			return err
		}
		detail["tierId"] = *in.TierID
		// A person's choice wins over the subscription (docs/BILLING.md):
		// billing stops managing the account's tier, audited, until an
		// administrator hands it back on this page.
		if *in.TierID != target.TierID {
			if err := billing.ManualTierChange(ctx, h.st, me.ID, id); err != nil {
				return err
			}
		}
	}
	if in.SendLimits != nil {
		if err := h.st.SetUserSendLimits(ctx, id, in.SendLimits.PerHour, in.SendLimits.PerDay); err != nil {
			return err
		}
		detail["sendLimits"] = in.SendLimits
	}
	if setPool {
		if err := h.st.SetUserSendPool(ctx, id, pool); err != nil {
			return err
		}
		h.audit(r, "admin.user.send_pool", target.Email, map[string]any{"pool": pool})
	}
	if in.TrustedSender != nil {
		if err := h.st.SetTrustedSender(ctx, id, *in.TrustedSender); err != nil {
			return err
		}
		h.audit(r, "admin.user.trusted_sender", target.Email, map[string]any{"trusted": *in.TrustedSender})
	}
	if in.PoolSendLimits != nil {
		if err := h.st.SetUserPoolSendLimits(ctx, id, in.PoolSendLimits.PerHour, in.PoolSendLimits.PerDay); err != nil {
			return err
		}
		h.audit(r, "admin.user.pool_limits", target.Email, map[string]any{"poolSendLimits": in.PoolSendLimits})
	}
	action := "admin.user.update"
	if in.Status != nil && *in.Status != target.Status {
		action = "admin.user." + map[string]string{store.UserSuspended: "suspend", store.UserActive: "unsuspend"}[*in.Status]
	}
	h.audit(r, action, target.Email, detail)
	dto, err := h.userDTO(ctx, id)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, dto)
	return nil
}

// poolInput reads a sendPool field: set = present; pool nil = the tier's,
// "" = the main address, else a pool of UPLANCEMAIL_OUTBOUND_POOLS.
func (h *handlers) poolInput(raw json.RawMessage) (set bool, pool *string, err error) {
	if len(raw) == 0 {
		return false, nil, nil
	}
	if string(raw) == "null" {
		return true, nil, nil
	}
	var v string
	if json.Unmarshal(raw, &v) != nil {
		return false, nil, httpapi.Invalid(map[string]string{"sendPool": "A pool name, \"\" (main address) or null (the tier's)."})
	}
	if err := h.checkPool(v, "sendPool"); err != nil {
		return false, nil, err
	}
	return true, &v, nil
}

// checkPool accepts "" (the main address) and the configured pools.
func (h *handlers) checkPool(v, field string) error {
	if v == "" || slices.Contains(sendpool.Names(h.a.Cfg.Getenv), v) {
		return nil
	}
	return httpapi.Invalid(map[string]string{field: "Unknown sending pool."})
}

func (h *handlers) userPassword(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	// Support helps a locked-out customer; nobody resets the password of
	// their own account or of someone of the same or a higher rank here.
	if id == httpapi.UserFrom(r.Context()).ID {
		return httpapi.BadRequest("self", "Change your own password in Settings, Password & security.")
	}
	u, err := h.a.API.ActOn(r.Context(), id)
	if err != nil {
		return err
	}
	if err := domains.GuardReset(r.Context(), h.st, httpapi.UserFrom(r.Context()), id); err != nil {
		return err
	}
	// Not both factors by the team below administrator (domains.GuardResetPair).
	if err := domains.GuardResetPair(r.Context(), h.st, httpapi.UserFrom(r.Context()), u.Email, domains.AuditStaffMFAReset); err != nil {
		return err
	}
	var in struct {
		Password string `json:"password"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := auth.ValidatePassword(in.Password, u.Email, u.AccountNumber, u.DisplayName); err != nil {
		return httpapi.InvalidPassword("password", err)
	}
	// Sign-in v2 and zero-access storage (docs/E2EE.md): the server derives
	// the account's v2 credential from the new password, and a new key
	// generation under it, so new mail stays sealed; the administrator never
	// sees a recovery key, and the user is asked to make one. Older mail
	// stays sealed to the old key.
	if err := h.a.Keys.ResetByOther(r.Context(), u, in.Password, ""); err != nil {
		return err
	}
	h.audit(r, domains.AuditStaffPasswordReset, u.Email, nil)
	httpapi.NoContent(w)
	return nil
}

func (h *handlers) deleteUser(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	if id == httpapi.UserFrom(r.Context()).ID {
		return httpapi.BadRequest("self", "You cannot delete your own account here.")
	}
	u, err := h.a.API.ActOn(r.Context(), id)
	if err != nil {
		return err
	}
	if err := h.st.DeleteUser(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrInvalid) {
			return httpapi.Conflict("user_owns_mailboxes", "This user owns domains with other people's mailboxes. Delete those mailboxes first.")
		}
		return err
	}
	h.audit(r, "admin.user.delete", u.Email, nil)
	httpapi.NoContent(w)
	return nil
}

// restoredNotice tells an account whose suspension was lifted (internal/
// notices KindRestored). A failure is logged: the account is active either
// way.
func (h *handlers) restoredNotice(ctx context.Context, target *store.User) {
	err := h.st.Write(ctx, func(tx *store.Tx) error {
		_, err := notices.Add(ctx, tx, notices.Notice{UserID: target.ID, Kind: notices.KindRestored, Ref: "user:" + strconv.FormatInt(target.ID, 10),
			Facts: notices.Facts{Restored: notices.RestoredAccount}})
		return err
	})
	if err != nil {
		h.a.Log.Warn("restored notice not stored", "user", target.ID, "err", err)
	}
}

// suspensionNotice sends the suspended account its statement of reasons
// (internal/notices): into the mailbox and, as it can no longer sign in,
// to its confirmed recovery address. A failure is logged: the suspension
// stands either way.
func (h *handlers) suspensionNotice(ctx context.Context, target *store.User, reason string, automated bool) {
	err := h.st.Write(ctx, func(tx *store.Tx) error {
		_, err := notices.Add(ctx, tx, notices.Notice{UserID: target.ID, Kind: notices.KindAccountSuspended, Ref: "user:" + strconv.FormatInt(target.ID, 10),
			MailRecovery: true, Facts: notices.Facts{Email: target.Email, Note: reason, AutomatedDetection: automated}})
		return err
	})
	if err != nil {
		h.a.Log.Warn("suspension notice not stored", "user", target.ID, "err", err)
	}
}
