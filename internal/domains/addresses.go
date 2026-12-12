package domains

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/aliases"
	"uplancemail/internal/auth"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/paired"
	"uplancemail/internal/store"
)

// MailboxDTO is a mailbox (a user with its login on the domain).
type MailboxDTO struct {
	ID          int64      `json:"id"` // user id
	Email       string     `json:"email"`
	LocalPart   string     `json:"localPart"`
	DisplayName string     `json:"displayName"`
	QuotaBytes  int64      `json:"quotaBytes"` // 0 = unlimited
	UsedBytes   int64      `json:"usedBytes"`
	Suspended   bool       `json:"suspended"`
	IsOwner     bool       `json:"isOwner"`
	IsAdmin     bool       `json:"isAdmin"` // administrator of this domain
	CreatedAt   time.Time  `json:"createdAt"`
	LastLoginAt *time.Time `json:"lastLoginAt"`
	// SetupPending: still without a password (the setup link was not used
	// yet, store.User.SetupPending).
	SetupPending bool `json:"setupPending"`
}

func (s *service) mailboxDTO(ctx context.Context, u *store.User, d *store.Domain) MailboxDTO {
	local, _, _ := strings.Cut(u.Email, "@")
	adm, _ := IsDomainAdmin(ctx, s.st, d.ID, u.ID)
	return MailboxDTO{ID: u.ID, Email: u.Email, LocalPart: local, DisplayName: u.DisplayName, QuotaBytes: u.QuotaBytes,
		UsedBytes: u.UsedBytes, Suspended: u.Status == store.UserSuspended, IsOwner: d.Kind == store.DomainUser && u.ID == d.OwnerUserID,
		IsAdmin: adm, CreatedAt: u.CreatedAt.UTC(), LastLoginAt: tptr(u.LastLoginAt), SetupPending: u.SetupPending()}
}

// AliasDTO is an alias, a forward-only address or the catch-all.
type AliasDTO struct {
	ID        int64     `json:"id"`
	LocalPart string    `json:"localPart"` // "*" for the catch-all
	Email     string    `json:"email"`
	Kind      string    `json:"kind"` // alias | catchall
	Targets   []string  `json:"targets"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"createdAt"`
}

func (s *service) aliasDTO(ctx context.Context, a *store.Address) AliasDTO {
	targets := []string{}
	if a.UserID != 0 {
		if u, err := s.st.UserByID(ctx, a.UserID); err == nil {
			targets = append(targets, u.Email)
		}
	}
	targets = append(targets, a.Forwards...)
	return AliasDTO{ID: a.ID, LocalPart: a.LocalPart, Email: a.Email(), Kind: a.Kind, Targets: targets, Enabled: a.Enabled,
		CreatedAt: a.CreatedAt.UTC()}
}

// ---------------------------------------------------------------- mailboxes

func (s *service) mailboxesOn(ctx context.Context, d *store.Domain) ([]*store.User, error) {
	addrs, err := s.st.ListAddresses(ctx, store.AddressFilter{DomainID: d.ID})
	if err != nil {
		return nil, err
	}
	var out []*store.User
	for _, a := range addrs {
		if a.Kind != store.AddressMailbox || a.UserID == 0 {
			continue
		}
		u, err := s.st.UserByID(ctx, a.UserID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			return nil, err
		}
		out = append(out, u)
	}
	return out, nil
}

func (s *service) listMailboxes(w http.ResponseWriter, r *http.Request) error {
	acc, err := s.manage(r)
	if err != nil {
		return err
	}
	users, err := s.mailboxesOn(r.Context(), acc.d)
	if err != nil {
		return err
	}
	out := make([]MailboxDTO, 0, len(users))
	for _, u := range users {
		out = append(out, s.mailboxDTO(r.Context(), u, acc.d))
	}
	httpapi.JSON(w, http.StatusOK, httpapi.Page[MailboxDTO]{Items: out})
	return nil
}

// quotaFor checks a requested quota against the tier that applies on the
// domain (the owner's; the platform tier for domain administrators of
// platform domains; none for global admins); 0 = the tier's.
func (s *service) quotaFor(ctx context.Context, acc *access, owner *store.User, q int64) (int64, error) {
	if q < 0 {
		return 0, httpapi.Invalid(map[string]string{"quotaBytes": "The quota cannot be negative."})
	}
	var tier *store.Tier
	var err error
	switch {
	case acc.u.IsAdmin:
	case owner != nil:
		// The owner's base tier, never a plan grant's (store/grants.go):
		// mailbox storage comes from the base storage only (poolOf).
		tier, err = s.st.TierByID(ctx, owner.TierID)
	case acc.delegated():
		tier, err = s.platformTier(ctx)
	}
	if err != nil {
		return 0, err
	}
	if tier == nil {
		if q == 0 {
			return store.QuotaUnlimited, nil
		}
		return q, nil
	}
	if q == 0 {
		if tier.QuotaBytes == 0 {
			return store.QuotaUnlimited, nil
		}
		return tier.QuotaBytes, nil
	}
	if tier.QuotaBytes > 0 && q > tier.QuotaBytes {
		who := "Your plan"
		if acc.role != RoleOwner {
			who = "This domain's plan"
		}
		return 0, httpapi.Invalid(map[string]string{"quotaBytes": who + " allows at most " + humanBytes(tier.QuotaBytes) + " per mailbox."})
	}
	return q, nil
}

// defaultMailboxQuota is what a new domain mailbox gets from its owner's
// storage when no size is asked for (less if less is free).
const defaultMailboxQuota int64 = 1 << 30

// poolOf returns the storage a domain owner shares with the mailboxes on their
// domains: the owner's base tier quota plus the owner's bonus storage
// (referral program; store/quotabonus.go), which sits in the owner's own
// quota. 0 = nothing to account (platform domain, exempt caller, admin owner,
// unlimited tier or owner quota). Domain mailboxes take no part in the
// referral program, so the quotas under the owner carry no bonus.
//
// A plan grant's storage (trial, referral month: quota_grant_bytes,
// store/grants.go) is not in the pool: it stays with the owner's own
// mailbox, so it ends with the grant and never lives on in a mailbox.
func (s *service) poolOf(ctx context.Context, owner *store.User, exempt bool) (int64, error) {
	if owner == nil || exempt || owner.IsAdmin || owner.QuotaBytes == 0 {
		return 0, nil
	}
	tier, err := s.st.TierByID(ctx, owner.TierID)
	if err != nil || tier.QuotaBytes == 0 {
		return 0, err
	}
	return tier.QuotaBytes + owner.QuotaBonusBytes, nil
}

// allocate checks a requested quota for a new (mu == nil) or existing domain
// mailbox. Domain mailboxes draw storage from the owner's pool: the quota is
// taken from the owner's base storage (own quota less grant storage), and
// that plus all quotas of the accounts under the owner never exceed the
// pool. It returns the mailbox quota and the change of the owner's quota
// (0 = unchanged), which callers apply relatively (store.MovePoolQuota), so
// a plan grant that starts or ends meanwhile is kept. Callers hold
// s.poolMu.
func (s *service) allocate(ctx context.Context, owner *store.User, acc *access, mu *store.User, q int64) (int64, int64, error) {
	quota, err := s.quotaFor(ctx, acc, owner, q)
	if err != nil {
		return 0, 0, err
	}
	pool, err := s.poolOf(ctx, owner, acc.u.IsAdmin)
	if err != nil || pool == 0 {
		return quota, 0, err
	}
	base := owner.QuotaBytes - owner.QuotaGrantBytes
	free := min(owner.QuotaBytes-owner.UsedBytes, base)
	msg := "Not enough free storage. Mailboxes on your domains share your plan's " +
		humanBytes(pool) + " with your own mailbox, which has " + humanBytes(max(free, 0)) + " left to give."
	if owner.QuotaGrantBytes > 0 {
		msg += " Storage from a trial or a free month stays with your own mailbox."
	}
	noRoom := httpapi.Invalid(map[string]string{"quotaBytes": msg})
	if q == 0 {
		if mu != nil {
			return 0, 0, httpapi.Invalid(map[string]string{"quotaBytes": "Choose a size: the storage comes from your own plan."})
		}
		quota = min(defaultMailboxQuota, free)
		if quota <= 0 {
			return 0, 0, noRoom
		}
	}
	var old, except int64
	if mu != nil {
		old, except = mu.QuotaBytes, mu.ID
	}
	others, unlimited, err := s.allocated(ctx, owner.ID, except)
	if err != nil {
		return 0, 0, err
	}
	if delta := quota - old; delta >= 0 {
		newBase := base - delta
		if owner.QuotaBytes-delta < owner.UsedBytes || newBase <= 0 {
			return 0, 0, noRoom
		}
		if unlimited || newBase+others+quota > pool {
			return 0, 0, httpapi.Invalid(map[string]string{"quotaBytes": "Your plan's " + humanBytes(pool) +
				" of storage are fully given out. Make other mailboxes smaller first."})
		}
		return quota, -delta, nil
	} else {
		// Shrinking gives the storage back to the owner, within the pool.
		newBase := min(base-delta, pool-others-quota)
		if unlimited || newBase <= base {
			return quota, 0, nil
		}
		return quota, newBase - base, nil
	}
}

// errPoolChanged: the owner's storage changed while a mailbox quota was
// being set (store.MovePoolQuota refused); trying again works.
var errPoolChanged = httpapi.Conflict("pool_changed", "Your storage changed meanwhile. Try again.")

// movePool applies an allocation (store.MovePoolQuota).
func (s *service) movePool(ctx context.Context, ownerID, delta, mailboxID, quota int64) error {
	if s.beforePoolWrite != nil {
		s.beforePoolWrite()
	}
	err := s.st.MovePoolQuota(ctx, ownerID, delta, mailboxID, quota)
	if errors.Is(err, store.ErrQuotaExceeded) {
		return errPoolChanged
	}
	return err
}

// release gives the quota of a deleted domain mailbox back to the owner.
// Callers hold s.poolMu.
func (s *service) release(ctx context.Context, owner, mu *store.User) {
	pool, err := s.poolOf(ctx, owner, false)
	if err != nil || pool == 0 || mu.QuotaBytes == 0 {
		return
	}
	others, unlimited, err := s.allocated(ctx, owner.ID, mu.ID)
	if err != nil || unlimited {
		return
	}
	base := owner.QuotaBytes - owner.QuotaGrantBytes
	if n := min(base+mu.QuotaBytes, pool-others); n > base {
		if err := s.movePool(ctx, owner.ID, n-base, 0, 0); err != nil {
			s.a.Log.Warn("domains: give back quota", "owner", owner.ID, "err", err)
		}
	}
}

func humanBytes(n int64) string {
	const gb, mb = 1 << 30, 1 << 20
	switch {
	case n >= gb && n%gb == 0:
		return strconv.FormatInt(n/gb, 10) + " GB"
	case n >= mb:
		return strconv.FormatInt(n/mb, 10) + " MB"
	}
	return strconv.FormatInt(n, 10) + " bytes"
}

func (s *service) createMailbox(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	acc, err := s.manage(r)
	if err != nil {
		return err
	}
	d, u := acc.d, acc.u
	var in struct {
		LocalPart   string `json:"localPart"`
		DisplayName string `json:"displayName"`
		Password    string `json:"password"`
		QuotaBytes  int64  `json:"quotaBytes"`
		// Setup: "link" (the default) answers a setup link the owner hands
		// to the person the mailbox is for; "password" sets Password as the
		// first one, which they must change (docs/E2EE.md, "Account creation").
		Setup string `json:"setup"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if !d.Verified() {
		return errNotVerified
	}
	local := strings.ToLower(strings.TrimSpace(in.LocalPart))
	fields := map[string]string{}
	codes := map[string]string{}
	if strings.Contains(local, store.SubaddressSeparator) {
		fields["localPart"] = plusNotAllowed
	} else if !store.ValidNewLocalPart(local) {
		fields["localPart"] = "Use letters, numbers, dots, dashes and underscores."
	}
	byPassword := false
	switch in.Setup {
	case "", "link":
	case "password":
		byPassword = true
		if err := auth.ValidatePassword(in.Password, local, local+"@"+d.Name, in.DisplayName); err != nil {
			fields["password"] = err.Error()
			codes["password"] = httpapi.PasswordCode(err)
		}
	default:
		fields["setup"] = `"link" or "password"`
	}
	if len(in.DisplayName) > 100 {
		fields["displayName"] = "The name is too long."
	}
	if len(fields) > 0 {
		return httpapi.Invalid(fields).WithCodes(codes)
	}
	if err := s.checkReserved(ctx, acc, local); err != nil {
		return err
	}
	owner, err := s.owner(ctx, d)
	if err != nil {
		return err
	}
	if owner != nil && !u.IsAdmin {
		if sub, err := s.isDomainMailbox(ctx, owner); err != nil {
			return err
		} else if sub {
			return errMailboxAccount
		}
		effTier, err := s.st.EffectiveTierID(ctx, owner.ID)
		if err != nil {
			return err
		}
		max, err := MaxMailboxes(ctx, s.st, effTier)
		if err != nil {
			return err
		}
		use, err := s.usage(ctx, owner.ID)
		if err != nil {
			return err
		}
		if max != store.Unlimited && use.Mailboxes >= max {
			return errLimit("mailboxes")
		}
	}
	// Never a sign-in v1 account: it waits without a credential for the
	// setup link or the first password (firstCredential).
	p := store.CreateUserParams{Email: local + "@" + d.Name, DisplayName: strings.TrimSpace(in.DisplayName),
		PendingSetup: true, AuthKDF: s.a.Keys.KDF().String()}
	if owner != nil {
		// The owner's base tier, never a plan grant's (store/grants.go): a
		// grant must not outlive itself in the accounts made under it.
		p.TierID = owner.TierID
		if !owner.IsAdmin {
			// Own restricted tier: no domains, mailboxes or aliases of its own.
			if p.TierID, err = s.mailboxTier(ctx); err != nil {
				return err
			}
		}
	}
	s.poolMu.Lock()
	defer s.poolMu.Unlock()
	platform := owner == nil && acc.delegated()
	if platform {
		// Domain administrator of a platform domain: the platform tier's limits.
		tier, err := s.platformTier(ctx)
		if err != nil {
			return err
		}
		max, err := MaxMailboxes(ctx, s.st, tier.ID)
		if err != nil {
			return err
		}
		n, _, _, err := s.platformCounts(ctx, d.ID)
		if err != nil {
			return err
		}
		if max != store.Unlimited && n >= max {
			return errDomainLimit("mailboxes")
		}
		p.TierID = tier.ID
	}
	if owner != nil {
		if owner, err = s.st.UserByID(ctx, owner.ID); err != nil { // fresh quota and usage
			return err
		}
	}
	quota, ownerDelta, err := s.allocate(ctx, owner, acc, nil, in.QuotaBytes)
	if err != nil {
		return err
	}
	p.QuotaBytes = quota
	// Relative changes only (store.MovePoolQuota): taking the storage and,
	// on failure, giving it back never overwrites a grant change made
	// meanwhile.
	giveBack := func() {
		if ownerDelta != 0 {
			if err := s.st.MovePoolQuota(ctx, owner.ID, -ownerDelta, 0, 0); err != nil {
				s.a.Log.Warn("domains: give back quota", "owner", owner.ID, "err", err)
			}
		}
	}
	if ownerDelta != 0 {
		if err := s.movePool(ctx, owner.ID, ownerDelta, 0, 0); err != nil {
			return err
		}
	}
	nu, err := s.st.CreateUser(ctx, p)
	if err != nil {
		giveBack()
		if errors.Is(err, store.ErrExists) {
			return httpapi.Invalid(map[string]string{"localPart": "This address is already taken."})
		}
		return err
	}
	link, err := s.firstCredential(ctx, nu, byPassword, in.Password)
	if err != nil {
		// The account is gone again: so is the storage it took.
		giveBack()
		if errors.Is(err, store.ErrSetupDone) {
			return errAlreadySetUp
		}
		if httpapi.PasswordCode(err) != "" {
			return httpapi.InvalidPassword("password", err)
		}
		return err
	}
	if nu, err = s.st.UserByID(ctx, nu.ID); err != nil { // with its credential
		return err
	}
	if platform {
		if err := s.trackPlatform(ctx, "domains_platform_mailboxes", nu.ID, d.ID, u.ID); err != nil {
			return err
		}
	}
	setup := "link"
	if byPassword {
		setup = "password"
	}
	s.auditAs(r, acc, "domain.mailbox.create", nu.Email, map[string]any{"setup": setup})
	httpapi.JSON(w, http.StatusCreated, createdMailbox{MailboxDTO: s.mailboxDTO(ctx, nu, d), SetupURL: link})
	return nil
}

// createdMailbox is the answer of createMailbox: the mailbox, and its setup
// link once (setup "link"; the server keeps only its hash). The link goes
// to the owner, never by mail to the new mailbox, which nobody reads yet.
type createdMailbox struct {
	MailboxDTO
	SetupURL string `json:"setupUrl,omitempty"`
}

// errAlreadySetUp: the mailbox has a password already (its own, set through
// the setup link), which is never overwritten.
var errAlreadySetUp = httpapi.Conflict("already_set_up", "This mailbox already has a password.")

// firstCredential gives a new mailbox account (made with PendingSetup) a
// setup link (returned as an absolute URL) or the given password
// (keyring.Service.SetInitialByOther). One that gets neither is deleted.
func (s *service) firstCredential(ctx context.Context, u *store.User, byPassword bool, password string) (string, error) {
	var link string
	var err error
	if byPassword {
		err = s.a.Keys.SetInitialByOther(ctx, u, password)
	} else {
		var sl *store.SetupLink
		if sl, err = s.st.NewSetupToken(ctx, u.ID, httpapi.UserFrom(ctx).ID); err == nil {
			link = s.a.Cfg.WebURL(store.SetupPath(sl.Token))
		}
	}
	if err != nil && !errors.Is(err, store.ErrSetupDone) { // a password of its own stays
		if derr := s.st.DeleteUser(ctx, u.ID); derr != nil {
			s.a.Log.Warn("new mailbox left without a credential", "user", u.ID, "err", derr)
		}
	}
	if err != nil {
		return "", err
	}
	return link, nil
}

// mailboxSetupLink answers POST /api/domains/{id}/mailboxes/{uid}/setup-link:
// a new setup link for a mailbox still waiting for its setup (the earlier
// one stops working). The domain's owner's (and global administrators',
// who also have the admin panel's route), never a delegated domain
// administrator's: a new link revokes the one the owner handed over and
// gets its holder the account, without any by_other mark. Who had issued
// the replaced link is in the audit entry.
func (s *service) mailboxSetupLink(w http.ResponseWriter, r *http.Request) error {
	acc, err := s.manage(r)
	if err != nil {
		return err
	}
	if acc.delegated() {
		return httpapi.Forbidden("owner_only", "Only the domain's owner gives out a new setup link.")
	}
	mu, err := s.mailboxFor(r, acc)
	if err != nil {
		return err
	}
	if mu.ID == acc.u.ID {
		return httpapi.BadRequest("self", "You cannot do this for your own account.")
	}
	sl, err := s.st.NewSetupToken(r.Context(), mu.ID, acc.u.ID)
	if errors.Is(err, store.ErrSetupDone) {
		return errAlreadySetUp
	} else if err != nil {
		return err
	}
	var detail map[string]any
	if sl.Replaced {
		prev := "cli"
		if sl.PreviousIssuer != 0 {
			prev = strconv.FormatInt(sl.PreviousIssuer, 10)
			if pu, err := s.st.UserByID(r.Context(), sl.PreviousIssuer); err == nil {
				prev = pu.Email
			}
		}
		detail = map[string]any{"replaced": true, "previousIssuer": prev}
	}
	s.auditAs(r, acc, "domain.mailbox.setup_link", mu.Email, detail)
	httpapi.JSON(w, http.StatusOK, map[string]string{"setupUrl": s.a.Cfg.WebURL(store.SetupPath(sl.Token))})
	return nil
}

// mailboxFor loads {uid} and checks that the caller may manage it: an account
// whose login and mailbox address are both on d, and never a team account
// unless the caller ranks above it. Domain administrators never get
// protected accounts.
func (s *service) mailboxFor(r *http.Request, acc *access) (*store.User, error) {
	d, caller := acc.d, acc.u
	uid, err := httpapi.PathInt64(r, "uid")
	if err != nil {
		return nil, err
	}
	mu, err := s.st.UserByID(r.Context(), uid)
	if err != nil {
		return nil, err
	}
	if _, dom, err := store.SplitAddress(mu.Email); err != nil || dom != d.Name {
		return nil, httpapi.ErrNotFound
	}
	addrs, err := s.st.ListAddresses(r.Context(), store.AddressFilter{DomainID: d.ID, UserID: mu.ID})
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(addrs, func(a *store.Address) bool { return a.Kind == store.AddressMailbox && a.UserID == mu.ID }) {
		return nil, httpapi.ErrNotFound
	}
	// A team account (store/staff.go) is managed here only by its own user
	// or by a higher rank (store.User.MayActOn): a domain owner never takes
	// over the account of support or a moderator, and an administrator
	// never that of another administrator or the owner, which the admin
	// panel refuses too.
	if mu.IsStaff() && mu.ID != caller.ID && !caller.MayActOn(mu) {
		return nil, httpapi.ErrForbidden
	}
	if acc.delegated() {
		if p, err := s.protected(r.Context(), caller, mu.ID); err != nil {
			return nil, err
		} else if p {
			return nil, errProtected
		}
	}
	return mu, nil
}

func (s *service) updateMailbox(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	acc, err := s.manage(r)
	if err != nil {
		return err
	}
	d, u := acc.d, acc.u
	mu, err := s.mailboxFor(r, acc)
	if err != nil {
		return err
	}
	var in struct {
		DisplayName *string `json:"displayName"`
		QuotaBytes  *int64  `json:"quotaBytes"`
		Suspended   *bool   `json:"suspended"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	var up store.UserUpdate
	if in.DisplayName != nil {
		n := strings.TrimSpace(*in.DisplayName)
		if len(n) > 100 {
			return httpapi.Invalid(map[string]string{"displayName": "The name is too long."})
		}
		up.DisplayName = &n
	}
	var owner *store.User
	var ownerDelta, newQuota int64
	if in.QuotaBytes != nil {
		if mu.ID == d.OwnerUserID && !u.IsAdmin {
			return httpapi.BadRequest("self", "Your own storage comes with your plan.")
		}
		s.poolMu.Lock()
		defer s.poolMu.Unlock()
		if owner, err = s.owner(ctx, d); err != nil {
			return err
		}
		q, od, err := s.allocate(ctx, owner, acc, mu, *in.QuotaBytes)
		if err != nil {
			return err
		}
		if q == store.QuotaUnlimited {
			q = 0
		}
		newQuota, ownerDelta = q, od
		if od == 0 {
			up.QuotaBytes = &q
		}
	}
	if in.Suspended != nil {
		if mu.ID == u.ID {
			return httpapi.BadRequest("self", "You cannot suspend yourself.")
		}
		st := store.UserActive
		if *in.Suspended {
			st = store.UserSuspended
		}
		up.Status = &st
	}
	// Storage moves between owner and mailbox in one transaction, the
	// owner's side relative to the stored quota (store.MovePoolQuota).
	if ownerDelta != 0 {
		if err := s.movePool(ctx, owner.ID, ownerDelta, mu.ID, newQuota); err != nil {
			return err
		}
	}
	if err := s.st.UpdateUser(ctx, mu.ID, up); err != nil {
		return err
	}
	if in.Suspended != nil && *in.Suspended {
		_ = s.st.DeleteUserSessions(ctx, mu.ID, "")
	}
	detail := map[string]any{}
	if in.QuotaBytes != nil {
		detail["quotaBytes"] = newQuota
	}
	if in.Suspended != nil {
		detail["suspended"] = *in.Suspended
	}
	if up.DisplayName != nil {
		detail["displayName"] = *up.DisplayName
	}
	s.auditAs(r, acc, "domain.mailbox.update", mu.Email, detail)
	if mu, err = s.st.UserByID(ctx, mu.ID); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, s.mailboxDTO(ctx, mu, d))
	return nil
}

func (s *service) mailboxPassword(w http.ResponseWriter, r *http.Request) error {
	acc, err := s.manage(r)
	if err != nil {
		return err
	}
	u := acc.u
	mu, err := s.mailboxFor(r, acc)
	if err != nil {
		return err
	}
	if mu.ID == u.ID {
		return httpapi.BadRequest("self", "Change your own password in Settings.")
	}
	var in struct {
		Password string `json:"password"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := auth.ValidatePassword(in.Password, mu.Email, mu.AccountNumber, mu.DisplayName); err != nil {
		return httpapi.InvalidPassword("password", err)
	}
	// As for an admin reset: the account is on sign-in v2 with a new key
	// generation, and no recovery key for whoever set the password.
	if err := s.a.Keys.ResetByOther(r.Context(), mu, in.Password, ""); err != nil {
		return err
	}
	s.auditAs(r, acc, "domain.mailbox.password", mu.Email, nil)
	httpapi.NoContent(w)
	return nil
}

func (s *service) deleteMailbox(w http.ResponseWriter, r *http.Request) error {
	acc, err := s.manage(r)
	if err != nil {
		return err
	}
	d, u := acc.d, acc.u
	mu, err := s.mailboxFor(r, acc)
	if err != nil {
		return err
	}
	if mu.ID == u.ID {
		return httpapi.BadRequest("self", "You cannot delete your own account here.")
	}
	s.poolMu.Lock()
	defer s.poolMu.Unlock()
	if err := s.st.DeleteUser(r.Context(), mu.ID); err != nil {
		return err
	}
	if owner, err := s.owner(r.Context(), d); err == nil && owner != nil && owner.ID != mu.ID {
		s.release(r.Context(), owner, mu)
	}
	s.auditAs(r, acc, "domain.mailbox.delete", mu.Email, nil)
	httpapi.NoContent(w)
	return nil
}

// ---------------------------------------------------------------- aliases

func (s *service) listAliases(w http.ResponseWriter, r *http.Request) error {
	acc, err := s.manage(r)
	if err != nil {
		return err
	}
	addrs, err := s.st.ListAddresses(r.Context(), store.AddressFilter{DomainID: acc.d.ID})
	if err != nil {
		return err
	}
	// Hide-my-email aliases are not listed, not even to global admins: the
	// list would tie each one to its owner (docs/ARCHITECTURE.md 5b).
	hidden, err := aliases.HiddenOn(r.Context(), s.st, acc.d.ID)
	if err != nil {
		return err
	}
	out := []AliasDTO{}
	for _, a := range addrs {
		if a.Kind == store.AddressMailbox || hidden[a.ID] {
			continue
		}
		out = append(out, s.aliasDTO(r.Context(), a))
	}
	httpapi.JSON(w, http.StatusOK, httpapi.Page[AliasDTO]{Items: out})
	return nil
}

// splitTargets validates targets and picks the local delivery user: the
// first target that is a mailbox on this domain or the caller's own
// address. Everything else is a forward (local or external).
func (s *service) splitTargets(ctx context.Context, d *store.Domain, caller *store.User, self string, targets []string) (int64, []string, error) {
	var userID int64
	var fwd []string
	seen := map[string]bool{}
	for _, t := range targets {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		l, dom, err := store.SplitAddress(t)
		if err != nil || l == "" || strings.ContainsAny(l, " \t\r\n<>,;") {
			return 0, nil, httpapi.Invalid(map[string]string{"targets": t + " is not a valid email address."})
		}
		e := l + "@" + dom
		if e == self {
			return 0, nil, httpapi.Invalid(map[string]string{"targets": "An address cannot forward to itself."})
		}
		if seen[e] {
			continue
		}
		seen[e] = true
		if userID == 0 {
			if e == caller.Email {
				userID = caller.ID
				continue
			}
			if dom == d.Name {
				if u, err := s.st.UserByEmail(ctx, e); err == nil && strings.HasSuffix(u.Email, "@"+d.Name) {
					userID = u.ID
					continue
				}
			}
		}
		fwd = append(fwd, e)
	}
	if userID == 0 && len(fwd) == 0 {
		return 0, nil, httpapi.Invalid(map[string]string{"targets": "Add at least one address to deliver to."})
	}
	if len(fwd) > 20 {
		return 0, nil, httpapi.Invalid(map[string]string{"targets": "At most 20 forwarding addresses."})
	}
	return userID, fwd, nil
}

// Limits on forwards to outside addresses (aliases and catch-alls of user
// domains), so a domain cannot fan one message out to many strangers.
const (
	maxExternalPerAlias = 5
	maxExternalPerOwner = 20
)

// externals returns the forwards that leave this server.
func (s *service) externals(ctx context.Context, fwd []string) ([]string, error) {
	var out []string
	for _, e := range fwd {
		_, dom, err := store.SplitAddress(e)
		if err != nil {
			out = append(out, e)
			continue
		}
		local, err := s.isLocalDomain(ctx, dom)
		if err != nil {
			return nil, err
		}
		if !local {
			out = append(out, e)
		}
	}
	return out, nil
}

// errUnconfirmedTarget: outside forward targets must be addresses the domain
// owner added and confirmed under Settings → Forwarding (the confirmation mail
// proves the target agrees to receive the forwards).
func errUnconfirmedTarget(addr string) error {
	msg := addr + " is not a confirmed forwarding address. Add it under Settings → Forwarding and confirm it from that mailbox first."
	return &httpapi.Error{Status: http.StatusUnprocessableEntity, Code: "forward_target_unconfirmed", Message: msg,
		Fields: map[string]string{"targets": msg}}
}

// checkForwards enforces the rules for outside forwards of an alias on d:
// only to confirmed forwarding addresses of the domain owner (or of the
// acting domain administrator), at most maxExternalPerAlias per alias and
// maxExternalPerOwner over all of the owner's domains (on a platform domain:
// over the aliases its domain administrators made). prev are the alias's
// current forwards (nil for a new one). Global admins are exempt.
func (s *service) checkForwards(ctx context.Context, acc *access, owner *store.User, fwd, prev []string) error {
	caller := acc.u
	if caller.IsAdmin {
		return nil
	}
	ext, err := s.externals(ctx, fwd)
	if err != nil || len(ext) == 0 {
		return err
	}
	if owner == nil && !acc.delegated() {
		return httpapi.ErrForbidden
	}
	if len(ext) > maxExternalPerAlias {
		return httpapi.Invalid(map[string]string{"targets": "At most " + strconv.Itoa(maxExternalPerAlias) +
			" addresses outside this server per alias."})
	}
	confirmed := map[string]bool{}
	for _, who := range []*store.User{owner, caller} {
		if who == nil {
			continue
		}
		f, err := s.st.GetForwarding(ctx, who.ID)
		if err != nil {
			return err
		}
		for _, t := range f.Targets {
			if !t.VerifiedAt.IsZero() {
				confirmed[strings.ToLower(t.Address)] = true
			}
		}
	}
	for _, e := range ext {
		if !confirmed[strings.ToLower(e)] {
			return errUnconfirmedTarget(e)
		}
	}
	var current int64
	if owner != nil {
		use, err := s.usage(ctx, owner.ID)
		if err != nil {
			return err
		}
		current = use.ExternalTargets
	} else if _, _, current, err = s.platformCounts(ctx, acc.d.ID); err != nil {
		return err
	}
	old, err := s.externals(ctx, prev)
	if err != nil {
		return err
	}
	if current-int64(len(old))+int64(len(ext)) > maxExternalPerOwner {
		return &httpapi.Error{Status: http.StatusForbidden, Code: "limit_reached",
			Message: "Your domains forward to at most " + strconv.Itoa(maxExternalPerOwner) + " addresses outside this server."}
	}
	return nil
}

// plusNotAllowed is the field error for a new address with a "+": that is
// subaddressing (name+tag@), never part of a new address (store.ValidNewLocalPart).
const plusNotAllowed = `"+" is not allowed in a new address: it is used for name+tag addresses.`

func (s *service) createAlias(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	acc, err := s.manage(r)
	if err != nil {
		return err
	}
	d, u := acc.d, acc.u
	var in struct {
		LocalPart string   `json:"localPart"`
		Targets   []string `json:"targets"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if !d.Verified() {
		return errNotVerified
	}
	local := strings.ToLower(strings.TrimSpace(in.LocalPart))
	kind := store.AddressAlias
	if local == "*" {
		kind = store.AddressCatchAll
		if s.st.DomainPartner(d.Name) != "" { // internal/store/paired.go
			return httpapi.Invalid(map[string]string{"localPart": "A paired domain cannot have a catch-all."})
		}
	} else if strings.Contains(local, store.SubaddressSeparator) {
		return httpapi.Invalid(map[string]string{"localPart": plusNotAllowed})
	} else if !store.ValidNewLocalPart(local) {
		return httpapi.Invalid(map[string]string{"localPart": "Use letters, numbers, dots, dashes and underscores."})
	}
	if err := s.checkReserved(ctx, acc, local); err != nil {
		return err
	}
	owner, err := s.owner(ctx, d)
	if err != nil {
		return err
	}
	platform := owner == nil && acc.delegated()
	if platform && kind == store.AddressAlias {
		tier, err := s.platformTier(ctx)
		if err != nil {
			return err
		}
		_, n, _, err := s.platformCounts(ctx, d.ID)
		if err != nil {
			return err
		}
		if tier.MaxAliases != store.Unlimited && n >= tier.MaxAliases {
			return errDomainLimit("aliases")
		}
	}
	if owner != nil && !u.IsAdmin && kind == store.AddressAlias {
		l, err := s.st.UserLimits(ctx, owner.ID)
		if err != nil {
			return err
		}
		use, err := s.usage(ctx, owner.ID)
		if err != nil {
			return err
		}
		if l.MaxAliases != store.Unlimited && use.Aliases >= l.MaxAliases {
			return errLimit("aliases")
		}
	}
	userID, fwd, err := s.splitTargets(ctx, d, u, local+"@"+d.Name, in.Targets)
	if err != nil {
		return err
	}
	if err := s.checkForwards(ctx, acc, owner, fwd, nil); err != nil {
		return err
	}
	// A paired platform domain (internal/paired): the name's partner on the
	// other domain belongs to whoever has it, nobody else gets this one.
	if kind == store.AddressAlias {
		if conflict, err := paired.Load(s.a.Cfg).Conflict(ctx, s.st, local, d.Name, userID); err != nil {
			return err
		} else if conflict {
			return httpapi.Invalid(map[string]string{"localPart": "This address is already taken."})
		}
	}
	a, err := s.st.CreateAddress(ctx, store.CreateAddressParams{DomainID: d.ID, LocalPart: local, Kind: kind, UserID: userID, Forwards: fwd})
	if err != nil {
		if errors.Is(err, store.ErrExists) {
			msg := "This address is already taken."
			if kind == store.AddressCatchAll {
				msg = "The domain already has a catch-all."
			}
			return httpapi.Invalid(map[string]string{"localPart": msg})
		}
		return err
	}
	if platform {
		if err := s.trackPlatform(ctx, "domains_platform_aliases", a.ID, d.ID, u.ID); err != nil {
			return err
		}
	}
	if u.IsAdmin {
		// checkForwards exempts global admins: delivery follows these
		// outside targets on their approval (forwards.go).
		if err := ApproveForwards(ctx, s.st, a.ID, fwd); err != nil {
			return err
		}
	}
	s.auditAs(r, acc, "domain.alias.create", a.Email(), map[string]any{"targets": in.Targets})
	httpapi.JSON(w, http.StatusCreated, s.aliasDTO(ctx, a))
	return nil
}

// aliasFor loads {aid} on the domain. A hide-my-email alias is 404 for
// everyone, global admins included: only its owner manages it, through
// /api/aliases. Domain administrators may not change aliases that deliver to
// a protected account other than themselves (see protected), nor reserved
// names on platform domains.
func (s *service) aliasFor(r *http.Request, acc *access) (*store.Address, error) {
	aid, err := httpapi.PathInt64(r, "aid")
	if err != nil {
		return nil, err
	}
	a, err := s.st.AddressByID(r.Context(), aid)
	if err != nil {
		return nil, err
	}
	if a.DomainID != acc.d.ID || a.Kind == store.AddressMailbox {
		return nil, httpapi.ErrNotFound
	}
	if hidden, err := aliases.IsHidden(r.Context(), s.st, a.ID); err != nil {
		return nil, err
	} else if hidden {
		return nil, httpapi.ErrNotFound
	}
	// An alias delivering to a team account (store/staff.go) is that
	// account's mail: retargeting or deleting it needs a rank above it, as
	// for its mailbox (mailboxFor); delegated administrators never get it
	// (protected, below).
	if a.UserID != 0 && a.UserID != acc.u.ID && !acc.delegated() {
		if au, err := s.st.UserByID(r.Context(), a.UserID); err == nil && au.IsStaff() && !acc.u.MayActOn(au) {
			return nil, httpapi.ErrForbidden
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
	}
	if acc.delegated() {
		if a.UserID != 0 && a.UserID != acc.u.ID {
			if p, err := s.protected(r.Context(), acc.u, a.UserID); err != nil {
				return nil, err
			} else if p {
				return nil, errProtected
			}
		}
		if err := s.checkReserved(r.Context(), acc, a.LocalPart); err != nil {
			return nil, errProtected
		}
	}
	return a, nil
}

func (s *service) updateAlias(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	acc, err := s.manage(r)
	if err != nil {
		return err
	}
	d, u := acc.d, acc.u
	a, err := s.aliasFor(r, acc)
	if err != nil {
		return err
	}
	var in struct {
		Targets []string `json:"targets"`
		Enabled *bool    `json:"enabled"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	owner, err := s.owner(ctx, d)
	if err != nil {
		return err
	}
	if in.Targets == nil && in.Enabled != nil && *in.Enabled && !a.Enabled {
		// Turning an alias back on re-checks its forwards too.
		if err := s.checkForwards(ctx, acc, owner, a.Forwards, a.Forwards); err != nil {
			return err
		}
	}
	if in.Targets != nil {
		userID, fwd, err := s.splitTargets(ctx, d, u, a.Email(), in.Targets)
		if err != nil {
			return err
		}
		if err := s.checkForwards(ctx, acc, owner, fwd, a.Forwards); err != nil {
			return err
		}
		if userID == a.UserID {
			if err := s.st.SetAddressForwards(ctx, a.ID, fwd); err != nil {
				return err
			}
		} else {
			// The local recipient changed: update the row in place, in one
			// transaction. Its local part does not change, so the checks for
			// new local parts (no "+", aliases_issued) must not run: an older
			// alias that would fail them today keeps working with its forwards.
			// It keeps counting against the platform tier.
			track := owner == nil && acc.delegated()
			if err := s.st.Write(ctx, func(tx *store.Tx) error {
				if err := tx.SetAddressDestination(ctx, a.ID, userID, fwd); err != nil {
					return err
				}
				if !track {
					return nil
				}
				_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO domains_platform_aliases (address_id, domain_id, created_by, created_at)
					VALUES (?, ?, ?, ?)`, a.ID, d.ID, u.ID, tx.Now())
				return err
			}); errors.Is(err, store.ErrPairedTaken) {
				return httpapi.Invalid(map[string]string{"targets": "On the paired domain this name goes somewhere else."})
			} else if err != nil {
				return err
			}
		}
		if err := pruneApprovals(ctx, s.st, a.ID); err != nil {
			return err
		}
		if u.IsAdmin {
			if err := ApproveForwards(ctx, s.st, a.ID, fwd); err != nil {
				return err
			}
		}
	}
	if in.Enabled != nil {
		if err := s.st.SetAddressEnabled(ctx, a.ID, *in.Enabled); err != nil {
			return err
		}
	}
	detail := map[string]any{}
	if in.Targets != nil {
		detail["targets"] = in.Targets
	}
	if in.Enabled != nil {
		detail["enabled"] = *in.Enabled
	}
	s.auditAs(r, acc, "domain.alias.update", a.Email(), detail)
	if a, err = s.st.AddressByID(ctx, a.ID); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, s.aliasDTO(ctx, a))
	return nil
}

func (s *service) deleteAlias(w http.ResponseWriter, r *http.Request) error {
	acc, err := s.manage(r)
	if err != nil {
		return err
	}
	a, err := s.aliasFor(r, acc)
	if err != nil {
		return err
	}
	if err := s.st.DeleteAddress(r.Context(), a.ID); err != nil {
		return err
	}
	s.auditAs(r, acc, "domain.alias.delete", a.Email(), nil)
	httpapi.NoContent(w)
	return nil
}
