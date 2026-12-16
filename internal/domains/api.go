package domains

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"uplancemail/internal/dkimkeys"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/notices"
	"uplancemail/internal/store"
)

func (s *service) routes() {
	api := s.a.API
	api.User("GET /api/domains", s.list)
	api.User("POST /api/domains", s.add)
	api.User("GET /api/domains/limits", s.limits)
	api.User("GET /api/domains/mobileconfig", s.mobileconfig)
	api.User("GET /api/domains/{id}", s.get)
	api.User("DELETE /api/domains/{id}", s.remove)
	api.User("POST /api/domains/{id}/verify", s.verify)
	api.User("GET /api/domains/{id}/dns", s.dnsGet)
	api.User("POST /api/domains/{id}/dns/check", s.dnsCheck)

	// DKIM key rotation (dkimrotate.go) and transport security settings (mtasts.go).
	api.User("GET /api/domains/{id}/dkim", s.dkimStatus)
	api.User("POST /api/domains/{id}/dkim/rotate", s.dkimRotate)
	api.User("POST /api/domains/{id}/dkim/verify", s.dkimVerify)
	api.User("POST /api/domains/{id}/dkim/activate", s.dkimActivate)
	api.User("DELETE /api/domains/{id}/dkim/pending", s.dkimCancel)
	api.Admin("GET /api/domains/security", s.securityGet)
	api.Admin("PUT /api/domains/security", s.securityPut)

	api.User("GET /api/domains/{id}/mailboxes", s.listMailboxes)
	api.User("POST /api/domains/{id}/mailboxes", s.createMailbox)
	api.User("PATCH /api/domains/{id}/mailboxes/{uid}", s.updateMailbox)
	api.User("POST /api/domains/{id}/mailboxes/{uid}/password", s.mailboxPassword)
	api.User("POST /api/domains/{id}/mailboxes/{uid}/setup-link", s.mailboxSetupLink)
	api.User("DELETE /api/domains/{id}/mailboxes/{uid}", s.deleteMailbox)

	api.User("GET /api/domains/{id}/aliases", s.listAliases)
	api.User("POST /api/domains/{id}/aliases", s.createAlias)
	api.User("PUT /api/domains/{id}/aliases/{aid}", s.updateAlias)
	api.User("DELETE /api/domains/{id}/aliases/{aid}", s.deleteAlias)

	api.User("GET /api/domains/{id}/limits", s.domainLimits)
	api.User("GET /api/domains/{id}/admins", s.listAdmins)
	api.User("POST /api/domains/{id}/admins", s.addAdmin)
	api.User("DELETE /api/domains/{id}/admins/{uid}", s.removeAdmin)
	s.inviteRoutes(api)

	// Outside forwards kept at the upgrade, waiting for a decision (forwardreview.go).
	// Moderation work (store/staff.go): moderators decide them too.
	api.Staff(store.PermModerate, "GET /api/admin/forward-reviews", s.listForwardReviews)
	api.Staff(store.PermModerate, "POST /api/admin/forward-reviews/approve", s.approveForwardReview)
	api.Staff(store.PermModerate, "POST /api/admin/forward-reviews/remove", s.removeForwardReview)

	s.autoconfigRoutes()
}

// ---------------------------------------------------------------- DTOs

// DomainDTO is a domain as the owner sees it (web: features/domains/types.ts).
type DomainDTO struct {
	ID           int64      `json:"id"`
	Name         string     `json:"name"`        // ASCII (punycode)
	DisplayName  string     `json:"displayName"` // Unicode form
	Kind         string     `json:"kind"`
	OwnerUserID  int64      `json:"ownerUserId"`
	Verified     bool       `json:"verified"`
	VerifiedAt   *time.Time `json:"verifiedAt"`
	VerifyHost   string     `json:"verifyHost"`
	VerifyToken  string     `json:"verifyToken"`
	DKIMSelector string     `json:"dkimSelector"`
	MailEnabled  bool       `json:"mailEnabled"`
	DNSStatus    string     `json:"dnsStatus"` // last check: ok/warn/error/unknown; "" = never checked
	DNSCheckedAt *time.Time `json:"dnsCheckedAt"`
	Mailboxes    int64      `json:"mailboxes"`
	Aliases      int64      `json:"aliases"`
	CreatedAt    time.Time  `json:"createdAt"`
	Role         string     `json:"role"` // the caller's: owner | admin | global (see admins.go)
}

func tptr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

// UnicodeName is the display form of an IDN.
func UnicodeName(ascii string) string {
	if u, err := idna.Display.ToUnicode(ascii); err == nil {
		return u
	}
	return ascii
}

func (s *service) dto(ctx context.Context, d *store.Domain, role string) (DomainDTO, error) {
	c, err := s.counts(ctx, d.ID)
	if err != nil {
		return DomainDTO{}, err
	}
	st, at, err := s.checkSummary(ctx, d.ID)
	if err != nil {
		return DomainDTO{}, err
	}
	token := d.VerifyToken
	if role == RoleAdmin {
		token = "" // proving ownership is the owner's business
	}
	return DomainDTO{ID: d.ID, Name: d.Name, DisplayName: UnicodeName(d.Name), Kind: d.Kind, OwnerUserID: d.OwnerUserID,
		Verified: d.Verified(), VerifiedAt: tptr(d.VerifiedAt), VerifyHost: d.Name, VerifyToken: token,
		DKIMSelector: d.DKIMSelector, MailEnabled: d.Verified(), DNSStatus: st, DNSCheckedAt: tptr(at),
		Mailboxes: c.Mailboxes, Aliases: c.Aliases, CreatedAt: d.CreatedAt.UTC(), Role: role}, nil
}

// LimitsDTO is GET /api/domains/limits. Limits are -1 for unlimited.
type LimitsDTO struct {
	MaxDomains    int64  `json:"maxDomains"`
	MaxMailboxes  int64  `json:"maxMailboxes"`
	MaxAliases    int64  `json:"maxAliases"`
	MaxQuotaBytes int64  `json:"maxQuotaBytes"` // per mailbox; 0 = unlimited
	Domains       int64  `json:"domains"`
	Mailboxes     int64  `json:"mailboxes"`
	Aliases       int64  `json:"aliases"`
	MXHost        string `json:"mxHost"`
	ClientHost    string `json:"clientHost"`
	Role          string `json:"role,omitempty"` // GET /api/domains/{id}/limits: the caller's role on the domain
}

// ---------------------------------------------------------------- access

var errLimit = func(what string) error {
	return &httpapi.Error{Status: http.StatusForbidden, Code: "limit_reached", Message: "Your plan allows no more " + what + "."}
}

// errMailboxAccount refuses domain management to mailboxes that a domain
// owner created: their storage and sending belong to the owner, so they must
// not multiply the owner's limits.
var errMailboxAccount = &httpapi.Error{Status: http.StatusForbidden, Code: "mailbox_account",
	Message: "This mailbox belongs to someone else's domain, so it cannot add domains or mailboxes of its own."}

var errNotVerified = httpapi.Conflict("domain_not_verified", "Verify the domain before adding addresses to it.")

// domainOrClaimFor loads {id} for the owner-only actions (remove, verify):
// the owner, or any admin; also the caller's pending claims (ids >=
// claimIDBase). Domain administrators get 404 here; their access goes
// through manage and view (admins.go).
func (s *service) domainOrClaimFor(r *http.Request) (*store.Domain, *store.User, error) {
	acc, err := s.resolve(r, true, false)
	if err != nil {
		return nil, nil, err
	}
	return acc.d, acc.u, nil
}

// view resolves {id} for reading the domain and its DNS status: owner
// (claims too), global admin or domain administrator.
func (s *service) view(r *http.Request) (*access, error) { return s.resolve(r, true, true) }

// owner returns the user whose tier limits apply on d (nil for platform domains).
func (s *service) owner(ctx context.Context, d *store.Domain) (*store.User, error) {
	if d.Kind != store.DomainUser {
		return nil, nil
	}
	return s.st.UserByID(ctx, d.OwnerUserID)
}

func (s *service) audit(r *http.Request, action, target string, detail map[string]any) {
	u := httpapi.UserFrom(r.Context())
	e := store.AuditEntry{Actor: "web", Action: action, Target: target, Detail: detail}
	if u != nil {
		e.UserID = u.ID
	}
	if err := s.st.Audit(r.Context(), e); err != nil {
		s.a.Log.Warn("domains: audit", "err", err)
	}
}

// ---------------------------------------------------------------- handlers

func (s *service) list(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	list, err := s.st.ListDomains(r.Context(), u.ID)
	if err != nil {
		return err
	}
	out := make([]DomainDTO, 0, len(list))
	seen := map[int64]bool{}
	for _, d := range list {
		if d.Kind != store.DomainUser {
			continue
		}
		dto, err := s.dto(r.Context(), d, RoleOwner)
		if err != nil {
			return err
		}
		seen[d.ID] = true
		out = append(out, dto)
	}
	claims, err := s.queryClaims(r.Context(), `user_id = ?`, u.ID)
	if err != nil {
		return err
	}
	for _, c := range claims {
		dto, err := s.dto(r.Context(), c.domain(), RoleOwner)
		if err != nil {
			return err
		}
		out = append(out, dto)
	}
	// Domains the caller administers (platform domains included).
	ids, err := s.administeredDomains(r.Context(), u.ID)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		d, err := s.st.DomainByID(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			continue
		} else if err != nil {
			return err
		}
		dto, err := s.dto(r.Context(), d, RoleAdmin)
		if err != nil {
			return err
		}
		out = append(out, dto)
	}
	httpapi.JSON(w, http.StatusOK, httpapi.Page[DomainDTO]{Items: out})
	return nil
}

func (s *service) limits(w http.ResponseWriter, r *http.Request) error {
	l, err := s.limitsOf(r.Context(), httpapi.UserFrom(r.Context()))
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, l)
	return nil
}

// limitsOf returns u's tier limits and usage on u's own domains.
func (s *service) limitsOf(ctx context.Context, u *store.User) (LimitsDTO, error) {
	l, err := s.st.UserLimits(ctx, u.ID)
	if err != nil {
		return LimitsDTO{}, err
	}
	// The effective tier: a plan grant raises these (store/grants.go).
	tier, err := s.st.EffectiveTier(ctx, u.ID)
	if err != nil {
		return LimitsDTO{}, err
	}
	mm, err := MaxMailboxes(ctx, s.st, tier.ID)
	if err != nil {
		return LimitsDTO{}, err
	}
	use, err := s.usage(ctx, u.ID)
	if err != nil {
		return LimitsDTO{}, err
	}
	return LimitsDTO{MaxDomains: l.MaxDomains, MaxMailboxes: mm, MaxAliases: l.MaxAliases,
		MaxQuotaBytes: tier.QuotaBytes, Domains: use.Domains, Mailboxes: use.Mailboxes, Aliases: use.Aliases,
		MXHost: s.mxHost, ClientHost: s.client}, nil
}

// wellKnownProviders can never be added by a user.
var wellKnownProviders = []string{
	"gmail.com", "googlemail.com", "google.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "microsoft.com",
	"yahoo.com", "ymail.com", "aol.com", "icloud.com", "me.com", "mac.com", "apple.com", "proton.me", "protonmail.com",
	"gmx.de", "gmx.net", "gmx.com", "web.de", "t-online.de", "mail.com", "yandex.ru", "yandex.com", "zoho.com", "fastmail.com",
}

func under(name, parent string) bool { return name == parent || strings.HasSuffix(name, "."+parent) }

// checkAddable refuses names nobody may bring: suffixes, our own hosts,
// platform domains (and their subdomains), well-known providers.
func (s *service) checkAddable(ctx context.Context, name string) error {
	refuse := func(msg string) error { return httpapi.Invalid(map[string]string{"name": msg}) }
	if !strings.Contains(name, ".") {
		return refuse("Enter a full domain name, like example.com.")
	}
	if suffix, icann := publicsuffix.PublicSuffix(name); suffix == name && icann {
		return refuse("This is a public suffix, not a domain you can own.")
	}
	if _, err := publicsuffix.EffectiveTLDPlusOne(name); err != nil {
		return refuse("This is not a domain you can own.")
	}
	for _, h := range []string{s.mxHost, s.webHost, s.client, trimDot(s.a.Cfg.Hostname)} {
		if h != "" && (under(name, h) || under(h, name)) {
			return refuse("This domain belongs to the mail service itself.")
		}
	}
	for _, p := range slices.Concat(wellKnownProviders, s.reserved) {
		if under(name, p) {
			return refuse("This domain is reserved.")
		}
	}
	all, err := s.st.ListDomains(ctx, 0)
	if err != nil {
		return err
	}
	for _, d := range all {
		if d.Kind == store.DomainPlatform && under(name, d.Name) {
			return refuse("This domain belongs to the mail service itself.")
		}
	}
	return nil
}

// claimTimeout: an unverified claim by someone else older than this can be taken over.
const claimTimeout = 72 * time.Hour

func (s *service) add(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	var in struct {
		Name string `json:"name"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	raw := strings.TrimSpace(in.Name)
	raw = strings.TrimPrefix(strings.TrimPrefix(raw, "http://"), "https://")
	if i := strings.LastIndexByte(raw, '@'); i >= 0 {
		raw = raw[i+1:]
	}
	raw = strings.TrimSuffix(raw, "/")
	if raw == "" {
		return httpapi.Invalid(map[string]string{"name": "Enter a domain name."})
	}
	name, err := store.NormalizeDomain(raw)
	if err != nil {
		return httpapi.Invalid(map[string]string{"name": "This is not a valid domain name."})
	}
	if err := s.checkAddable(ctx, name); err != nil {
		return err
	}
	if !u.IsAdmin {
		if sub, err := s.isDomainMailbox(ctx, u); err != nil {
			return err
		} else if sub {
			return errMailboxAccount
		}
		l, err := s.st.UserLimits(ctx, u.ID)
		if err != nil {
			return err
		}
		use, err := s.usage(ctx, u.ID)
		if err != nil {
			return err
		}
		if l.MaxDomains != store.Unlimited && use.Domains >= l.MaxDomains {
			return errLimit("domains")
		}
	}
	if _, err := s.claimOf(ctx, name, u.ID); err == nil {
		return httpapi.Conflict("already_added", "You have already added this domain.")
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	var d *store.Domain
	if old, err := s.st.DomainByName(ctx, name); err == nil {
		switch {
		case old.Kind == store.DomainUser && old.OwnerUserID == u.ID:
			return httpapi.Conflict("already_added", "You have already added this domain.")
		case old.Verified() || old.Kind != store.DomainUser:
			return httpapi.Conflict("domain_taken", "This domain is already in use on this server.")
		case time.Since(old.CreatedAt) < claimTimeout:
			// Someone else's claim is pending: claim in parallel with an own
			// token. Whoever verifies first gets the domain.
			c, err := s.createClaim(ctx, name, u.ID)
			if err != nil {
				return err
			}
			d = c.domain()
		default:
			if err := s.st.DeleteDomain(ctx, old.ID); err != nil {
				return err
			}
			s.audit(r, "domain.claim_expired", name, map[string]any{"previousOwner": old.OwnerUserID})
			s.releasedNotice(ctx, old.OwnerUserID, name, notices.CauseClaimExpired)
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if d == nil {
		if d, err = s.st.CreateDomain(ctx, store.CreateDomainParams{Name: name, Kind: store.DomainUser, OwnerUserID: u.ID}); err != nil {
			return err
		}
	}
	s.audit(r, "domain.add", name, map[string]any{"parallelClaim": isClaim(d)})
	dto, err := s.dto(ctx, d, RoleOwner)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusCreated, dto)
	return nil
}

func (s *service) get(w http.ResponseWriter, r *http.Request) error {
	acc, err := s.view(r)
	if err != nil {
		return err
	}
	dto, err := s.dto(r.Context(), acc.d, acc.role)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, dto)
	return nil
}

func (s *service) remove(w http.ResponseWriter, r *http.Request) error {
	d, _, err := s.domainOrClaimFor(r)
	if err != nil {
		return err
	}
	if isClaim(d) {
		if err := s.deleteClaims(r.Context(), `id = ?`, d.ID-claimIDBase); err != nil {
			return err
		}
		s.audit(r, "domain.delete", d.Name, map[string]any{"parallelClaim": true})
		httpapi.NoContent(w)
		return nil
	}
	c, err := s.counts(r.Context(), d.ID)
	if err != nil {
		return err
	}
	if c.Mailboxes > 0 {
		return httpapi.Conflict("domain_has_mailboxes", "Delete the mailboxes on this domain first.")
	}
	if err := s.st.DeleteDomain(r.Context(), d.ID); err != nil {
		return err
	}
	s.audit(r, "domain.delete", d.Name, nil)
	httpapi.NoContent(w)
	return nil
}

// VerifyResult is the answer of POST /api/domains/{id}/verify.
type VerifyResult struct {
	Verified bool      `json:"verified"`
	Problem  string    `json:"problem"`
	Domain   DomainDTO `json:"domain"`
}

// DKIMSelector names new keys after the month they were made in ("um202611"),
// so a later key never reuses a selector.
func DKIMSelector(now time.Time) string { return "um" + now.UTC().Format("200601") }

// tryVerify looks for the token and, when found, marks the domain verified
// and gives it a DKIM key. It returns whether the domain is verified now and
// otherwise why not.
func (s *service) tryVerify(ctx context.Context, d *store.Domain, actorID int64, actor string) (bool, string, error) {
	if d.Verified() {
		return true, "", s.ensureDKIM(ctx, d)
	}
	if ok, problem := s.hasToken(ctx, d.Name, d.VerifyToken); !ok {
		return false, problem, nil
	}
	s.verifyMu.Lock()
	defer s.verifyMu.Unlock()
	// A parallel claim may have won (and replaced this row) meanwhile.
	cur, err := s.st.DomainByID(ctx, d.ID)
	if errors.Is(err, store.ErrNotFound) {
		return false, "Someone else verified this domain first.", nil
	} else if err != nil {
		return false, "", err
	}
	if err := s.ensureDKIM(ctx, cur); err != nil {
		return false, "", err
	}
	if !cur.Verified() {
		if err := s.st.SetDomainVerified(ctx, d.ID, true); err != nil {
			return false, "", err
		}
		_ = s.st.Audit(ctx, store.AuditEntry{UserID: actorID, Actor: actor, Action: "domain.verify", Target: d.Name})
	}
	// The name is taken now: every other pending claim for it goes, and
	// each claimant is told.
	if err := s.dropLostClaims(ctx, d.Name, cur.OwnerUserID); err != nil {
		return false, "", err
	}
	return true, "", nil
}

func (s *service) ensureDKIM(ctx context.Context, d *store.Domain) error {
	if d.DKIMPrivateKey != "" {
		return nil
	}
	key, err := dkimkeys.Generate()
	if err != nil {
		return err
	}
	return s.st.SetDomainDKIM(ctx, d.ID, DKIMSelector(time.Now()), key)
}

// verifyAny verifies a domain or a parallel claim; on success it returns the
// (possibly new) verified domain, otherwise d unchanged.
func (s *service) verifyAny(ctx context.Context, d *store.Domain, actorID int64) (*store.Domain, bool, string, error) {
	if isClaim(d) {
		c, err := s.claimByID(ctx, d.ID-claimIDBase)
		if err != nil {
			return nil, false, "", err
		}
		nd, problem, err := s.verifyClaim(ctx, c, actorID, "web")
		if err != nil || nd == nil {
			return d, false, problem, err
		}
		return nd, true, "", nil
	}
	ok, problem, err := s.tryVerify(ctx, d, actorID, "web")
	if err != nil {
		return nil, false, "", err
	}
	if ok || problem == "" {
		if d, err = s.st.DomainByID(ctx, d.ID); err != nil {
			return nil, false, "", err
		}
	}
	return d, ok, problem, nil
}

func (s *service) verify(w http.ResponseWriter, r *http.Request) error {
	acc, err := s.resolve(r, true, false)
	if err != nil {
		return err
	}
	d, ok, problem, err := s.verifyAny(r.Context(), acc.d, acc.u.ID)
	if err != nil {
		return err
	}
	dto, err := s.dto(r.Context(), d, acc.role)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, VerifyResult{Verified: ok, Problem: problem, Domain: dto})
	return nil
}

func (s *service) dnsGet(w http.ResponseWriter, r *http.Request) error {
	acc, err := s.view(r)
	if err != nil {
		return err
	}
	d := acc.d
	stored, err := s.loadReport(r.Context(), d.ID)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, s.withStored(r.Context(), d, stored))
	return nil
}

// withStored answers the records to publish now (the DKIM keys of a
// rotation and the MTA-STS id may have changed since the last check) with
// the result of the last stored check for every record that is still the
// same; a new or changed record is "not checked".
func (s *service) withStored(ctx context.Context, d *store.Domain, stored *DNSReport) *DNSReport {
	recs := s.Expected(ctx, d)
	rep := &DNSReport{Domain: d.Name, Status: StatusUnknown}
	if stored != nil {
		rep.CheckedAt, rep.Status = stored.CheckedAt, stored.Status
	}
	changed := false
	for i := range recs {
		r := &recs[i]
		var old *DNSRecord
		if stored != nil {
			old = stored.record(r.Key)
		}
		switch {
		case old != nil && old.Host == r.Host && (old.Value == r.Value || r.Key == "spf"):
			// spf: the check rewrites the value (the owner's record, merged).
			fresh := *r
			*r = *old
			r.Purpose, r.Label, r.Required = fresh.Purpose, fresh.Label, fresh.Required
		case r.Status == "":
			r.Status = StatusUnknown
			changed = changed || stored != nil
		}
		if r.Found == nil {
			r.Found = []string{}
		}
	}
	if changed && rep.Status == StatusOK {
		rep.Status = overall(recs)
	}
	rep.Records, rep.Zone = recs, zone(recs)
	return rep
}

func (s *service) dnsCheck(w http.ResponseWriter, r *http.Request) error {
	acc, err := s.view(r)
	if err != nil {
		return err
	}
	d := acc.d
	if !d.Verified() && d.Kind == store.DomainUser && !acc.delegated() {
		// Checking is also "verify now" for a pending domain (owner and admins only).
		if d, _, _, err = s.verifyAny(r.Context(), d, acc.u.ID); err != nil {
			return err
		}
	}
	rep := s.Check(r.Context(), d)
	if !isClaim(d) {
		if err := s.saveReport(r.Context(), d.ID, rep); err != nil {
			return err
		}
	}
	httpapi.JSON(w, http.StatusOK, rep)
	return nil
}
