package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/aliases"
	"uplancemail/internal/billing"
	"uplancemail/internal/booking"
	"uplancemail/internal/domains"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/keyring"
	"uplancemail/internal/store"
)

// ---------------------------------------------------------------- stats

// StatsDTO is the dashboard.
type StatsDTO struct {
	Users           int64 `json:"users"`
	Admins          int64 `json:"admins"`
	Suspended       int64 `json:"suspended"`
	Domains         int64 `json:"domains"`
	PlatformDomains int64 `json:"platformDomains"`
	UserDomains     int64 `json:"userDomains"`
	VerifiedDomains int64 `json:"verifiedDomains"` // user domains
	Addresses       int64 `json:"addresses"`
	Messages        int64 `json:"messages"`
	StorageBytes    int64 `json:"storageBytes"` // sum of mailbox usage
	BlobBytes       int64 `json:"blobBytes"`    // on disk, deduplicated
	SignupsToday    int64 `json:"signupsToday"`
	Signups7d       int64 `json:"signups7d"`
	SignupEnabled   bool  `json:"signupEnabled"`
	// ForwardReviews counts the outside forwards kept at the upgrade that
	// wait for a decision (domains.ForwardReviewCount, Admin → Domains).
	ForwardReviews int64 `json:"forwardReviews"`
	// SignInV1 counts the accounts still on sign-in v1 that switch at their
	// next web sign-in (store.SignInV1Where, exempt accounts left out). At 0
	// the switch path can go (docs/E2EE.md, "Retiring v1").
	SignInV1 int64 `json:"signInV1"`
}

func (h *handlers) stats(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	now := time.Now().UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).UnixMilli()
	week := now.Add(-7 * 24 * time.Hour).UnixMilli()
	var s StatsDTO
	err := h.st.Reader().QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM users),
		(SELECT count(*) FROM users WHERE is_admin = 1),
		(SELECT count(*) FROM users WHERE status = 'suspended'),
		(SELECT count(*) FROM domains),
		(SELECT count(*) FROM domains WHERE kind = 'platform'),
		(SELECT count(*) FROM domains WHERE kind = 'user'),
		(SELECT count(*) FROM domains WHERE kind = 'user' AND verified_at > 0),
		(SELECT count(*) FROM addresses),
		(SELECT count(*) FROM messages),
		(SELECT COALESCE(sum(used_bytes), 0) FROM users),
		(SELECT COALESCE(sum(size), 0) FROM blobs),
		(SELECT count(*) FROM users WHERE created_at >= ?),
		(SELECT count(*) FROM users WHERE created_at >= ?)`, today, week).Scan(
		&s.Users, &s.Admins, &s.Suspended, &s.Domains, &s.PlatformDomains, &s.UserDomains, &s.VerifiedDomains, &s.Addresses,
		&s.Messages, &s.StorageBytes, &s.BlobBytes, &s.SignupsToday, &s.Signups7d)
	if err != nil {
		return err
	}
	if s.SignupEnabled, err = h.st.SignupEnabled(ctx); err != nil {
		return err
	}
	if s.ForwardReviews, err = domains.ForwardReviewCount(ctx, h.st); err != nil {
		return err
	}
	if s.SignInV1, err = h.st.CountSignInV1Users(ctx, keyring.ExemptUserIDs(ctx, h.st)); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, s)
	return nil
}

// ---------------------------------------------------------------- tiers

// TierDTO is a tier with its limits; -1 = unlimited, quota 0 = unlimited.
type TierDTO struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	IsDefault    bool   `json:"isDefault"`
	QuotaBytes   int64  `json:"quotaBytes"`
	SendPerHour  int64  `json:"sendPerHour"`
	SendPerDay   int64  `json:"sendPerDay"`
	MaxRcpts     int64  `json:"maxRcpts"`
	MaxDomains   int64  `json:"maxDomains"`
	MaxAliases   int64  `json:"maxAliases"`
	MaxMailboxes int64  `json:"maxMailboxes"`
	// MaxHideAliases caps the user's active hide-my-email aliases (internal/aliases).
	MaxHideAliases int64 `json:"maxHideAliases"`
	// MaxBookingPages caps the user's booking pages (internal/booking).
	MaxBookingPages int64 `json:"maxBookingPages"`
	// SendPool is the sending pool of the tier's users ("" = the main
	// address; docs/BULK.md).
	SendPool  string    `json:"sendPool"`
	Users     int64     `json:"users"`
	CreatedAt time.Time `json:"createdAt"`
}

func (h *handlers) tiers(ctx context.Context) ([]TierDTO, error) {
	list, err := h.st.ListTiers(ctx)
	if err != nil {
		return nil, err
	}
	mm, def, err := domains.AllMaxMailboxes(ctx, h.st)
	if err != nil {
		return nil, err
	}
	ha, haDef, err := aliases.AllMaxActive(ctx, h.st)
	if err != nil {
		return nil, err
	}
	bp, bpDef, err := booking.AllMaxPages(ctx, h.st)
	if err != nil {
		return nil, err
	}
	counts := map[int64]int64{}
	rows, err := h.st.Reader().QueryContext(ctx, `SELECT tier_id, count(*) FROM users GROUP BY tier_id`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, n int64
		if err := rows.Scan(&id, &n); err != nil {
			rows.Close()
			return nil, err
		}
		counts[id] = n
	}
	rows.Close()
	out := make([]TierDTO, 0, len(list))
	for _, t := range list {
		m, ok := mm[t.ID]
		if !ok {
			m = def
		}
		hm, ok := ha[t.ID]
		if !ok {
			hm = haDef
		}
		bm, ok := bp[t.ID]
		if !ok {
			bm = bpDef
		}
		out = append(out, TierDTO{MaxHideAliases: hm, MaxBookingPages: bm, ID: t.ID, Name: t.Name, IsDefault: t.IsDefault, QuotaBytes: t.QuotaBytes, SendPerHour: t.SendPerHour,
			SendPerDay: t.SendPerDay, MaxRcpts: t.MaxRcpts, MaxDomains: t.MaxDomains, MaxAliases: t.MaxAliases, MaxMailboxes: m,
			SendPool: t.SendPool, Users: counts[t.ID], CreatedAt: t.CreatedAt.UTC()})
	}
	return out, nil
}

func (h *handlers) listTiers(w http.ResponseWriter, r *http.Request) error {
	list, err := h.tiers(r.Context())
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, httpapi.Page[TierDTO]{Items: list})
	return nil
}

type tierInput struct {
	Name         string `json:"name"`
	IsDefault    bool   `json:"isDefault"`
	QuotaBytes   int64  `json:"quotaBytes"`
	SendPerHour  int64  `json:"sendPerHour"`
	SendPerDay   int64  `json:"sendPerDay"`
	MaxRcpts     int64  `json:"maxRcpts"`
	MaxDomains   int64  `json:"maxDomains"`
	MaxAliases   int64  `json:"maxAliases"`
	MaxMailboxes int64  `json:"maxMailboxes"`
	// MaxHideAliases nil = keep (clients that do not know the field).
	MaxHideAliases *int64 `json:"maxHideAliases"`
	// MaxBookingPages nil = keep (clients that do not know the field).
	MaxBookingPages *int64 `json:"maxBookingPages"`
	// SendPool nil = keep; "" = the main address, else a configured pool.
	SendPool *string `json:"sendPool"`
}

func (in *tierInput) validate() error {
	f := map[string]string{}
	if n := strings.TrimSpace(in.Name); n == "" || len(n) > 40 {
		f["name"] = "1 to 40 characters."
	}
	if in.QuotaBytes < 0 {
		f["quotaBytes"] = "Use 0 for unlimited."
	}
	for k, v := range map[string]int64{"sendPerHour": in.SendPerHour, "sendPerDay": in.SendPerDay, "maxRcpts": in.MaxRcpts,
		"maxDomains": in.MaxDomains, "maxAliases": in.MaxAliases, "maxMailboxes": in.MaxMailboxes} {
		if v < store.Unlimited {
			f[k] = "Use -1 for unlimited."
		}
	}
	if in.MaxHideAliases != nil && *in.MaxHideAliases < store.Unlimited {
		f["maxHideAliases"] = "Use -1 for unlimited."
	}
	if in.MaxBookingPages != nil && *in.MaxBookingPages < store.Unlimited {
		f["maxBookingPages"] = "Use -1 for unlimited."
	}
	if len(f) > 0 {
		return httpapi.Invalid(f)
	}
	return nil
}

func (h *handlers) saveTier(w http.ResponseWriter, r *http.Request, id int64) error {
	ctx := r.Context()
	var in tierInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := in.validate(); err != nil {
		return err
	}
	if in.SendPool != nil {
		if err := h.checkPool(*in.SendPool, "sendPool"); err != nil {
			return err
		}
		// A tier's pool reaches every account on it, team members' too: the
		// owner's to change (docs/TEAM.md). Saving it unchanged is fine.
		current := ""
		if id > 0 {
			if old, err := h.st.TierByID(ctx, id); err == nil {
				current = old.SendPool
			}
		}
		if *in.SendPool != current && !httpapi.UserFrom(ctx).Can(store.PermOwner) {
			return httpapi.Forbidden("owner_only", "Only the owner changes the sending pool of a tier.")
		}
	}
	t := &store.Tier{ID: id, Name: in.Name, IsDefault: in.IsDefault, QuotaBytes: in.QuotaBytes, SendPerHour: in.SendPerHour,
		SendPerDay: in.SendPerDay, MaxRcpts: in.MaxRcpts, MaxDomains: in.MaxDomains, MaxAliases: in.MaxAliases}
	if err := h.st.SaveTier(ctx, t); err != nil {
		if errors.Is(err, store.ErrExists) {
			return httpapi.Invalid(map[string]string{"name": "A tier with this name exists."})
		}
		return err
	}
	if err := domains.SetMaxMailboxes(ctx, h.st, t.ID, in.MaxMailboxes); err != nil {
		return err
	}
	if in.MaxHideAliases != nil {
		if err := aliases.SetMaxActive(ctx, h.st, t.ID, *in.MaxHideAliases); err != nil {
			return err
		}
	}
	if in.MaxBookingPages != nil {
		if err := booking.SetMaxPages(ctx, h.st, t.ID, *in.MaxBookingPages); err != nil {
			return err
		}
	}
	if in.SendPool != nil {
		if err := h.st.SetTierSendPool(ctx, t.ID, *in.SendPool); err != nil {
			return err
		}
	}
	action := "admin.tier.update"
	status := http.StatusOK
	if id == 0 {
		action, status = "admin.tier.create", http.StatusCreated
	}
	h.audit(r, action, t.Name, map[string]any{"tier": in})
	list, err := h.tiers(ctx)
	if err != nil {
		return err
	}
	for _, x := range list {
		if x.ID == t.ID {
			httpapi.JSON(w, status, x)
			return nil
		}
	}
	return store.ErrNotFound
}

func (h *handlers) createTier(w http.ResponseWriter, r *http.Request) error {
	return h.saveTier(w, r, 0)
}

func (h *handlers) updateTier(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	return h.saveTier(w, r, id)
}

func (h *handlers) deleteTier(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	t, err := h.st.TierByID(r.Context(), id)
	if err != nil {
		return err
	}
	if err := h.st.DeleteTier(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrInvalid) {
			return httpapi.Conflict("tier_in_use", "The default tier and tiers with users cannot be deleted.")
		}
		return err
	}
	h.audit(r, "admin.tier.delete", t.Name, nil)
	httpapi.NoContent(w)
	return nil
}

// ---------------------------------------------------------------- reserved names

type ReservedDTO struct {
	Name      string    `json:"name"`
	Reason    string    `json:"reason"`
	CreatedAt time.Time `json:"createdAt"`
}

func (h *handlers) listReserved(w http.ResponseWriter, r *http.Request) error {
	list, err := h.st.ListReservedNames(r.Context())
	if err != nil {
		return err
	}
	out := make([]ReservedDTO, 0, len(list))
	for _, n := range list {
		out = append(out, ReservedDTO{Name: n.Name, Reason: n.Reason, CreatedAt: n.CreatedAt.UTC()})
	}
	httpapi.JSON(w, http.StatusOK, httpapi.Page[ReservedDTO]{Items: out})
	return nil
}

func (h *handlers) addReserved(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Name   string `json:"name"`
		Reason string `json:"reason"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	name := strings.ToLower(strings.TrimSpace(in.Name))
	if name == "" || len(name) > 64 || strings.ContainsAny(name, "@ \t\r\n") {
		return httpapi.Invalid(map[string]string{"name": "A local part without @ or spaces."})
	}
	if err := h.st.AddReservedName(r.Context(), name, strings.TrimSpace(in.Reason)); err != nil {
		return err
	}
	h.audit(r, "admin.reserved.add", name, nil)
	httpapi.JSON(w, http.StatusCreated, ReservedDTO{Name: name, Reason: strings.TrimSpace(in.Reason), CreatedAt: time.Now().UTC()})
	return nil
}

func (h *handlers) deleteReserved(w http.ResponseWriter, r *http.Request) error {
	name := r.PathValue("name")
	if err := h.st.DeleteReservedName(r.Context(), name); err != nil {
		return err
	}
	h.audit(r, "admin.reserved.delete", name, nil)
	httpapi.NoContent(w)
	return nil
}

// ---------------------------------------------------------------- instance settings

type SettingsDTO struct {
	SignupEnabled bool `json:"signupEnabled"`
	// WebEmailLogin: the web sign-in still accepts email addresses besides
	// account numbers (auth.SettingWebEmailLogin). Users and
	// UnconfirmedNumbers help decide when to turn it off.
	WebEmailLogin      bool  `json:"webEmailLogin"`
	Users              int64 `json:"users"`
	UnconfirmedNumbers int64 `json:"unconfirmedNumbers"`
	// RoleAddresses: where postmaster@ and abuse@ of the platform domains
	// go (store.SettingRoleAddresses).
	RoleAddresses RoleAddressesDTO `json:"roleAddresses"`
	// Sales is the contact for custom plans (billing.SettingSalesBookingURL,
	// billing.SettingSalesEmail); Email "" = the default, SalesEmailDefault.
	Sales             SalesSettingsDTO `json:"sales"`
	SalesEmailDefault string           `json:"salesEmailDefault"`
}

// SalesSettingsDTO is what the admin stores for custom plans ("
// = no booking page / the default address).
type SalesSettingsDTO struct {
	BookingURL string `json:"bookingUrl"`
	Email      string `json:"email"`
}

// RoleAddressesDTO is store.SettingRoleAddresses as the admin page edits
// it: mode "admins" (the default: every active administrator), "off"
// (refused like an unknown address) or "list" (forwarded to Addresses).
type RoleAddressesDTO struct {
	Mode      string   `json:"mode"`
	Addresses []string `json:"addresses"`
}

const maxRoleAddresses = 10

// roleAddresses reads the setting; a list without one valid address reads
// as "list" with none (delivery then refuses, like "off").
func (h *handlers) roleAddresses(ctx context.Context) (RoleAddressesDTO, error) {
	v, _, err := h.st.GetSetting(ctx, store.SettingRoleAddresses)
	if err != nil {
		return RoleAddressesDTO{}, err
	}
	switch v = strings.ToLower(strings.TrimSpace(v)); v {
	case "", "admins":
		return RoleAddressesDTO{Mode: "admins", Addresses: []string{}}, nil
	case "off":
		return RoleAddressesDTO{Mode: "off", Addresses: []string{}}, nil
	}
	out := RoleAddressesDTO{Mode: "list", Addresses: []string{}}
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		if _, _, err := store.SplitAddress(f); err == nil {
			out.Addresses = append(out.Addresses, f)
		}
	}
	return out, nil
}

// roleAddressesValue validates in and returns the setting's value.
func roleAddressesValue(in RoleAddressesDTO) (string, error) {
	switch in.Mode {
	case "admins", "off":
		return in.Mode, nil
	case "list":
	default:
		return "", httpapi.Invalid(map[string]string{"roleAddresses": "Mode is admins, off or list."})
	}
	var list []string
	seen := map[string]bool{}
	for _, a := range in.Addresses {
		a = strings.ToLower(strings.TrimSpace(a))
		if a == "" || seen[a] {
			continue
		}
		local, domain, err := store.SplitAddress(a)
		if err != nil || strings.ContainsAny(a, " ,;\"<>") || !strings.Contains(domain, ".") || local == "" {
			return "", httpapi.Invalid(map[string]string{"roleAddresses": "Not a valid address: " + a})
		}
		seen[a] = true
		list = append(list, a)
	}
	if len(list) == 0 {
		return "", httpapi.Invalid(map[string]string{"roleAddresses": "Enter at least one address."})
	}
	if len(list) > maxRoleAddresses {
		return "", httpapi.Invalid(map[string]string{"roleAddresses": "At most 10 addresses."})
	}
	return strings.Join(list, ", "), nil
}

func (h *handlers) getSettings(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var s SettingsDTO
	var err error
	if s.SignupEnabled, err = h.st.SignupEnabled(ctx); err != nil {
		return err
	}
	if s.WebEmailLogin, err = h.a.Auth.WebEmailLogin(ctx); err != nil {
		return err
	}
	if err := h.st.Reader().QueryRowContext(ctx, `SELECT count(*), COALESCE(sum(account_number_confirmed_at = 0), 0) FROM users`).
		Scan(&s.Users, &s.UnconfirmedNumbers); err != nil {
		return err
	}
	if s.RoleAddresses, err = h.roleAddresses(ctx); err != nil {
		return err
	}
	if s.Sales.BookingURL, _, err = h.st.GetSetting(ctx, billing.SettingSalesBookingURL); err != nil {
		return err
	}
	if s.Sales.Email, _, err = h.st.GetSetting(ctx, billing.SettingSalesEmail); err != nil {
		return err
	}
	s.SalesEmailDefault = billing.SalesEmailDefault(ctx, h.st, h.a.Cfg.PublicURLHost())
	httpapi.JSON(w, http.StatusOK, s)
	return nil
}

func (h *handlers) putSettings(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		SignupEnabled *bool             `json:"signupEnabled"`
		WebEmailLogin *bool             `json:"webEmailLogin"`
		RoleAddresses *RoleAddressesDTO `json:"roleAddresses"`
		Sales         *SalesSettingsDTO `json:"sales"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if in.Sales != nil {
		link, email := strings.TrimSpace(in.Sales.BookingURL), strings.ToLower(strings.TrimSpace(in.Sales.Email))
		// The codes: the app shows its own words (field.sales_*).
		f, codes := map[string]string{}, map[string]string{}
		if err := billing.CheckSalesBookingURL(link); err != nil {
			f["salesBookingUrl"], codes["salesBookingUrl"] = "An https:// URL of at most 500 characters, or empty.", "sales_booking_url"
		}
		if err := billing.CheckSalesEmail(email); err != nil {
			f["salesEmail"], codes["salesEmail"] = "An email address, or empty for the default.", "sales_email"
		}
		if len(f) > 0 {
			return httpapi.Invalid(f).WithCodes(codes)
		}
		for k, v := range map[string]string{billing.SettingSalesBookingURL: link, billing.SettingSalesEmail: email} {
			if err := h.st.SetSetting(r.Context(), k, v); err != nil {
				return err
			}
		}
		h.audit(r, "admin.settings.sales", "", map[string]any{"bookingUrl": link, "email": email})
	}
	if in.RoleAddresses != nil {
		v, err := roleAddressesValue(*in.RoleAddresses)
		if err != nil {
			return err
		}
		if err := h.st.SetSetting(r.Context(), store.SettingRoleAddresses, v); err != nil {
			return err
		}
		h.audit(r, "admin.settings.role_addresses", "", map[string]any{"value": v})
	}
	if in.SignupEnabled != nil {
		v := "0"
		if *in.SignupEnabled {
			v = "1"
		}
		if err := h.st.SetSetting(r.Context(), store.SettingSignupEnabled, v); err != nil {
			return err
		}
		h.audit(r, "admin.settings.signup", "", map[string]any{"enabled": *in.SignupEnabled})
	}
	if in.WebEmailLogin != nil {
		if err := h.a.Auth.SetWebEmailLogin(r.Context(), *in.WebEmailLogin); err != nil {
			return err
		}
		h.audit(r, "admin.settings.web_email_login", "", map[string]any{"enabled": *in.WebEmailLogin})
	}
	return h.getSettings(w, r)
}

// ---------------------------------------------------------------- audit

type AuditDTO struct {
	ID        int64          `json:"id"`
	At        time.Time      `json:"at"`
	UserID    int64          `json:"userId"`
	UserEmail string         `json:"userEmail"`
	Actor     string         `json:"actor"`
	Action    string         `json:"action"`
	Target    string         `json:"target"`
	Detail    map[string]any `json:"detail"` // no IP address: none is stored
}

func (h *handlers) queryAudit(ctx context.Context, where string, args []any, beforeID int64, limit int) ([]*AuditDTO, error) {
	q := `SELECT a.id, a.at, COALESCE(a.user_id, 0), COALESCE(u.email, ''), a.actor, a.action, a.target, a.detail
		FROM audit_log a LEFT JOIN users u ON u.id = a.user_id WHERE ` + where
	if beforeID > 0 {
		q += ` AND a.id < ?`
		args = append(args, beforeID)
	}
	rows, err := h.st.Reader().QueryContext(ctx, q+` ORDER BY a.id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AuditDTO
	for rows.Next() {
		var e AuditDTO
		var at int64
		var detail sql.NullString
		if err := rows.Scan(&e.ID, &at, &e.UserID, &e.UserEmail, &e.Actor, &e.Action, &e.Target, &detail); err != nil {
			return nil, err
		}
		e.At = ms(at)
		_ = json.Unmarshal([]byte(detail.String), &e.Detail)
		if e.Detail == nil {
			e.Detail = map[string]any{}
		}
		out = append(out, &e)
	}
	return out, rows.Err()
}

func (h *handlers) listAudit(w http.ResponseWriter, r *http.Request) error {
	limit, cursor, err := httpapi.PageParams(r, 50, 200)
	if err != nil {
		return err
	}
	var before int64
	if cursor != "" {
		if before, err = strconv.ParseInt(cursor, 10, 64); err != nil {
			return httpapi.ErrInvalidCursor
		}
	}
	q := r.URL.Query()
	where := []string{"1 = 1"}
	var args []any
	if s := strings.TrimSpace(q.Get("action")); s != "" {
		// "domain" matches domain.*; "auth.login" matches exactly and its sub-actions.
		where = append(where, `(a.action = ? OR a.action LIKE ? ESCAPE '\')`)
		args = append(args, s, strings.TrimPrefix(likeEscape(s+"."), "%"))
	}
	if s := strings.TrimSpace(q.Get("actor")); s != "" {
		where = append(where, "a.actor = ?")
		args = append(args, s)
	}
	if s := strings.TrimSpace(q.Get("user")); s != "" {
		if id, err := strconv.ParseInt(s, 10, 64); err == nil {
			where = append(where, "a.user_id = ?")
			args = append(args, id)
		} else {
			where = append(where, `lower(COALESCE(u.email, '')) LIKE ? ESCAPE '\'`)
			args = append(args, likeEscape(s))
		}
	}
	if s := strings.TrimSpace(q.Get("q")); s != "" {
		where = append(where, `(lower(a.target) LIKE ? ESCAPE '\' OR a.action LIKE ? ESCAPE '\')`)
		args = append(args, likeEscape(s), likeEscape(s))
	}
	list, err := h.queryAudit(r.Context(), strings.Join(where, " AND "), args, before, limit+1)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, httpapi.NewPage(list, limit, func(e *AuditDTO) AuditDTO { return *e },
		func(e *AuditDTO) string { return strconv.FormatInt(e.ID, 10) }))
	return nil
}
