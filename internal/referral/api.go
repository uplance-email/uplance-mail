package referral

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/auth"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

func (s *service) routes() {
	api := s.a.API
	api.User("GET /api/referral", s.get)
	api.User("POST /api/referral/code", s.newCode)
	api.Admin("GET /api/admin/referral", s.adminGet)
	api.Admin("PUT /api/admin/referral", s.adminPut)
	api.Staff(store.PermUsers, "GET /api/admin/users/{id}/referral", s.adminUser)
	api.Admin("POST /api/admin/users/{id}/referral/revoke", s.adminRevoke)
	api.Admin("PUT /api/admin/users/{id}/referral/blocked", s.adminBlocked)
	api.Admin("POST /api/admin/referrals/{rid}/revoke", s.adminRevokeReferral)
}

// codeLimit: new codes per account and hour (in memory, by account id).
var codeLimit = auth.Limit{Max: 10, Window: time.Hour}

// ---------------------------------------------------------------- user

// DTO is GET /api/referral: the user's link, counts and the rules. Counts
// only: who signed up is never shown.
type DTO struct {
	// Available: the program is on and the account may invite.
	Available bool `json:"available"`
	// Reason: why it is not available, "" when it is. "domain_mailbox" =
	// a mailbox on a customer's own domain never takes part; "disabled" =
	// the program is off or the account is blocked from it.
	Reason        string `json:"reason"`
	Code          string `json:"code"` // "" = none yet (POST /api/referral/code)
	Link          string `json:"link"` // "" = none yet, or no public URL configured
	Pending       int64  `json:"pending"`
	Qualified     int64  `json:"qualified"`
	EarnedBytes   int64  `json:"earnedBytes"`   // as referrer, in effect
	ReceivedBytes int64  `json:"receivedBytes"` // as the invited account, in effect
	ReferrerBytes int64  `json:"referrerBytes"`
	ReferredBytes int64  `json:"referredBytes"`
	CapBytes      int64  `json:"capBytes"`
	QualifyDays   int    `json:"qualifyDays"`
	// PublicHost is the public web host (UPLANCEMAIL_PUBLIC_URL) the app
	// names when it asks to tell friends; "" = none configured.
	PublicHost string `json:"publicHost"`
}

func (s *service) dto(ctx context.Context, userID int64) (*DTO, error) {
	set := LoadSettings(ctx, s.st)
	isBlocked, err := blocked(ctx, s.st, userID)
	if err != nil {
		return nil, err
	}
	dm, err := isDomainMailbox(ctx, s.st, userID)
	if err != nil {
		return nil, err
	}
	d := &DTO{Available: set.Enabled && !isBlocked && !dm, ReferrerBytes: set.ReferrerBytes, ReferredBytes: set.ReferredBytes,
		CapBytes: set.ReferrerCap, QualifyDays: set.QualifyDays}
	if u, err := url.Parse(s.a.Cfg.PublicURL); err == nil {
		d.PublicHost = u.Hostname()
	}
	switch {
	case dm:
		d.Reason = "domain_mailbox"
	case !d.Available:
		d.Reason = "disabled"
	}
	if d.Available {
		if d.Code, err = codeOf(ctx, s.st, userID); err != nil {
			return nil, err
		}
		d.Link = s.link(d.Code)
	}
	c, err := countsOf(ctx, s.st, userID)
	if err != nil {
		return nil, err
	}
	d.Pending, d.Qualified, d.EarnedBytes = c.Pending, c.Qualified, c.EarnedBytes
	err = s.st.Reader().QueryRowContext(ctx, `SELECT COALESCE(sum(referred_bonus), 0) FROM referral_referrals
		WHERE referred_id = ? AND status = 'qualified'`, userID).Scan(&d.ReceivedBytes)
	return d, err
}

func (s *service) link(code string) string {
	pub := strings.TrimRight(s.a.Cfg.PublicURL, "/")
	if code == "" || pub == "" {
		return ""
	}
	return pub + "/r/" + code
}

func (s *service) get(w http.ResponseWriter, r *http.Request) error {
	d, err := s.dto(r.Context(), httpapi.UserFrom(r.Context()).ID)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, d)
	return nil
}

// newCode makes the user's code, or replaces it: the old link stops working.
func (s *service) newCode(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	// Taken before anything else (atomic), given back when nothing was made.
	undo, ok := s.a.Auth.Take("referral:code:"+strconv.FormatInt(u.ID, 10), codeLimit)
	if !ok {
		return &auth.RateLimitedError{RetryAfter: codeLimit.Window}
	}
	d, err := s.dto(ctx, u.ID)
	if err != nil {
		undo()
		return err
	}
	if !d.Available {
		undo()
		return httpapi.Forbidden("referral_unavailable", "Inviting friends is not available right now.")
	}
	if _, err := newUserCode(ctx, s.st, u.ID); err != nil {
		undo()
		return err
	}
	if d, err = s.dto(ctx, u.ID); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, d)
	return nil
}

// ---------------------------------------------------------------- admin

// AdminDTO is GET /api/admin/referral: the settings and totals.
type AdminDTO struct {
	Enabled          bool   `json:"enabled"`
	ReferrerBytes    int64  `json:"referrerBytes"`
	ReferredBytes    int64  `json:"referredBytes"`
	ReferrerCapBytes int64  `json:"referrerCapBytes"`
	QualifyDays      int    `json:"qualifyDays"`
	PerReferrerDay   int    `json:"perReferrerDay"`
	Totals           Counts `json:"totals"`
}

func (s *service) adminDTO(ctx context.Context) (*AdminDTO, error) {
	set := LoadSettings(ctx, s.st)
	d := &AdminDTO{Enabled: set.Enabled, ReferrerBytes: set.ReferrerBytes, ReferredBytes: set.ReferredBytes,
		ReferrerCapBytes: set.ReferrerCap, QualifyDays: set.QualifyDays, PerReferrerDay: set.PerReferrerDay}
	err := s.st.Reader().QueryRowContext(ctx, `SELECT
			count(*) FILTER (WHERE status = 'pending'),
			count(*) FILTER (WHERE status = 'qualified'),
			count(*) FILTER (WHERE status = 'refused'),
			count(*) FILTER (WHERE status = 'revoked'),
			COALESCE(sum(referrer_bonus + referred_bonus) FILTER (WHERE status = 'qualified'), 0)
		FROM referral_referrals`).Scan(&d.Totals.Pending, &d.Totals.Qualified, &d.Totals.Refused, &d.Totals.Revoked, &d.Totals.EarnedBytes)
	return d, err
}

func (s *service) adminGet(w http.ResponseWriter, r *http.Request) error {
	d, err := s.adminDTO(r.Context())
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, d)
	return nil
}

// SettingsInput is PUT /api/admin/referral; a field left out keeps its value.
type SettingsInput struct {
	Enabled          *bool  `json:"enabled"`
	ReferrerBytes    *int64 `json:"referrerBytes"`
	ReferredBytes    *int64 `json:"referredBytes"`
	ReferrerCapBytes *int64 `json:"referrerCapBytes"`
	QualifyDays      *int   `json:"qualifyDays"`
	PerReferrerDay   *int   `json:"perReferrerDay"`
}

func (s *service) adminPut(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in SettingsInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	fields := map[string]string{}
	bytesField := func(name string, v *int64) {
		if v != nil && (*v < 0 || *v > maxBonusBytes) {
			fields[name] = "Between 0 and 1 TiB."
		}
	}
	bytesField("referrerBytes", in.ReferrerBytes)
	bytesField("referredBytes", in.ReferredBytes)
	bytesField("referrerCapBytes", in.ReferrerCapBytes)
	if in.QualifyDays != nil && (*in.QualifyDays < 1 || *in.QualifyDays > maxQualifyDays) {
		fields["qualifyDays"] = "Between 1 and 365 days."
	}
	if in.PerReferrerDay != nil && (*in.PerReferrerDay < 0 || *in.PerReferrerDay > maxPerDay) {
		fields["perReferrerDay"] = "Between 0 and 1000."
	}
	if len(fields) > 0 {
		return httpapi.Invalid(fields)
	}
	set := func(key, val string) error { return s.st.SetSetting(ctx, key, val) }
	detail := map[string]any{}
	if in.Enabled != nil {
		v := "0"
		if *in.Enabled {
			v = "1"
		}
		if err := set(SettingEnabled, v); err != nil {
			return err
		}
		detail["enabled"] = *in.Enabled
	}
	for _, f := range []struct {
		key, name string
		v         *int64
	}{{SettingReferrerBytes, "referrerBytes", in.ReferrerBytes}, {SettingReferredBytes, "referredBytes", in.ReferredBytes},
		{SettingReferrerCap, "referrerCapBytes", in.ReferrerCapBytes}} {
		if f.v != nil {
			if err := set(f.key, strconv.FormatInt(*f.v, 10)); err != nil {
				return err
			}
			detail[f.name] = *f.v
		}
	}
	for _, f := range []struct {
		key, name string
		v         *int
	}{{SettingQualifyDays, "qualifyDays", in.QualifyDays}, {SettingPerReferrerDay, "perReferrerDay", in.PerReferrerDay}} {
		if f.v != nil {
			if err := set(f.key, strconv.Itoa(*f.v)); err != nil {
				return err
			}
			detail[f.name] = *f.v
		}
	}
	if me := httpapi.UserFrom(ctx); me != nil {
		_ = s.st.Audit(ctx, store.AuditEntry{UserID: me.ID, Actor: "web", Action: "admin.referral.settings", Detail: detail})
	}
	d, err := s.adminDTO(ctx)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, d)
	return nil
}

// UserRef names an account on the admin user page.
type UserRef struct {
	ID    int64  `json:"id"`
	Email string `json:"email"`
}

// AdminUserDTO is GET /api/admin/users/{id}/referral: who invited the
// account (and how that stands) and the counts of its own invitations,
// without naming the accounts it invited.
type AdminUserDTO struct {
	// ReferredBy: the account that invited this one; nil = none or deleted.
	ReferredBy *UserRef `json:"referredBy"`
	// Status of this account's own referral: "" = it signed up without one.
	Status        string     `json:"status"`
	Reason        string     `json:"reason"`
	ReceivedBytes int64      `json:"receivedBytes"`
	SignedUpAt    *time.Time `json:"signedUpAt"`
	DecidedAt     *time.Time `json:"decidedAt"`
	AsReferrer    Counts     `json:"asReferrer"`
	Blocked       bool       `json:"blocked"`
	HasCode       bool       `json:"hasCode"`
	// BonusBytes: the account's bonus storage in all (store.QuotaBonus).
	BonusBytes int64 `json:"bonusBytes"`
	// Referrals: the account's own invitations, newest first (at most
	// 100), each revocable by its id, also when the invited account is
	// gone. They do not name the invited accounts.
	Referrals []ReferralRow `json:"referrals"`
}

// ReferralRow is one invitation of a referrer on the admin user page.
type ReferralRow struct {
	ID              int64      `json:"id"`
	Status          string     `json:"status"`
	Reason          string     `json:"reason"`
	CreatedAt       time.Time  `json:"createdAt"`
	DecidedAt       *time.Time `json:"decidedAt"`
	ReferrerBytes   int64      `json:"referrerBytes"`
	ReferredBytes   int64      `json:"referredBytes"`
	ReferredDeleted bool       `json:"referredDeleted"`
}

func msPtr(ms int64) *time.Time {
	if ms == 0 {
		return nil
	}
	t := time.UnixMilli(ms).UTC()
	return &t
}

func (s *service) adminUser(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	// An account's private details: one's own or one below one's rank.
	if _, err := s.a.API.SeeAccount(ctx, id); err != nil {
		return err
	}
	d := AdminUserDTO{Referrals: []ReferralRow{}}
	var refID sql.NullInt64
	var refEmail sql.NullString
	var created, decided int64
	err = s.st.Reader().QueryRowContext(ctx, `SELECT r.status, r.reason, r.referred_bonus, r.created_at, r.decided_at, r.referrer_id, u.email
		FROM referral_referrals r LEFT JOIN users u ON u.id = r.referrer_id WHERE r.referred_id = ?`, id).Scan(
		&d.Status, &d.Reason, &d.ReceivedBytes, &created, &decided, &refID, &refEmail)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return err
	default:
		if refID.Valid && refEmail.Valid {
			d.ReferredBy = &UserRef{ID: refID.Int64, Email: refEmail.String}
		}
		if d.Status != StatusQualified {
			d.ReceivedBytes = 0
		}
		d.SignedUpAt, d.DecidedAt = msPtr(created), msPtr(decided)
	}
	if d.AsReferrer, err = countsOf(ctx, s.st, id); err != nil {
		return err
	}
	if d.Blocked, err = blocked(ctx, s.st, id); err != nil {
		return err
	}
	code, err := codeOf(ctx, s.st, id)
	if err != nil {
		return err
	}
	d.HasCode = code != ""
	if d.BonusBytes, err = s.st.QuotaBonus(ctx, id); err != nil {
		return err
	}
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT id, status, reason, created_at, decided_at, referrer_bonus, referred_bonus,
		referred_id IS NULL FROM referral_referrals WHERE referrer_id = ? ORDER BY id DESC LIMIT 100`, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var row ReferralRow
		var created, decided int64
		if err := rows.Scan(&row.ID, &row.Status, &row.Reason, &created, &decided, &row.ReferrerBytes, &row.ReferredBytes, &row.ReferredDeleted); err != nil {
			return err
		}
		row.CreatedAt, row.DecidedAt = time.UnixMilli(created).UTC(), msPtr(decided)
		d.Referrals = append(d.Referrals, row)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, d)
	return nil
}

// adminRevoke revokes the account's own referral: both bonuses are taken
// back (a pending one is refused).
func (s *service) adminRevoke(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	if _, err := s.a.API.ActOn(ctx, id); err != nil {
		return err
	}
	var rid int64
	err = s.st.Reader().QueryRowContext(ctx, `SELECT id FROM referral_referrals WHERE referred_id = ?`, id).Scan(&rid)
	if errors.Is(err, sql.ErrNoRows) {
		return httpapi.ErrNotFound
	} else if err != nil {
		return err
	}
	if err := s.revokeChecked(ctx, rid); err != nil {
		return err
	}
	return s.adminUser(w, r)
}

// adminRevokeReferral revokes one referral by its id (the list on the
// referrer's page), also when the invited account was deleted.
func (s *service) adminRevokeReferral(w http.ResponseWriter, r *http.Request) error {
	rid, err := httpapi.PathInt64(r, "rid")
	if err != nil {
		return err
	}
	if err := s.revokeChecked(r.Context(), rid); err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}

// revokeChecked revokes a referral when the administrator outranks both
// ends: the bonus of the invited account and that of the referrer are
// taken back (an account that no longer exists has nobody to protect).
func (s *service) revokeChecked(ctx context.Context, rid int64) error {
	var referred, referrer sql.NullInt64
	err := s.st.Reader().QueryRowContext(ctx, `SELECT referred_id, referrer_id FROM referral_referrals WHERE id = ?`, rid).
		Scan(&referred, &referrer)
	if errors.Is(err, sql.ErrNoRows) {
		return httpapi.ErrNotFound
	} else if err != nil {
		return err
	}
	for _, id := range []sql.NullInt64{referred, referrer} {
		if id.Valid {
			if err := s.a.API.ActOnIfExists(ctx, id.Int64); err != nil {
				return err
			}
		}
	}
	ok, err := revoke(ctx, s.st, rid, ReasonAdmin, httpapi.UserFrom(ctx).ID)
	if err != nil {
		return err
	}
	if !ok {
		return httpapi.Conflict("not_revocable", "This referral has no bonus to revoke.")
	}
	return nil
}
func (s *service) adminBlocked(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Blocked bool `json:"blocked"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if _, err := s.a.API.ActOn(ctx, id); err != nil {
		return err
	}
	if err := setBlocked(ctx, s.st, id, in.Blocked, httpapi.UserFrom(ctx).ID); err != nil {
		return err
	}
	return s.adminUser(w, r)
}
