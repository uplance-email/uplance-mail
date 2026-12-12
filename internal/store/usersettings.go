package store

// Account settings shared between features. One side writes them (the
// accounts / domains / admin HTTP features), another reads them (signup,
// outbound, the delivery rules stage), so the typed methods in this file are
// the contract between those packages. Do not query these tables directly.

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// ---------------------------------------------------------------- instance settings

// Core keys of the instance-wide settings table (GetSetting/SetSetting).
// Feature packages use their own "<module>." prefix.
const (
	SettingSignupEnabled = "core.signup.enabled" // "1" | "0": global switch for self-service signup
)

// SignupEnabled reports whether self-service signup is switched on. Which
// platform domains are offered is decided per domain (Domain.SignupOpen).
func (s *Store) SignupEnabled(ctx context.Context) (bool, error) {
	v, ok, err := s.GetSetting(ctx, SettingSignupEnabled)
	return ok && v == "1", err
}

// ---------------------------------------------------------------- tiers / limits

// Unlimited is the value of a count limit (tiers, send limits) that does not
// restrict; 0 means "none allowed".
const Unlimited = -1

// Tier is a service plan.
type Tier struct {
	ID          int64
	Name        string
	IsDefault   bool  // the tier of new signups
	QuotaBytes  int64 // default mailbox quota; 0 = unlimited
	SendPerHour int64 // recipients per rolling hour; Unlimited or >= 0
	SendPerDay  int64
	MaxRcpts    int64 // recipients per message
	MaxDomains  int64 // own domains
	MaxAliases  int64 // self-service aliases on platform domains
	CreatedAt   time.Time
	// SendPool is the sending pool of the tier's users ("" = the main
	// address; sendpolicy.go). SaveTier leaves it alone: SetTierSendPool.
	SendPool string
}

const tierCols = `id, name, is_default, quota_bytes, send_per_hour, send_per_day, max_rcpts, max_domains, max_aliases, created_at,
	COALESCE(send_pool, '')`

func scanTier(row interface{ Scan(...any) error }) (*Tier, error) {
	var t Tier
	var created int64
	err := row.Scan(&t.ID, &t.Name, &t.IsDefault, &t.QuotaBytes, &t.SendPerHour, &t.SendPerDay, &t.MaxRcpts,
		&t.MaxDomains, &t.MaxAliases, &created, &t.SendPool)
	if err != nil {
		return nil, notFound(err)
	}
	t.CreatedAt = msTime(created)
	return &t, nil
}

func tierByID(ctx context.Context, q queryer, id int64) (*Tier, error) {
	return scanTier(q.QueryRowContext(ctx, `SELECT `+tierCols+` FROM tiers WHERE id = ?`, id))
}

func defaultTier(ctx context.Context, q queryer) (*Tier, error) {
	return scanTier(q.QueryRowContext(ctx, `SELECT `+tierCols+` FROM tiers ORDER BY is_default DESC, id LIMIT 1`))
}

func (s *Store) TierByID(ctx context.Context, id int64) (*Tier, error) { return tierByID(ctx, s.r, id) }

// TierByName finds a tier by its (lowercase) name; the paid plans refer to
// their tiers this way (internal/billing).
func (s *Store) TierByName(ctx context.Context, name string) (*Tier, error) {
	return scanTier(s.r.QueryRowContext(ctx, `SELECT `+tierCols+` FROM tiers WHERE name = ?`,
		strings.ToLower(strings.TrimSpace(name))))
}

// TierByID reads a tier inside a transaction.
func (tx *Tx) TierByID(ctx context.Context, id int64) (*Tier, error) { return tierByID(ctx, tx, id) }

// DefaultTier reads the default tier inside a transaction.
func (tx *Tx) DefaultTier(ctx context.Context) (*Tier, error) { return defaultTier(ctx, tx) }

// DefaultTier returns the tier new users get.
func (s *Store) DefaultTier(ctx context.Context) (*Tier, error) { return defaultTier(ctx, s.r) }

func (s *Store) ListTiers(ctx context.Context) ([]*Tier, error) {
	return queryAll(ctx, s.r, scanTier, `SELECT `+tierCols+` FROM tiers ORDER BY id`)
}

// SaveTier creates (ID == 0) or updates a tier. Setting IsDefault moves the
// default flag to this tier; the flag cannot be removed, only moved.
func (s *Store) SaveTier(ctx context.Context, t *Tier) error {
	name := strings.ToLower(strings.TrimSpace(t.Name))
	if name == "" || len(name) > 40 {
		return fmt.Errorf("%w: tier name", ErrInvalid)
	}
	for _, v := range []int64{t.SendPerHour, t.SendPerDay, t.MaxRcpts, t.MaxDomains, t.MaxAliases} {
		if v < Unlimited {
			return fmt.Errorf("%w: tier limits must be -1 (unlimited) or >= 0", ErrInvalid)
		}
	}
	if t.QuotaBytes < 0 {
		return fmt.Errorf("%w: tier quota", ErrInvalid)
	}
	return s.Write(ctx, func(tx *Tx) error {
		if t.IsDefault {
			if _, err := tx.ExecContext(ctx, `UPDATE tiers SET is_default = 0 WHERE id <> ?`, t.ID); err != nil {
				return err
			}
		}
		var err error
		if t.ID == 0 {
			var res sql.Result
			res, err = tx.ExecContext(ctx, `INSERT INTO tiers (name, is_default, quota_bytes, send_per_hour, send_per_day,
				max_rcpts, max_domains, max_aliases, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, name, b2i(t.IsDefault),
				t.QuotaBytes, t.SendPerHour, t.SendPerDay, t.MaxRcpts, t.MaxDomains, t.MaxAliases, tx.Now())
			if err == nil {
				t.ID, _ = res.LastInsertId()
			}
		} else {
			var res sql.Result
			res, err = tx.ExecContext(ctx, `UPDATE tiers SET name = ?, is_default = max(is_default, ?), quota_bytes = ?,
				send_per_hour = ?, send_per_day = ?, max_rcpts = ?, max_domains = ?, max_aliases = ? WHERE id = ?`, name,
				b2i(t.IsDefault), t.QuotaBytes, t.SendPerHour, t.SendPerDay, t.MaxRcpts, t.MaxDomains, t.MaxAliases, t.ID)
			if err == nil {
				if n, _ := res.RowsAffected(); n == 0 {
					return ErrNotFound
				}
			}
		}
		if isUniqueViolation(err) {
			return fmt.Errorf("%w: tier %s", ErrExists, name)
		}
		t.Name = name
		return err
	})
}

// DeleteTier removes a tier. The default tier and tiers that still have
// users cannot be deleted (ErrInvalid).
func (s *Store) DeleteTier(ctx context.Context, id int64) error {
	return s.Write(ctx, func(tx *Tx) error {
		t, err := tierByID(ctx, tx, id)
		if err != nil {
			return err
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE tier_id = ?`, id).Scan(&n); err != nil {
			return err
		}
		if t.IsDefault || n > 0 {
			return fmt.Errorf("%w: tier %s is the default or still has %d user(s)", ErrInvalid, t.Name, n)
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM tiers WHERE id = ?`, id)
		return err
	})
}

// SetUserTier moves a user to a tier; applyQuota also resets the user's
// quota to the tier's default plus the user's bonus storage (quotabonus.go;
// a tier without a quota stays unlimited).
func (s *Store) SetUserTier(ctx context.Context, userID, tierID int64, applyQuota bool) error {
	return s.Write(ctx, func(tx *Tx) error { return tx.SetUserTier(ctx, userID, tierID, applyQuota) })
}

// SetUserTier is Store.SetUserTier inside a transaction, so a feature can
// record why the tier changed (billing state, audit entry) atomically with it.
func (tx *Tx) SetUserTier(ctx context.Context, userID, tierID int64, applyQuota bool) error {
	t, err := tierByID(ctx, tx, tierID)
	if err != nil {
		return fmt.Errorf("%w: tier", err)
	}
	q := `UPDATE users SET tier_id = ?, updated_at = ? WHERE id = ?`
	args := []any{t.ID, tx.Now(), userID}
	if applyQuota {
		// The tier's quota plus the bonus; a plan grant's storage is added
		// again below, measured against the new base tier.
		q = `UPDATE users SET tier_id = ?, updated_at = ?, quota_grant_bytes = 0,
			quota_bytes = CASE WHEN ? > 0 THEN ? + quota_bonus_bytes ELSE 0 END WHERE id = ?`
		args = []any{t.ID, tx.Now(), t.QuotaBytes, t.QuotaBytes, userID}
	}
	res, err := tx.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	// A grant applies only over the default tier (grants.go): moving to a
	// paid or team-set tier ends its storage, moving back brings it back.
	return tx.RefreshGrantQuota(ctx, userID, tx.s.now())
}

// SetUserSendLimits sets or clears (nil = use the tier's) the per-user
// overrides of the sending limits.
func (s *Store) SetUserSendLimits(ctx context.Context, userID int64, perHour, perDay *int64) error {
	for _, v := range []*int64{perHour, perDay} {
		if v != nil && *v < Unlimited {
			return fmt.Errorf("%w: send limit", ErrInvalid)
		}
	}
	return s.execOne(ctx, `UPDATE users SET send_per_hour = ?, send_per_day = ?, updated_at = ? WHERE id = ?`,
		nullInt(perHour), nullInt(perDay), s.now().UnixMilli(), userID)
}

func nullInt(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

// Limits are a user's effective limits: the tier's values with the per-user
// overrides applied. Every field is Unlimited (-1) or >= 0.
//
// The sending limits (SendPerHour, SendPerDay, MaxRcpts) always come from
// the base tier (users.tier_id) and its per-user overrides; MaxDomains and
// MaxAliases from the effective tier, which a plan grant may raise
// (grants.go). A grant never raises sending.
type Limits struct {
	SendPerHour int64 // recipients per rolling hour
	SendPerDay  int64 // recipients per rolling 24 hours
	MaxRcpts    int64 // recipients per message
	MaxDomains  int64
	MaxAliases  int64
}

// UserLimits resolves the effective limits of a user. The outbound package
// enforces the sending limits; domains/accounts enforce the others.
func (s *Store) UserLimits(ctx context.Context, userID int64) (Limits, error) {
	var l Limits
	ms := s.now().UnixMilli()
	err := s.r.QueryRowContext(ctx, `SELECT COALESCE(u.send_per_hour, t.send_per_hour), COALESCE(u.send_per_day, t.send_per_day),
		t.max_rcpts, et.max_domains, et.max_aliases FROM users u JOIN tiers t ON t.id = u.tier_id
		JOIN tiers et ON et.id = (`+effectiveTierExpr+`) WHERE u.id = ?`, ms, ms, userID).
		Scan(&l.SendPerHour, &l.SendPerDay, &l.MaxRcpts, &l.MaxDomains, &l.MaxAliases)
	return l, notFound(err)
}

// ---------------------------------------------------------------- reserved names

type ReservedName struct {
	Name      string
	Reason    string
	CreatedAt time.Time
}

// IsReservedName reports whether a local part is blocked for self-service
// registration (signup and user-created aliases on platform domains).
func (s *Store) IsReservedName(ctx context.Context, localPart string) (bool, error) {
	var one int
	err := s.r.QueryRowContext(ctx, `SELECT 1 FROM reserved_names WHERE name = ?`, strings.ToLower(strings.TrimSpace(localPart))).Scan(&one)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return err == nil, err
}

func (s *Store) ListReservedNames(ctx context.Context) ([]*ReservedName, error) {
	return queryAll(ctx, s.r, func(row interface{ Scan(...any) error }) (*ReservedName, error) {
		var r ReservedName
		var created int64
		if err := row.Scan(&r.Name, &r.Reason, &created); err != nil {
			return nil, err
		}
		r.CreatedAt = msTime(created)
		return &r, nil
	}, `SELECT name, reason, created_at FROM reserved_names ORDER BY name`)
}

// AddReservedName reserves a local part (idempotent; updates the reason).
func (s *Store) AddReservedName(ctx context.Context, name, reason string) error {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" || len(name) > 64 || strings.ContainsAny(name, "@ \t\r\n") {
		return fmt.Errorf("%w: reserved name %q", ErrInvalid, name)
	}
	return s.Write(ctx, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO reserved_names (name, reason, created_at) VALUES (?, ?, ?)
			ON CONFLICT (name) DO UPDATE SET reason = excluded.reason`, name, reason, tx.Now())
		return err
	})
}

func (s *Store) DeleteReservedName(ctx context.Context, name string) error {
	return s.execOne(ctx, `DELETE FROM reserved_names WHERE name = ?`, strings.ToLower(strings.TrimSpace(name)))
}

// ---------------------------------------------------------------- send-as / identities / signatures

// CanSendAs reports whether a user may use addr as the From / envelope
// sender: an enabled mailbox or alias address that delivers to the user
// (with or without a "+tag"), or any address on a verified domain the user
// owns. Outbound MUST check this for every user submission.
func (s *Store) CanSendAs(ctx context.Context, userID int64, addr string) (bool, error) {
	return canSendAs(ctx, s.r, userID, addr)
}

func canSendAs(ctx context.Context, q queryer, userID int64, addr string) (bool, error) {
	local, domain, err := SplitAddress(addr)
	if err != nil {
		return false, nil
	}
	base := BaseLocalPart(local)
	var one int
	err = q.QueryRowContext(ctx, `SELECT 1 FROM domains d WHERE d.name = ? AND d.verified_at > 0 AND (
			d.owner_user_id = ?
			OR EXISTS (SELECT 1 FROM addresses a WHERE a.domain_id = d.id AND a.user_id = ? AND a.enabled = 1
				AND a.kind <> 'catchall' AND a.local_part IN (?, ?)))`, domain, userID, userID, local, base).Scan(&one)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return err == nil, err
}

type Signature struct {
	ID        int64
	UserID    int64
	Name      string
	HTML      string // must be sanitized by the writer
	Text      string
	CreatedAt time.Time
	UpdatedAt time.Time
}

func (s *Store) ListSignatures(ctx context.Context, userID int64) ([]*Signature, error) {
	return queryAll(ctx, s.r, func(row interface{ Scan(...any) error }) (*Signature, error) {
		var x Signature
		var created, updated int64
		if err := row.Scan(&x.ID, &x.UserID, &x.Name, &x.HTML, &x.Text, &created, &updated); err != nil {
			return nil, err
		}
		x.CreatedAt, x.UpdatedAt = msTime(created), msTime(updated)
		return &x, nil
	}, `SELECT id, user_id, name, html, text, created_at, updated_at FROM signatures WHERE user_id = ? ORDER BY name COLLATE NOCASE, id`, userID)
}

// SaveSignature creates (ID == 0) or updates one of the user's signatures.
func (s *Store) SaveSignature(ctx context.Context, sig *Signature) error {
	if strings.TrimSpace(sig.Name) == "" || len(sig.Name) > 100 || len(sig.HTML) > 64<<10 || len(sig.Text) > 64<<10 {
		return fmt.Errorf("%w: signature", ErrInvalid)
	}
	return s.Write(ctx, func(tx *Tx) error {
		now := tx.Now()
		if sig.ID == 0 {
			res, err := tx.ExecContext(ctx, `INSERT INTO signatures (user_id, name, html, text, created_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?)`, sig.UserID, sig.Name, sig.HTML, sig.Text, now, now)
			if err != nil {
				return err
			}
			sig.ID, _ = res.LastInsertId()
			sig.CreatedAt, sig.UpdatedAt = msTime(now), msTime(now)
			return nil
		}
		res, err := tx.ExecContext(ctx, `UPDATE signatures SET name = ?, html = ?, text = ?, updated_at = ? WHERE id = ? AND user_id = ?`,
			sig.Name, sig.HTML, sig.Text, now, sig.ID, sig.UserID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		sig.UpdatedAt = msTime(now)
		return nil
	})
}

func (s *Store) DeleteSignature(ctx context.Context, userID, id int64) error {
	return s.execOne(ctx, `DELETE FROM signatures WHERE id = ? AND user_id = ?`, id, userID)
}

// Identity is a From address (with name, reply-to and signature) a user
// composes with. Every user has exactly one default identity, created with
// the account.
type Identity struct {
	ID          int64
	UserID      int64
	Email       string
	DisplayName string
	ReplyTo     string
	SignatureID int64 // 0 = none
	IsDefault   bool
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// ListIdentities returns the user's identities, the default one first.
func (s *Store) ListIdentities(ctx context.Context, userID int64) ([]*Identity, error) {
	return queryAll(ctx, s.r, func(row interface{ Scan(...any) error }) (*Identity, error) {
		var x Identity
		var created, updated int64
		if err := row.Scan(&x.ID, &x.UserID, &x.Email, &x.DisplayName, &x.ReplyTo, &x.SignatureID, &x.IsDefault, &created, &updated); err != nil {
			return nil, err
		}
		x.CreatedAt, x.UpdatedAt = msTime(created), msTime(updated)
		return &x, nil
	}, `SELECT id, user_id, email, display_name, reply_to, COALESCE(signature_id, 0), is_default, created_at, updated_at
		FROM identities WHERE user_id = ? ORDER BY is_default DESC, email`, userID)
}

// SaveIdentity creates (ID == 0) or updates an identity. The address must
// pass CanSendAs (ErrInvalid otherwise). Setting IsDefault moves the default
// flag; it cannot be cleared, only moved.
func (s *Store) SaveIdentity(ctx context.Context, id *Identity) error {
	return s.Write(ctx, func(tx *Tx) error { return tx.SaveIdentity(ctx, id) })
}

// SaveIdentity is Store.SaveIdentity inside a transaction (internal/aliases
// adds an alias and its identity together).
func (tx *Tx) SaveIdentity(ctx context.Context, id *Identity) error {
	local, domain, err := SplitAddress(id.Email)
	if err != nil {
		return err
	}
	email := local + "@" + domain
	replyTo := strings.TrimSpace(id.ReplyTo)
	if replyTo != "" {
		l, d, err := SplitAddress(replyTo)
		if err != nil {
			return err
		}
		replyTo = l + "@" + d
	}
	if len(id.DisplayName) > 200 || strings.ContainsAny(id.DisplayName, "\r\n") {
		return fmt.Errorf("%w: display name", ErrInvalid)
	}
	{
		ok, err := canSendAs(ctx, tx, id.UserID, email)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: not allowed to send as %s", ErrInvalid, email)
		}
		var sig any
		if id.SignatureID != 0 {
			var one int
			if err := tx.QueryRowContext(ctx, `SELECT 1 FROM signatures WHERE id = ? AND user_id = ?`, id.SignatureID, id.UserID).Scan(&one); err != nil {
				return fmt.Errorf("%w: signature", notFound(err))
			}
			sig = id.SignatureID
		}
		now := tx.Now()
		if id.IsDefault {
			if _, err := tx.ExecContext(ctx, `UPDATE identities SET is_default = 0 WHERE user_id = ? AND id <> ?`, id.UserID, id.ID); err != nil {
				return err
			}
		}
		if id.ID == 0 {
			res, err := tx.ExecContext(ctx, `INSERT INTO identities (user_id, email, display_name, reply_to, signature_id, is_default, created_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, id.UserID, email, id.DisplayName, replyTo, sig, b2i(id.IsDefault), now, now)
			if isUniqueViolation(err) {
				return fmt.Errorf("%w: identity %s", ErrExists, email)
			} else if err != nil {
				return err
			}
			id.ID, _ = res.LastInsertId()
			id.CreatedAt = msTime(now)
		} else {
			res, err := tx.ExecContext(ctx, `UPDATE identities SET email = ?, display_name = ?, reply_to = ?, signature_id = ?,
				is_default = max(is_default, ?), updated_at = ? WHERE id = ? AND user_id = ?`,
				email, id.DisplayName, replyTo, sig, b2i(id.IsDefault), now, id.ID, id.UserID)
			if isUniqueViolation(err) {
				return fmt.Errorf("%w: identity %s", ErrExists, email)
			} else if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return ErrNotFound
			}
		}
		id.Email, id.ReplyTo, id.UpdatedAt = email, replyTo, msTime(now)
		return nil
	}
}

// DeleteIdentity removes a non-default identity.
func (s *Store) DeleteIdentity(ctx context.Context, userID, id int64) error {
	return s.execOne(ctx, `DELETE FROM identities WHERE id = ? AND user_id = ? AND is_default = 0`, id, userID)
}

// RemoveIdentityAddress deletes the user's identity for email (an address
// that stops being usable, e.g. a disabled alias), default or not. If it was
// the default, the identity of the user's own mailbox address (else the
// oldest one left) becomes the default. No such identity is not an error.
func (tx *Tx) RemoveIdentityAddress(ctx context.Context, userID int64, email string) error {
	email = strings.ToLower(strings.TrimSpace(email))
	var wasDefault bool
	err := tx.QueryRowContext(ctx, `DELETE FROM identities WHERE user_id = ? AND email = ? RETURNING is_default`,
		userID, email).Scan(&wasDefault)
	if err == sql.ErrNoRows || (err == nil && !wasDefault) {
		return nil
	} else if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE identities SET is_default = 1 WHERE id = (
		SELECT i.id FROM identities i WHERE i.user_id = ?1
		ORDER BY i.email = (SELECT email FROM users WHERE id = ?1) DESC, i.created_at, i.id LIMIT 1)`, userID)
	return err
}

// ---------------------------------------------------------------- vacation

// Vacation is a user's auto-reply configuration.
type Vacation struct {
	UserID       int64
	Enabled      bool
	Subject      string
	BodyText     string
	BodyHTML     string
	StartsAt     time.Time // zero = no lower bound
	EndsAt       time.Time // zero = no upper bound
	IntervalDays int       // at most one reply per sender within this many days
	UpdatedAt    time.Time
}

// ActiveAt reports whether auto-replies should be sent at time t.
func (v *Vacation) ActiveAt(t time.Time) bool {
	return v.Enabled && (v.StartsAt.IsZero() || !t.Before(v.StartsAt)) && (v.EndsAt.IsZero() || t.Before(v.EndsAt))
}

// GetVacation returns the user's configuration; a disabled zero value if the
// user never saved one.
func (s *Store) GetVacation(ctx context.Context, userID int64) (*Vacation, error) {
	v := &Vacation{UserID: userID, IntervalDays: 7}
	var starts, ends, updated int64
	err := s.r.QueryRowContext(ctx, `SELECT enabled, subject, body_text, body_html, starts_at, ends_at, interval_days, updated_at
		FROM user_vacation WHERE user_id = ?`, userID).
		Scan(&v.Enabled, &v.Subject, &v.BodyText, &v.BodyHTML, &starts, &ends, &v.IntervalDays, &updated)
	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}
	v.StartsAt, v.EndsAt, v.UpdatedAt = msTime(starts), msTime(ends), msTime(updated)
	return v, nil
}

func (s *Store) SetVacation(ctx context.Context, v *Vacation) error {
	if v.IntervalDays < 1 || v.IntervalDays > 365 || len(v.Subject) > 500 || strings.ContainsAny(v.Subject, "\r\n") ||
		len(v.BodyText) > 64<<10 || len(v.BodyHTML) > 256<<10 {
		return fmt.Errorf("%w: vacation settings", ErrInvalid)
	}
	if !v.StartsAt.IsZero() && !v.EndsAt.IsZero() && !v.EndsAt.After(v.StartsAt) {
		return fmt.Errorf("%w: vacation ends before it starts", ErrInvalid)
	}
	return s.Write(ctx, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO user_vacation (user_id, enabled, subject, body_text, body_html, starts_at, ends_at, interval_days, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (user_id) DO UPDATE SET enabled = excluded.enabled, subject = excluded.subject, body_text = excluded.body_text,
				body_html = excluded.body_html, starts_at = excluded.starts_at, ends_at = excluded.ends_at,
				interval_days = excluded.interval_days, updated_at = excluded.updated_at`,
			v.UserID, b2i(v.Enabled), v.Subject, v.BodyText, v.BodyHTML, timeMS(v.StartsAt), timeMS(v.EndsAt), v.IntervalDays, tx.Now())
		return fkNotFound(err, "user")
	})
}

func fkNotFound(err error, what string) error {
	if err != nil && strings.Contains(err.Error(), "FOREIGN KEY") {
		return fmt.Errorf("%w: %s", ErrNotFound, what)
	}
	return err
}

// ---------------------------------------------------------------- forwarding

type ForwardTarget struct {
	Address    string
	VerifiedAt time.Time // zero = not confirmed by the target yet
}

// Forwarding is a user's whole-mailbox forwarding configuration.
type Forwarding struct {
	UserID    int64
	Enabled   bool
	KeepCopy  bool // false = forward only, nothing is filed locally
	Targets   []ForwardTarget
	UpdatedAt time.Time
}

// ActiveTargets returns the addresses mail must be forwarded to right now:
// the verified targets if forwarding is enabled.
func (f *Forwarding) ActiveTargets() []string {
	if !f.Enabled {
		return nil
	}
	var out []string
	for _, t := range f.Targets {
		if !t.VerifiedAt.IsZero() {
			out = append(out, t.Address)
		}
	}
	return out
}

// GetForwarding returns the user's configuration; disabled with KeepCopy set
// if the user never saved one.
func (s *Store) GetForwarding(ctx context.Context, userID int64) (*Forwarding, error) {
	f := &Forwarding{UserID: userID, KeepCopy: true}
	var updated int64
	err := s.r.QueryRowContext(ctx, `SELECT enabled, keep_copy, updated_at FROM user_forwarding WHERE user_id = ?`, userID).
		Scan(&f.Enabled, &f.KeepCopy, &updated)
	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}
	f.UpdatedAt = msTime(updated)
	f.Targets, err = queryAll(ctx, s.r, func(row interface{ Scan(...any) error }) (ForwardTarget, error) {
		var t ForwardTarget
		var verified int64
		err := row.Scan(&t.Address, &verified)
		t.VerifiedAt = msTime(verified)
		return t, err
	}, `SELECT target, verified_at FROM user_forward_targets WHERE user_id = ? ORDER BY target`, userID)
	return f, err
}

// SetForwarding saves the switches and replaces the target list. Targets that
// were already present keep their verification state; new ones start
// unverified (see SetForwardTargetVerified).
func (s *Store) SetForwarding(ctx context.Context, userID int64, enabled, keepCopy bool, targets []string) error {
	list, err := normalizeForwards(targets)
	if err != nil {
		return err
	}
	if len(list) > 10 {
		return fmt.Errorf("%w: too many forward targets", ErrInvalid)
	}
	return s.Write(ctx, func(tx *Tx) error {
		now := tx.Now()
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_forwarding (user_id, enabled, keep_copy, updated_at) VALUES (?, ?, ?, ?)
			ON CONFLICT (user_id) DO UPDATE SET enabled = excluded.enabled, keep_copy = excluded.keep_copy, updated_at = excluded.updated_at`,
			userID, b2i(enabled), b2i(keepCopy), now); err != nil {
			return fkNotFound(err, "user")
		}
		keep := map[string]bool{}
		for _, t := range list {
			keep[t] = true
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO user_forward_targets (user_id, target, created_at) VALUES (?, ?, ?)`,
				userID, t, now); err != nil {
				return err
			}
		}
		old, err := queryAll(ctx, tx, func(row interface{ Scan(...any) error }) (string, error) {
			var t string
			return t, row.Scan(&t)
		}, `SELECT target FROM user_forward_targets WHERE user_id = ?`, userID)
		if err != nil {
			return err
		}
		for _, t := range old {
			if !keep[t] {
				if _, err := tx.ExecContext(ctx, `DELETE FROM user_forward_targets WHERE user_id = ? AND target = ?`, userID, t); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// SetForwardTargetVerified marks a target as confirmed (or not).
func (s *Store) SetForwardTargetVerified(ctx context.Context, userID int64, target string, verified bool) error {
	l, d, err := SplitAddress(target)
	if err != nil {
		return ErrNotFound
	}
	var at int64
	if verified {
		at = s.now().UnixMilli()
	}
	return s.execOne(ctx, `UPDATE user_forward_targets SET verified_at = ? WHERE user_id = ? AND target = ?`, at, userID, l+"@"+d)
}

// ---------------------------------------------------------------- filters

// Filter condition fields, operators and action types. The rules stage
// (internal/rules) gives them their meaning; the store only validates names.
const (
	FilterFieldFrom       = "from"           // any From address or display name
	FilterFieldTo         = "to"             // any To/Cc address
	FilterFieldSubject    = "subject"        //
	FilterFieldHeader     = "header"         // the header named in FilterCondition.Header
	FilterFieldBody       = "body"           // indexed plain text
	FilterFieldSize       = "size"           // bytes; ops gt / lt
	FilterFieldAttachment = "has_attachment" // op "is", value "true" / "false"

	FilterOpContains    = "contains"
	FilterOpNotContains = "not_contains"
	FilterOpIs          = "is"
	FilterOpIsNot       = "is_not"
	FilterOpStartsWith  = "starts_with"
	FilterOpEndsWith    = "ends_with"
	FilterOpMatches     = "matches" // glob with * and ?
	FilterOpGreater     = "gt"
	FilterOpLess        = "lt"

	FilterActionMove     = "move"      // Value = mailbox name (created if missing)
	FilterActionMarkRead = "mark_read" //
	FilterActionFlag     = "flag"      // \Flagged
	FilterActionKeyword  = "keyword"   // Value = IMAP keyword
	FilterActionForward  = "forward"   // Value = address
	FilterActionJunk     = "junk"      // file into Junk
	FilterActionDiscard  = "discard"   // do not file
)

var (
	filterFields  = setOf(FilterFieldFrom, FilterFieldTo, FilterFieldSubject, FilterFieldHeader, FilterFieldBody, FilterFieldSize, FilterFieldAttachment)
	filterOps     = setOf(FilterOpContains, FilterOpNotContains, FilterOpIs, FilterOpIsNot, FilterOpStartsWith, FilterOpEndsWith, FilterOpMatches, FilterOpGreater, FilterOpLess)
	filterActions = setOf(FilterActionMove, FilterActionMarkRead, FilterActionFlag, FilterActionKeyword, FilterActionForward, FilterActionJunk, FilterActionDiscard)
)

func setOf(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, i := range items {
		m[i] = true
	}
	return m
}

type FilterCondition struct {
	Field  string `json:"field"`
	Header string `json:"header,omitempty"` // with Field "header"
	Op     string `json:"op"`
	Value  string `json:"value"`
}

type FilterAction struct {
	Type  string `json:"type"`
	Value string `json:"value,omitempty"`
}

// Filter is one user mail rule.
type Filter struct {
	ID         int64
	UserID     int64
	Position   int // order of evaluation, ascending
	Name       string
	Enabled    bool
	MatchAll   bool // true = all conditions must match, false = any
	Conditions []FilterCondition
	Actions    []FilterAction
	Stop       bool // do not evaluate later filters when this one matches
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

func (f *Filter) validate() error {
	if len(f.Name) > 200 || len(f.Conditions) == 0 || len(f.Conditions) > 50 || len(f.Actions) == 0 || len(f.Actions) > 20 {
		return fmt.Errorf("%w: a filter needs 1-50 conditions and 1-20 actions", ErrInvalid)
	}
	for _, c := range f.Conditions {
		if !filterFields[c.Field] || !filterOps[c.Op] || len(c.Value) > 1000 || (c.Field == FilterFieldHeader && strings.TrimSpace(c.Header) == "") {
			return fmt.Errorf("%w: filter condition %s %s", ErrInvalid, c.Field, c.Op)
		}
	}
	for _, a := range f.Actions {
		if !filterActions[a.Type] || len(a.Value) > 1000 {
			return fmt.Errorf("%w: filter action %q", ErrInvalid, a.Type)
		}
		switch a.Type {
		case FilterActionMove:
			if _, err := CanonicalMailboxName(a.Value); err != nil {
				return err
			}
		case FilterActionForward:
			if _, _, err := SplitAddress(a.Value); err != nil {
				return err
			}
		case FilterActionKeyword:
			if _, err := NormalizeKeywords([]string{a.Value}); err != nil {
				return err
			}
		}
	}
	return nil
}

// ListFilters returns the user's filters in evaluation order.
func (s *Store) ListFilters(ctx context.Context, userID int64) ([]*Filter, error) {
	return queryAll(ctx, s.r, func(row interface{ Scan(...any) error }) (*Filter, error) {
		var f Filter
		var cond, act string
		var created, updated int64
		if err := row.Scan(&f.ID, &f.UserID, &f.Position, &f.Name, &f.Enabled, &f.MatchAll, &cond, &act, &f.Stop, &created, &updated); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(cond), &f.Conditions)
		_ = json.Unmarshal([]byte(act), &f.Actions)
		f.CreatedAt, f.UpdatedAt = msTime(created), msTime(updated)
		return &f, nil
	}, `SELECT id, user_id, position, name, enabled, match_all, conditions, actions, stop, created_at, updated_at
		FROM user_filters WHERE user_id = ? ORDER BY position, id`, userID)
}

// SaveFilter creates (ID == 0, appended after the existing filters) or
// updates a filter. Position is only changed by ReorderFilters.
func (s *Store) SaveFilter(ctx context.Context, f *Filter) error {
	if err := f.validate(); err != nil {
		return err
	}
	cond, _ := json.Marshal(f.Conditions)
	act, _ := json.Marshal(f.Actions)
	return s.Write(ctx, func(tx *Tx) error {
		now := tx.Now()
		if f.ID == 0 {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT count(*), COALESCE(max(position), 0) FROM user_filters WHERE user_id = ?`, f.UserID).Scan(&n, &f.Position); err != nil {
				return err
			}
			if n >= 200 {
				return fmt.Errorf("%w: too many filters", ErrInvalid)
			}
			f.Position++
			res, err := tx.ExecContext(ctx, `INSERT INTO user_filters (user_id, position, name, enabled, match_all, conditions, actions, stop, created_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, f.UserID, f.Position, f.Name, b2i(f.Enabled), b2i(f.MatchAll), string(cond), string(act), b2i(f.Stop), now, now)
			if err != nil {
				return fkNotFound(err, "user")
			}
			f.ID, _ = res.LastInsertId()
			f.CreatedAt, f.UpdatedAt = msTime(now), msTime(now)
			return nil
		}
		res, err := tx.ExecContext(ctx, `UPDATE user_filters SET name = ?, enabled = ?, match_all = ?, conditions = ?, actions = ?, stop = ?, updated_at = ?
			WHERE id = ? AND user_id = ?`, f.Name, b2i(f.Enabled), b2i(f.MatchAll), string(cond), string(act), b2i(f.Stop), now, f.ID, f.UserID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		f.UpdatedAt = msTime(now)
		return nil
	})
}

func (s *Store) DeleteFilter(ctx context.Context, userID, id int64) error {
	return s.execOne(ctx, `DELETE FROM user_filters WHERE id = ? AND user_id = ?`, id, userID)
}

// ReorderFilters sets the evaluation order: ids lists the user's filter ids
// in the new order. Filters not listed keep their relative order after them.
func (s *Store) ReorderFilters(ctx context.Context, userID int64, ids []int64) error {
	return s.Write(ctx, func(tx *Tx) error {
		current, err := queryAll(ctx, tx, func(row interface{ Scan(...any) error }) (int64, error) {
			var id int64
			return id, row.Scan(&id)
		}, `SELECT id FROM user_filters WHERE user_id = ? ORDER BY position, id`, userID)
		if err != nil {
			return err
		}
		own := map[int64]bool{}
		for _, id := range current {
			own[id] = true
		}
		placed := map[int64]bool{}
		var order []int64
		for _, id := range ids {
			if !own[id] {
				return fmt.Errorf("%w: filter %d", ErrNotFound, id)
			}
			if !placed[id] {
				placed[id] = true
				order = append(order, id)
			}
		}
		for _, id := range current {
			if !placed[id] {
				order = append(order, id)
			}
		}
		for i, id := range order {
			if _, err := tx.ExecContext(ctx, `UPDATE user_filters SET position = ? WHERE id = ?`, i+1, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---------------------------------------------------------------- per-user k/v

// UserSettings returns all of a user's key/value preferences.
func (s *Store) UserSettings(ctx context.Context, userID int64) (map[string]string, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT key, value FROM user_settings WHERE user_id = ?`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// SetUserSetting stores one preference. Keys are dotted and prefixed by the
// owning feature ("web.theme").
func (s *Store) SetUserSetting(ctx context.Context, userID int64, key, value string) error {
	if key == "" || len(key) > 100 || len(value) > 16<<10 {
		return fmt.Errorf("%w: user setting", ErrInvalid)
	}
	return s.Write(ctx, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO user_settings (user_id, key, value, updated_at) VALUES (?, ?, ?, ?)
			ON CONFLICT (user_id, key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, userID, key, value, tx.Now())
		return fkNotFound(err, "user")
	})
}

func (s *Store) DeleteUserSetting(ctx context.Context, userID int64, key string) error {
	return s.Write(ctx, func(tx *Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM user_settings WHERE user_id = ? AND key = ?`, userID, key)
		return err
	})
}

// ---------------------------------------------------------------- helper

func queryAll[T any](ctx context.Context, q queryer, scan func(row interface{ Scan(...any) error }) (T, error), query string, args ...any) ([]T, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
