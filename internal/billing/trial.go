package billing

// The 14-day Business trial (docs/BILLING.md "Business trial"): a plan
// grant (store/grants.go, source "trial") of the Business tier for
// TrialDays, without a card. Once per account and address ever, for an
// account at least TrialMinAge old that does not pay, never had a
// subscription and is on the default tier (not a tier the team set). The
// sending limits stay those of the free plan (a grant never raises them).
// Off until an administrator turns it on (SettingTrialEnabled).
//
// The eligibility is checked again inside the write transaction that adds
// the grant, and the database refuses a second trial on its own: one trial
// grant per account (unique index), one per address (tier_trials_used, an
// HMAC of the address with a random instance key, so deleting the account
// and making it again gives no second trial).

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/auth"
	"uplancemail/internal/events"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/notices"
	"uplancemail/internal/referral"
	"uplancemail/internal/store"
)

// Trial settings and rules.
const (
	// SettingTrialEnabled turns the trial on ("1"); off while unset.
	SettingTrialEnabled = "billing.trial.enabled"
	// settingTrialKey is the random key of the address hashes (made on first use).
	settingTrialKey = "billing.trial.hash_key"

	// TrialPlan is the plan (tier name) of the trial and of referral months.
	TrialPlan = "business"

	TrialDays         = 14
	TrialMinAge       = 3 * 24 * time.Hour
	trialRemindBefore = 3 * 24 * time.Hour
	// trialUsedKept: the address hashes are pruned after three years.
	trialUsedKept = 3 * 365 * 24 * time.Hour
)

// Why an account cannot start a trial (TrialDTO.Reason).
const (
	TrialOK          = ""
	TrialDisabled    = "disabled"
	TrialUsed        = "used"         // this account or this address had one
	TrialTooNew      = "too_new"      // younger than TrialMinAge
	TrialPaying      = "paying"       // a subscription that entitles
	TrialPaidBefore  = "paid_before"  // ever had a subscription
	TrialTeamSet     = "team_set"     // on a tier other than the default
	TrialGrantActive = "grant_active" // another plan grant runs (no stacking)
	TrialAdmin       = "admin"
	TrialMailbox     = "mailbox"     // a domain owner's mailbox (its limits are the owner's)
	TrialUnavailable = "unavailable" // no Business tier here
)

var trialLimit = auth.Limit{Max: 10, Window: time.Hour}

var errTrialRefused = func(reason string) error {
	return httpapi.Conflict("trial_"+reason, "The Business trial is not available for this account.")
}

// TrialDTO is the trial part of GET /api/billing.
type TrialDTO struct {
	Enabled  bool   `json:"enabled"`
	Eligible bool   `json:"eligible"`
	Reason   string `json:"reason"`
	Days     int    `json:"days"`
}

// GrantDTO is a plan grant that applies now (GET /api/billing).
type GrantDTO struct {
	Source   string    `json:"source"` // trial | referral | admin
	Plan     string    `json:"plan"`   // the tier's name
	StartsAt time.Time `json:"startsAt"`
	EndsAt   time.Time `json:"endsAt"`
}

func (s *service) trialEnabled(ctx context.Context) bool {
	v, ok, err := s.st.GetSetting(ctx, SettingTrialEnabled)
	return err == nil && ok && strings.TrimSpace(v) == "1"
}

// trialReason is why u cannot start a trial at now ("" = it can), read
// through q: the reader for the plan page, the write transaction when the
// trial starts.
func (s *service) trialReason(ctx context.Context, q queryRower, u *store.User, now time.Time, addrHash string) (string, error) {
	if u.IsAdmin {
		return TrialAdmin, nil
	}
	var isDefault, mailbox bool
	if err := q.QueryRowContext(ctx, `SELECT t.is_default, `+referral.DomainMailboxExpr("u")+`
		FROM users u JOIN tiers t ON t.id = u.tier_id WHERE u.id = ?`, u.ID).Scan(&isDefault, &mailbox); err != nil {
		return "", err
	}
	if mailbox {
		return TrialMailbox, nil
	}
	if !isDefault {
		return TrialTeamSet, nil
	}
	var trials, used int
	if err := q.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM tier_grants WHERE user_id = ? AND source = 'trial'),
		(SELECT count(*) FROM tier_trials_used WHERE addr_hash = ?)`, u.ID, addrHash).Scan(&trials, &used); err != nil {
		return "", err
	}
	if trials > 0 || used > 0 {
		return TrialUsed, nil
	}
	var subs, entitling int
	if err := q.QueryRowContext(ctx, `SELECT count(*), COALESCE(sum(status IN ('active', 'trialing', 'past_due')), 0)
		FROM billing_subscriptions WHERE user_id = ?`, u.ID).Scan(&subs, &entitling); err != nil {
		return "", err
	}
	if entitling > 0 {
		return TrialPaying, nil
	}
	if subs > 0 {
		return TrialPaidBefore, nil
	}
	var active int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM tier_grants WHERE user_id = ? AND revoked_at = 0 AND starts_at <= ? AND ends_at > ?`,
		u.ID, now.UnixMilli(), now.UnixMilli()).Scan(&active); err != nil {
		return "", err
	}
	if active > 0 {
		return TrialGrantActive, nil
	}
	if now.Sub(u.CreatedAt) < TrialMinAge {
		return TrialTooNew, nil
	}
	return TrialOK, nil
}

// trialKey is the instance's random key for the address hashes; ok is
// false while none was made yet (then no address can have had a trial).
func (s *service) trialKey(ctx context.Context) ([]byte, bool) {
	v, ok, err := s.st.GetSetting(ctx, settingTrialKey)
	if err != nil || !ok {
		return nil, false
	}
	k, err := hex.DecodeString(v)
	return k, err == nil && len(k) >= 32
}

func addrHash(key []byte, email string) string {
	addr := referral.CanonicalAddress(email)
	if addr == "" {
		addr = strings.ToLower(strings.TrimSpace(email))
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(addr))
	return hex.EncodeToString(m.Sum(nil))
}

// trialState is the plan page's trial part.
func (s *service) trialState(ctx context.Context, u *store.User) (*TrialDTO, error) {
	out := &TrialDTO{Enabled: s.trialEnabled(ctx), Days: TrialDays}
	if !out.Enabled {
		out.Reason = TrialDisabled
		return out, nil
	}
	h := ""
	if k, ok := s.trialKey(ctx); ok {
		h = addrHash(k, u.Email)
	}
	reason, err := s.trialReason(ctx, s.st.Reader(), u, s.now(), h)
	if err != nil {
		return nil, err
	}
	if reason == TrialOK {
		if _, err := s.st.TierByName(ctx, TrialPlan); errors.Is(err, store.ErrNotFound) {
			reason = TrialUnavailable
		} else if err != nil {
			return nil, err
		}
	}
	out.Eligible, out.Reason = reason == TrialOK, reason
	return out, nil
}

// activeGrant is the grant that applies to the account now (nil = none).
func (s *service) activeGrant(ctx context.Context, uid int64) (*GrantDTO, error) {
	now := s.now()
	eff, err := s.st.EffectiveTierAt(ctx, uid, now)
	if err != nil {
		return nil, err
	}
	u, err := s.st.UserByID(ctx, uid)
	if err != nil || eff == u.TierID {
		return nil, err
	}
	grants, err := s.st.TierGrants(ctx, uid)
	if err != nil {
		return nil, err
	}
	var out *GrantDTO
	for _, g := range grants {
		if g.TierID != eff || !g.ActiveAt(now) {
			continue
		}
		// Grants of the same tier that follow each other (a trial, then a
		// referral month) show as one: the latest end.
		if out == nil || g.EndsAt.After(out.EndsAt) {
			out = &GrantDTO{Source: g.Source, Plan: g.TierName, StartsAt: g.StartsAt, EndsAt: g.EndsAt}
		}
	}
	if out != nil {
		if end, err := s.grantChainEnd(ctx, uid, eff, out.EndsAt); err == nil {
			out.EndsAt = end
		}
	}
	return out, nil
}

// grantChainEnd follows grants of tier that start when the previous one
// ends (a referral month added after a trial).
func (s *service) grantChainEnd(ctx context.Context, uid, tier int64, end time.Time) (time.Time, error) {
	for range 50 {
		var next int64
		err := s.st.Reader().QueryRowContext(ctx, `SELECT COALESCE(max(ends_at), 0) FROM tier_grants WHERE user_id = ? AND tier_id = ? AND revoked_at = 0
			AND starts_at <= ? AND ends_at > ?`, uid, tier, end.UnixMilli(), end.UnixMilli()).Scan(&next)
		if err != nil || next == 0 {
			return end, nil
		}
		end = time.UnixMilli(next).UTC()
	}
	return end, nil
}

// startTrial is POST /api/billing/trial: the signed-in account starts its
// trial now.
func (s *service) startTrial(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	if _, ok := s.a.Auth.Take("billing:trial:"+strconv.FormatInt(u.ID, 10), trialLimit); !ok {
		return &auth.RateLimitedError{RetryAfter: trialLimit.Window}
	}
	if !s.trialEnabled(ctx) {
		return errTrialRefused(TrialDisabled)
	}
	biz, err := s.st.TierByName(ctx, TrialPlan)
	if errors.Is(err, store.ErrNotFound) {
		return errTrialRefused(TrialUnavailable)
	} else if err != nil {
		return err
	}
	var reason string
	var ends time.Time
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		reason = ""
		// The instance key of the address hashes, made once.
		var k [32]byte
		_, _ = rand.Read(k[:])
		if _, err := tx.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT (key) DO NOTHING`,
			settingTrialKey, hex.EncodeToString(k[:]), tx.Now()); err != nil {
			return err
		}
		var kv string
		if err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, settingTrialKey).Scan(&kv); err != nil {
			return err
		}
		key, err := hex.DecodeString(kv)
		if err != nil || len(key) < 32 {
			return errors.New("billing: bad trial hash key")
		}
		fresh, err := tx.UserByID(ctx, u.ID)
		if err != nil {
			return err
		}
		if fresh.Status != store.UserActive {
			reason = TrialUsed
			return nil
		}
		h := addrHash(key, fresh.Email)
		now := s.now()
		if reason, err = s.trialReason(ctx, tx, fresh, now, h); err != nil || reason != TrialOK {
			return err
		}
		ends = now.Add(TrialDays * 24 * time.Hour)
		if _, err := tx.AddTierGrant(ctx, store.TierGrant{UserID: u.ID, TierID: biz.ID, Source: store.GrantTrial, StartsAt: now, EndsAt: ends}, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO tier_trials_used (addr_hash, used_at) VALUES (?, ?)`, h, now.UnixMilli()); err != nil {
			return err
		}
		tx.Emit(events.Event{Type: EventChanged, UserID: u.ID})
		return tx.Audit(ctx, store.AuditEntry{UserID: u.ID, Actor: "web", Action: "billing.trial", Target: fresh.Email,
			Detail: map[string]any{"tier": biz.Name, "endsAt": ends.UnixMilli()}})
	})
	if err != nil {
		if isUniqueErr(err) {
			return errTrialRefused(TrialUsed)
		}
		return err
	}
	if reason != TrialOK {
		return errTrialRefused(reason)
	}
	return s.answerState(ctx, w, u.ID)
}

func isUniqueErr(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "unique")
}

// processGrants keeps grant storage in step with the clock (a grant that
// starts or ends by time has no event) and sends the "ends soon" notice of
// trials and referral months trialRemindBefore their end. It runs whether
// or not billing is configured: grants outlive a switched-off billing.
func (s *service) processGrants(ctx context.Context) {
	now := s.now()
	if _, err := s.st.SyncGrantQuotas(ctx, now); err != nil && ctx.Err() == nil {
		s.log.Warn("billing: grant storage", "err", err)
	}
	// Reminders: one per grant chain, for the grant that ends last; only
	// while it applies (the base tier is the default tier).
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT g.id, g.user_id, g.source, g.ends_at FROM tier_grants g
		JOIN users u ON u.id = g.user_id JOIN tiers t ON t.id = u.tier_id
		WHERE g.revoked_at = 0 AND g.reminded_at = 0 AND g.source IN ('trial', 'referral') AND t.is_default = 1
		  AND g.ends_at > ? AND g.ends_at <= ? AND g.starts_at <= ?
		  AND NOT EXISTS (SELECT 1 FROM tier_grants n WHERE n.user_id = g.user_id AND n.tier_id = g.tier_id AND n.revoked_at = 0
		                  AND n.id <> g.id AND n.starts_at <= g.ends_at AND n.ends_at > g.ends_at)
		LIMIT 200`, now.UnixMilli(), now.Add(trialRemindBefore).UnixMilli(), now.UnixMilli())
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("billing: grant reminders", "err", err)
		}
		return
	}
	type due struct {
		id, uid int64
		source  string
		ends    int64
	}
	var list []due
	for rows.Next() {
		var d due
		if rows.Scan(&d.id, &d.uid, &d.source, &d.ends) == nil {
			list = append(list, d)
		}
	}
	rows.Close()
	for _, d := range list {
		err := s.st.Write(ctx, func(tx *store.Tx) error {
			res, err := tx.ExecContext(ctx, `UPDATE tier_grants SET reminded_at = ? WHERE id = ? AND reminded_at = 0`, max(now.UnixMilli(), 1), d.id)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return nil
			}
			_, err = notices.Add(ctx, tx, notices.Notice{UserID: d.uid, Kind: notices.KindPlanEnding, Ref: "grant:" + strconv.FormatInt(d.id, 10),
				Facts: notices.Facts{At: now, Deadline: time.UnixMilli(d.ends), Grant: d.source}})
			return err
		})
		if err != nil && ctx.Err() == nil {
			s.log.Warn("billing: grant reminder", "err", err)
		}
	}
}

// pruneTrials drops address hashes older than trialUsedKept.
func pruneTrials(ctx context.Context, tx *store.Tx, now time.Time) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM tier_trials_used WHERE used_at < ?`, now.Add(-trialUsedKept).UnixMilli())
	return err
}

// setTrialEnabled is the admin's switch.
func (s *service) setTrialEnabled(ctx context.Context, actor *store.User, on bool) error {
	v := "0"
	if on {
		v = "1"
	}
	return s.st.Write(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
			ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, SettingTrialEnabled, v, tx.Now()); err != nil {
			return err
		}
		return tx.Audit(ctx, store.AuditEntry{UserID: actor.ID, Actor: "web", Action: "billing.trial_setting", Detail: map[string]any{"enabled": on}})
	})
}

// adminTrial is PUT /api/admin/billing/trial {enabled}.
func (s *service) adminTrial(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Enabled *bool `json:"enabled"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if in.Enabled == nil {
		return httpapi.Invalid(map[string]string{"enabled": "Required."})
	}
	ctx := r.Context()
	if err := s.setTrialEnabled(ctx, httpapi.UserFrom(ctx), *in.Enabled); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]bool{"enabled": *in.Enabled})
	return nil
}
