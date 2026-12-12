package referral

import (
	"context"
	"database/sql"
	"errors"

	"uplancemail/internal/store"
)

// Paid referrals (docs/BILLING.md "Paid referrals"): when an invited account
// pays its first invoice, internal/billing gives the inviter and the invited
// account one month of Business each, on top of the storage bonus of this
// program. The program's rules decide who may have it (PaidReferral);
// billing adds the yearly cap per inviter (PaidRewardsPerYear) and the
// Stripe side.

// PaidRewardsPerYear is how many paid referral rewards an inviter gets in
// any 365 days; beyond it the invited account still gets its month.
const PaidRewardsPerYear = 12

// Why a side of a paid referral gets nothing (Paid.ReferrerReason).
const (
	PaidReferrerGone    = "referrer_gone"    // deleted, not active
	PaidReferrerBlocked = "referrer_blocked" // taken out of the program
	PaidReferrerMailbox = "referrer_mailbox" // a domain owner's mailbox
)

// Paid is what the program says about a paying invited account.
type Paid struct {
	ReferralID int64
	// Pending: the program has not confirmed the referral yet (it may still
	// refuse it). Paid rewards wait until it is qualified.
	Pending    bool
	ReferrerID int64 // 0 = no inviter left
	// ReferrerReason is why the inviter gets nothing ("" = they may).
	ReferrerReason string
}

// PaidReferral reports whether the account was invited through the program
// and the referral still stands (pending or qualified: not refused, e.g. a
// self-referral, and not revoked), with the program on. ok is false when no
// paid reward is due at all. A pending referral is reported with Pending:
// billing gives paid rewards only once the program qualified it.
func PaidReferral(ctx context.Context, st *store.Store, referredID int64) (Paid, bool, error) {
	if !LoadSettings(ctx, st).Enabled {
		return Paid{}, false, nil
	}
	var p Paid
	var referrer sql.NullInt64
	var status string
	err := st.Reader().QueryRowContext(ctx, `SELECT id, referrer_id, status FROM referral_referrals WHERE referred_id = ?`, referredID).
		Scan(&p.ReferralID, &referrer, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return Paid{}, false, nil
	} else if err != nil {
		return Paid{}, false, err
	}
	if status != StatusPending && status != StatusQualified {
		return Paid{}, false, nil
	}
	p.Pending = status == StatusPending
	if mb, err := isDomainMailbox(ctx, st, referredID); err != nil || mb {
		return Paid{}, false, err
	}
	if !referrer.Valid {
		p.ReferrerReason = PaidReferrerGone
		return p, true, nil
	}
	p.ReferrerID = referrer.Int64
	u, err := st.UserByID(ctx, p.ReferrerID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		p.ReferrerReason = PaidReferrerGone
	case err != nil:
		return Paid{}, false, err
	case u.Status != store.UserActive:
		p.ReferrerReason = PaidReferrerGone
	}
	if p.ReferrerReason == "" {
		if b, err := blocked(ctx, st, p.ReferrerID); err != nil {
			return Paid{}, false, err
		} else if b {
			p.ReferrerReason = PaidReferrerBlocked
		}
	}
	if p.ReferrerReason == "" {
		if mb, err := isDomainMailbox(ctx, st, p.ReferrerID); err != nil {
			return Paid{}, false, err
		} else if mb {
			p.ReferrerReason = PaidReferrerMailbox
		}
	}
	return p, true, nil
}
