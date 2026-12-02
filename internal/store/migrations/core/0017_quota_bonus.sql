-- Bonus storage on top of the base quota (store/quotabonus.go), e.g. the
-- referral program's reward (internal/referral). quota_bytes stays the
-- effective quota every check reads; this column is the part of it that is
-- a bonus, so the base quota is quota_bytes - quota_bonus_bytes. Every
-- writer keeps quota_bytes = base + bonus: a tier change (Tx.SetUserTier
-- with applyQuota) sets the base to the tier's quota, an administrator's
-- typed quota (UserUpdate.QuotaBaseBytes) sets the base by hand, and the
-- bonus survives both. 0 = no bonus.
ALTER TABLE users ADD COLUMN quota_bonus_bytes INTEGER NOT NULL DEFAULT 0;
