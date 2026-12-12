-- Time-limited plan grants (store/grants.go, docs/BILLING.md "Plan grants"):
-- a separate layer on top of the account's base tier (users.tier_id). The
-- effective tier is the grant's tier while a grant is active (not revoked,
-- starts_at <= now < ends_at) and the base tier is the default tier;
-- otherwise the base tier. A grant never applies over a paid plan or a tier
-- the team set, never changes users.tier_id and never raises sending
-- limits or send pools (those always come from the base tier).
--
--   source     trial (14-day Business trial), referral (one month for a paid
--              referral), admin (given by an administrator)
--   reference  what the grant is for: a referral reward id, an invoice id
CREATE TABLE tier_grants (
    id         INTEGER PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    tier_id    INTEGER NOT NULL REFERENCES tiers (id) ON DELETE CASCADE,
    source     TEXT    NOT NULL CHECK (source IN ('trial', 'referral', 'admin')),
    starts_at  INTEGER NOT NULL,                     -- unix ms
    ends_at    INTEGER NOT NULL,                     -- unix ms, > starts_at
    revoked_at INTEGER NOT NULL DEFAULT 0,           -- unix ms, 0 = not revoked
    reference  TEXT    NOT NULL DEFAULT '',
    reminded_at INTEGER NOT NULL DEFAULT 0,          -- the "ends soon" notice was sent (trial)
    created_at INTEGER NOT NULL,
    CHECK (ends_at > starts_at)
);
CREATE INDEX tier_grants_user ON tier_grants (user_id, ends_at);
CREATE INDEX tier_grants_ends ON tier_grants (ends_at);
-- One trial per account, ever (also after it was revoked or expired).
CREATE UNIQUE INDEX tier_grants_one_trial ON tier_grants (user_id) WHERE source = 'trial';

-- The storage a grant adds to users.quota_bytes on top of the base quota and
-- the bonus (quotabonus.go): the difference between the grant tier's quota
-- and the base tier's while the grant applies, 0 otherwise. Every writer
-- keeps quota_bytes = base + bonus + grant bytes (Tx.RefreshGrantQuota).
ALTER TABLE users ADD COLUMN quota_grant_bytes INTEGER NOT NULL DEFAULT 0;

-- Addresses that had a trial, as a keyed hash (HMAC-SHA-256 with a random
-- instance key, never the address itself), so deleting an account and making
-- it again under the same address does not give a second trial. Pruned after
-- three years.
CREATE TABLE tier_trials_used (
    addr_hash TEXT    PRIMARY KEY,
    used_at   INTEGER NOT NULL
) WITHOUT ROWID;
