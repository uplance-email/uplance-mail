-- Referral program (internal/referral): "invite friends".
--
-- Each account may have one invite code (made on request, replaced when the
-- user makes a new one: the old code is gone and silently ignored).
CREATE TABLE referral_codes (
    user_id    INTEGER PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    code       TEXT    NOT NULL UNIQUE,                 -- 8 characters, unambiguous alphabet, upper case
    created_at INTEGER NOT NULL                         -- unix ms
);

-- One row per account that signed up with a code: who invited it and how the
-- referral stands. Both ends are SET NULL when an account is deleted, so the
-- referrer's earned bonus (and the cap) still adds up; a row with neither end
-- left is pruned by the worker, and so are refused and revoked rows after a
-- while. Nothing about the person or the device is stored.
--   pending    waits for the qualification (worker)
--   qualified  both bonuses were granted (referrer_bonus may be 0: cap reached)
--   refused    never qualified (reason: self, rate, expired, deleted, …)
--   revoked    bonuses taken back (reason: suspended, admin)
CREATE TABLE referral_referrals (
    id             INTEGER PRIMARY KEY,
    referred_id    INTEGER UNIQUE REFERENCES users (id) ON DELETE SET NULL,
    referrer_id    INTEGER REFERENCES users (id) ON DELETE SET NULL,
    status         TEXT    NOT NULL CHECK (status IN ('pending', 'qualified', 'refused', 'revoked')),
    reason         TEXT    NOT NULL DEFAULT '',
    referrer_bonus INTEGER NOT NULL DEFAULT 0,          -- bytes granted to the referrer (still in effect while qualified)
    referred_bonus INTEGER NOT NULL DEFAULT 0,          -- bytes granted to the new account
    created_at     INTEGER NOT NULL,
    decided_at     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX referral_referrals_referrer ON referral_referrals (referrer_id, status);
CREATE INDEX referral_referrals_status ON referral_referrals (status);

-- Accounts an administrator took out of the program as referrers: no code,
-- no new referrals, their referrer bonuses were taken back.
CREATE TABLE referral_blocked (
    user_id    INTEGER PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    blocked_at INTEGER NOT NULL
);
