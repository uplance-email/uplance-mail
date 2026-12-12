-- Founding customers (founding.go, docs/BILLING.md "Founding price"): the
-- first FoundingSlots (50) Business subscriptions pay the founding price
-- (uplance_business_founding_monthly|yearly) for as long as that
-- subscription stays on Business.
--
-- One row per slot ever taken. Every row that is not 'released' counts
-- against the limit, so "consumed + reserved <= 50" is one count in the same
-- write transaction that adds a row (store.Write serializes writers):
--   reserved  a founding checkout was started; reserved_until = the Checkout
--             Session's expiry. The worker settles it after that time by
--             asking Stripe (complete: held; expired: released), never by
--             the clock alone, so a slot is never handed out twice.
--   held      the checkout completed: the subscription exists but has not
--             been active yet (a delayed payment method)
--   consumed  the subscription became active: the slot is used for good
--   ended     the founding price ended (upgrade to Business Pro, the
--             subscription ended, another price): still counted, never
--             given back
--   released  the checkout expired or was abandoned, or the subscription
--             never became active: the slot is free again
CREATE TABLE billing_founding_slots (
    id              INTEGER PRIMARY KEY,
    user_id         INTEGER REFERENCES users (id) ON DELETE SET NULL,
    state           TEXT    NOT NULL CHECK (state IN ('reserved', 'held', 'consumed', 'ended', 'released')),
    checkout_token  TEXT    NOT NULL DEFAULT '',          -- billing_checkouts.token
    session_id      TEXT    NOT NULL DEFAULT '',          -- cs_…
    subscription_id TEXT    NOT NULL DEFAULT '',          -- sub_…
    interval        TEXT    NOT NULL DEFAULT '',
    reserved_until  INTEGER NOT NULL DEFAULT 0,           -- unix ms
    consumed_at     INTEGER NOT NULL DEFAULT 0,
    ended_at        INTEGER NOT NULL DEFAULT 0,
    reason          TEXT    NOT NULL DEFAULT '',          -- why it ended or was released
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);
CREATE INDEX billing_founding_slots_state ON billing_founding_slots (state, reserved_until);
CREATE INDEX billing_founding_slots_user ON billing_founding_slots (user_id);
CREATE INDEX billing_founding_slots_token ON billing_founding_slots (checkout_token);
CREATE UNIQUE INDEX billing_founding_slots_sub ON billing_founding_slots (subscription_id) WHERE subscription_id <> '';

-- Paid referral rewards (referral.go, docs/BILLING.md "Paid referrals"):
-- when an invited account pays its first invoice, the inviter and the
-- invited account each get one month of Business: a plan grant (a free
-- account, tier_grants source 'referral') or a credit on the Stripe
-- customer balance (a paying account). One row per side and referral, ever;
-- the invoice id keeps the webhook idempotent. A refund, credit note or lost
-- dispute of the invoice revokes both: the grant is revoked, a credit is
-- reversed by an opposite balance transaction (reversal_txn).
--   kind   grant | credit | none (nothing given: the yearly cap, a tier the
--          team set, the inviter no longer in the program)
--   state  pending (the Stripe call is still to be made or retried),
--          granted, revoked
CREATE TABLE billing_referral_rewards (
    id           INTEGER PRIMARY KEY,
    referral_id  INTEGER NOT NULL,                        -- referral_referrals.id
    role         TEXT    NOT NULL CHECK (role IN ('referrer', 'referred')),
    user_id      INTEGER REFERENCES users (id) ON DELETE SET NULL,
    invoice_id   TEXT    NOT NULL,                        -- in_… of the invited account's first paid invoice
    kind         TEXT    NOT NULL CHECK (kind IN ('grant', 'credit', 'none')),
    state        TEXT    NOT NULL CHECK (state IN ('pending', 'granted', 'revoked')),
    reason       TEXT    NOT NULL DEFAULT '',
    grant_id     INTEGER NOT NULL DEFAULT 0,              -- tier_grants.id
    customer_id  TEXT    NOT NULL DEFAULT '',
    amount       INTEGER NOT NULL DEFAULT 0,              -- credit in cents (positive)
    currency     TEXT    NOT NULL DEFAULT '',
    balance_txn  TEXT    NOT NULL DEFAULT '',             -- cbtxn_… of the credit
    reversal_txn TEXT    NOT NULL DEFAULT '',             -- cbtxn_… that took it back
    created_at   INTEGER NOT NULL,
    revoked_at   INTEGER NOT NULL DEFAULT 0,
    UNIQUE (referral_id, role)
);
CREATE INDEX billing_referral_rewards_invoice ON billing_referral_rewards (invoice_id);
CREATE INDEX billing_referral_rewards_user ON billing_referral_rewards (user_id, role, created_at);
CREATE INDEX billing_referral_rewards_pending ON billing_referral_rewards (state);
