-- Paid plans through Stripe (internal/billing, docs/BILLING.md). Only what
-- billing needs is kept: Stripe's ids, the subscription's state and our own
-- bookkeeping. No name, address, e-mail address or card data: Stripe
-- Checkout collects those itself and they stay at Stripe.

-- The Stripe customer of an account (one each way). managed = 1: the tier
-- follows the subscription; 0: a person set the tier by hand, billing leaves
-- it alone (docs/BILLING.md, "Precedence"). applied_tier_id is the tier
-- billing set last: a different tier on the account means someone changed
-- it by hand since.
CREATE TABLE billing_customers (
    user_id         INTEGER PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    customer_id     TEXT    NOT NULL UNIQUE,             -- cus_…
    managed         INTEGER NOT NULL DEFAULT 1,
    applied_tier_id INTEGER,                             -- NULL = billing never set one
    skipped_tier_id INTEGER,                             -- the tier last refused while unmanaged (audit once)
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

-- The customer's subscriptions as Stripe reported them last (re-read from
-- Stripe on every event, so the order of events does not matter).
CREATE TABLE billing_subscriptions (
    subscription_id      TEXT    PRIMARY KEY,            -- sub_…
    user_id              INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    status               TEXT    NOT NULL,               -- Stripe's status
    plan                 TEXT    NOT NULL DEFAULT '',    -- plan key (tier name); '' = a product we do not sell
    product_id           TEXT    NOT NULL DEFAULT '',
    price_id             TEXT    NOT NULL DEFAULT '',
    interval             TEXT    NOT NULL DEFAULT '',    -- month | year
    current_period_end   INTEGER NOT NULL DEFAULT 0,     -- unix ms
    cancel_at_period_end INTEGER NOT NULL DEFAULT 0,
    cancel_at            INTEGER NOT NULL DEFAULT 0,     -- unix ms, 0 = none
    updated_at           INTEGER NOT NULL
);
CREATE INDEX billing_subscriptions_user ON billing_subscriptions (user_id);

-- A Checkout the user started. token is the opaque client_reference_id
-- (never the user id); the webhook finds the account through it the first
-- time, later through the customer id. Pruned after 7 days.
CREATE TABLE billing_checkouts (
    token        TEXT    PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    plan         TEXT    NOT NULL,
    interval     TEXT    NOT NULL,
    session_id   TEXT    NOT NULL DEFAULT '',            -- cs_…
    created_at   INTEGER NOT NULL,
    completed_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX billing_checkouts_user ON billing_checkouts (user_id, created_at);

-- Webhook events already handled (idempotency). Stripe retries for up to
-- three days; rows are pruned after 30.
CREATE TABLE billing_events (
    event_id    TEXT    PRIMARY KEY,                     -- evt_…
    type        TEXT    NOT NULL,
    received_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX billing_events_received ON billing_events (received_at);

-- Disputes, refunds and early fraud warnings: recorded and shown to the
-- admins, never acted on automatically. user_id NULL = no account (any
-- more). Kept 2 years (bookkeeping), then pruned.
CREATE TABLE billing_risks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER REFERENCES users (id) ON DELETE SET NULL,
    kind        TEXT    NOT NULL CHECK (kind IN ('dispute', 'refund', 'fraud_warning')),
    object_id   TEXT    NOT NULL,                        -- du_…, ch_…, issfr_…
    subscription_id TEXT NOT NULL DEFAULT '',
    amount      INTEGER NOT NULL DEFAULT 0,              -- minor units
    currency    TEXT    NOT NULL DEFAULT '',
    reason      TEXT    NOT NULL DEFAULT '',             -- Stripe's code, e.g. "fraudulent"
    created_at  INTEGER NOT NULL,
    UNIQUE (kind, object_id)
);
CREATE INDEX billing_risks_user ON billing_risks (user_id, created_at);

-- Customers whose account was deleted (any path, by ON DELETE CASCADE):
-- the worker cancels their subscriptions at Stripe so nobody is charged for
-- an account that no longer exists, then drops the row.
CREATE TABLE billing_orphans (
    customer_id     TEXT    PRIMARY KEY,
    queued_at       INTEGER NOT NULL,
    next_attempt_at INTEGER NOT NULL DEFAULT 0,
    attempts        INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

CREATE TRIGGER billing_customers_ended AFTER DELETE ON billing_customers
BEGIN
    INSERT OR IGNORE INTO billing_orphans (customer_id, queued_at)
    VALUES (OLD.customer_id, CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER));
END;
