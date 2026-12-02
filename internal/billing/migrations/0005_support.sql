-- Voluntary support (docs/BILLING.md, "Voluntary support"): a one-time
-- payment of a signed-in account without anything in return. Not a
-- donation in the tax sense: no receipt for one, no plan, no limits.

-- A pay link may now be for a support payment, with its amount (cents).
-- SQLite cannot change a CHECK constraint, so the table is made again
-- (its rows live 15 minutes; nothing refers to them).
CREATE TABLE billing_pay_tokens_new (
    token_hash TEXT    PRIMARY KEY,                      -- hex SHA-256 of the token
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    purpose    TEXT    NOT NULL CHECK (purpose IN ('checkout', 'payment_method', 'support')),
    plan       TEXT    NOT NULL DEFAULT '',
    interval   TEXT    NOT NULL DEFAULT '',
    lookup_key TEXT    NOT NULL DEFAULT '',
    amount     INTEGER NOT NULL DEFAULT 0,               -- support: cents (EUR)
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at    INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
INSERT INTO billing_pay_tokens_new (token_hash, user_id, purpose, plan, interval, lookup_key, created_at, expires_at, used_at)
    SELECT token_hash, user_id, purpose, plan, interval, lookup_key, created_at, expires_at, used_at FROM billing_pay_tokens;
DROP TABLE billing_pay_tokens;
ALTER TABLE billing_pay_tokens_new RENAME TO billing_pay_tokens;
CREATE INDEX billing_pay_tokens_expires ON billing_pay_tokens (expires_at);

-- Support payments received (checkout.session.completed or
-- async_payment_succeeded, paid), once per Checkout Session. The account
-- until it is deleted (then NULL), the amount and the date; pruned after
-- two years. payment_intent finds the row again for a refund or dispute.
CREATE TABLE billing_support (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id        INTEGER REFERENCES users (id) ON DELETE SET NULL,
    amount         INTEGER NOT NULL,                     -- minor units
    currency       TEXT    NOT NULL,
    session_id     TEXT    NOT NULL UNIQUE,              -- cs_…
    payment_intent TEXT    NOT NULL DEFAULT '',          -- pi_…
    created_at     INTEGER NOT NULL
);
CREATE INDEX billing_support_created ON billing_support (created_at);
CREATE INDEX billing_support_user ON billing_support (user_id);
CREATE INDEX billing_support_pi ON billing_support (payment_intent);
