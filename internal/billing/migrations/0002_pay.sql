-- Payments on our own payment origin (UPLANCEMAIL_PAY_HOST, internal/billing
-- pay.go) and subscription management in the mail app (manage.go).

-- A single-use link from the mail app to the payment origin. Only the
-- SHA-256 of the token is kept; it is bound to the account, its purpose and
-- (for a purchase) the plan's price, and lives 15 minutes.
CREATE TABLE billing_pay_tokens (
    token_hash TEXT    PRIMARY KEY,                      -- hex SHA-256 of the token
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    purpose    TEXT    NOT NULL CHECK (purpose IN ('checkout', 'payment_method')),
    plan       TEXT    NOT NULL DEFAULT '',
    interval   TEXT    NOT NULL DEFAULT '',
    lookup_key TEXT    NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at    INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE INDEX billing_pay_tokens_expires ON billing_pay_tokens (expires_at);

-- A Checkout Session is a purchase ('checkout') or a new payment method
-- ('payment_method', setup mode).
ALTER TABLE billing_checkouts ADD COLUMN purpose TEXT NOT NULL DEFAULT 'checkout';

-- What Stripe will do at the period end (a subscription schedule's next
-- phase: a downgrade or a shorter interval), and an upgrade that waits for
-- its payment (pending_update).
ALTER TABLE billing_subscriptions ADD COLUMN scheduled_plan TEXT NOT NULL DEFAULT '';
ALTER TABLE billing_subscriptions ADD COLUMN scheduled_interval TEXT NOT NULL DEFAULT '';
ALTER TABLE billing_subscriptions ADD COLUMN scheduled_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE billing_subscriptions ADD COLUMN schedule_id TEXT NOT NULL DEFAULT '';
ALTER TABLE billing_subscriptions ADD COLUMN pending_update INTEGER NOT NULL DEFAULT 0;
ALTER TABLE billing_subscriptions ADD COLUMN item_id TEXT NOT NULL DEFAULT '';
ALTER TABLE billing_subscriptions ADD COLUMN amount INTEGER NOT NULL DEFAULT 0;
ALTER TABLE billing_subscriptions ADD COLUMN currency TEXT NOT NULL DEFAULT '';
