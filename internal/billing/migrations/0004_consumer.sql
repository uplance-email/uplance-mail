-- Consumer contracts (docs/BILLING.md, "Consumers"): the consent to start
-- the service during the withdrawal period, the subscription's start (the
-- withdrawal period runs from the conclusion), and the declarations made
-- through the public withdrawal and cancellation forms.

-- § 356 Abs. 4/5, § 357a Abs. 2 BGB: the consumer asked expressly for the
-- service to start before the withdrawal period ends. Which text version,
-- and when; nothing about the person.
ALTER TABLE billing_checkouts ADD COLUMN consent_version TEXT NOT NULL DEFAULT '';
ALTER TABLE billing_checkouts ADD COLUMN consent_at INTEGER NOT NULL DEFAULT 0;
-- The subscription a checkout started (its consent belongs to it).
ALTER TABLE billing_checkouts ADD COLUMN subscription_id TEXT NOT NULL DEFAULT '';
ALTER TABLE billing_subscriptions ADD COLUMN started_at INTEGER NOT NULL DEFAULT 0;      -- unix ms: conclusion of the contract
ALTER TABLE billing_subscriptions ADD COLUMN period_start INTEGER NOT NULL DEFAULT 0;    -- unix ms: start of the current period
ALTER TABLE billing_subscriptions ADD COLUMN confirmed_at INTEGER NOT NULL DEFAULT 0;    -- contract confirmation delivered (§ 312f)

-- Declarations received through the public forms (§ 356a withdrawal
-- function, § 312k cancellation button): kept as evidence of what was
-- declared and when (3 years, the regular limitation period), then pruned.
-- text is the declaration as shown to the sender; user_id is the account
-- it named, if any (NULL also after the account is deleted).
CREATE TABLE billing_declarations (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    reference   TEXT    NOT NULL UNIQUE,
    kind        TEXT    NOT NULL CHECK (kind IN ('withdrawal', 'cancellation')),
    user_id     INTEGER REFERENCES users (id) ON DELETE SET NULL,
    received_at INTEGER NOT NULL,
    text        TEXT    NOT NULL,
    fields      TEXT    NOT NULL DEFAULT '{}',           -- the form's fields (JSON) for processing
    confirm_to  TEXT    NOT NULL DEFAULT '',             -- optional extra address for the confirmation
    lang        TEXT    NOT NULL DEFAULT 'de',
    state       TEXT    NOT NULL DEFAULT 'pending',      -- pending | done
    outcome     TEXT    NOT NULL DEFAULT ''              -- what happened (for the admins)
);
CREATE INDEX billing_declarations_pending ON billing_declarations (state, received_at);
