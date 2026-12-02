-- Hide-my-email aliases (internal/aliases). The address itself is an
-- ordinary core `addresses` row (kind 'alias', user_id = owner), so delivery,
-- the rules stage, sealing and send-as work unchanged; this table adds what
-- only the alias list needs. Counters only: nothing about the mail itself.
CREATE TABLE aliases_aliases (
    address_id       INTEGER PRIMARY KEY REFERENCES addresses (id) ON DELETE CASCADE,
    user_id          INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    label            TEXT    NOT NULL DEFAULT '',      -- the user's note ("Amazon"); never shown to senders
    received         INTEGER NOT NULL DEFAULT 0,       -- messages delivered to the alias
    last_received_at INTEGER NOT NULL DEFAULT 0,       -- unix ms; 0 = never
    created_at       INTEGER NOT NULL
);
CREATE INDEX aliases_aliases_user ON aliases_aliases (user_id);

-- Every address ever handed out as an alias. It outlives the alias and the
-- account (no link to either), so a deleted alias is never issued again and
-- nobody can register it later: the trigger below refuses any new address row
-- for it, whoever creates it (signup, admin, CLI, domains).
CREATE TABLE aliases_issued (
    email TEXT PRIMARY KEY                             -- local@domain, lower case
) WITHOUT ROWID;

-- The message contains "UNIQUE constraint failed", so the store reports the
-- address as taken (store.ErrExists), the same as for a live address.
CREATE TRIGGER aliases_issued_guard BEFORE INSERT ON addresses
WHEN EXISTS (SELECT 1 FROM aliases_issued
    WHERE email = NEW.local_part || '@' || (SELECT name FROM domains WHERE id = NEW.domain_id))
BEGIN
    SELECT RAISE(ABORT, 'UNIQUE constraint failed: aliases_issued.email');
END;

-- Active aliases per tier (-1 = unlimited). Tiers without a row use the
-- instance setting aliases.max_active (default 50).
CREATE TABLE aliases_tier_limits (
    tier_id    INTEGER PRIMARY KEY REFERENCES tiers (id) ON DELETE CASCADE,
    max_active INTEGER NOT NULL
);
