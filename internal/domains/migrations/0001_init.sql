-- domains feature tables. Owner: domains (internal/domains).

-- Per-tier limit on mailboxes a user may create on their own domains (the
-- core tiers table has no such column). No row = the default from
-- UPLANCEMAIL_DOMAINS_MAX_MAILBOXES. -1 = unlimited.
CREATE TABLE domains_tier_limits (
    tier_id       INTEGER PRIMARY KEY REFERENCES tiers (id) ON DELETE CASCADE,
    max_mailboxes INTEGER NOT NULL DEFAULT -1
);
INSERT INTO domains_tier_limits (tier_id, max_mailboxes) SELECT id, 10 FROM tiers WHERE id = 1;

-- Last result of the DNS check of a domain (background re-check or "check now").
CREATE TABLE domains_checks (
    domain_id  INTEGER PRIMARY KEY REFERENCES domains (id) ON DELETE CASCADE,
    checked_at INTEGER NOT NULL,
    status     TEXT    NOT NULL,                       -- 'ok', 'warn', 'error', 'unknown'
    report     TEXT    NOT NULL DEFAULT '{}'           -- JSON DNSReport
);
