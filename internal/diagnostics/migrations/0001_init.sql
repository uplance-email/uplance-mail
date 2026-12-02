-- Diagnostics: cached reports, blocklist runs and the listing history.

-- Last report per subject: kind 'server' (subject = hostname) or 'domain'
-- (subject = domain name, lowercase ASCII).
CREATE TABLE diagnostics_reports (
    kind       TEXT    NOT NULL CHECK (kind IN ('server', 'domain')),
    subject    TEXT    NOT NULL,
    status     TEXT    NOT NULL,
    report     TEXT    NOT NULL,              -- Report JSON
    checked_at INTEGER NOT NULL,
    PRIMARY KEY (kind, subject)
);

-- One row per blocklist check (hourly + on demand), pruned after 90 days.
CREATE TABLE diagnostics_dnsbl_runs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    checked_at  INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    listed      INTEGER NOT NULL DEFAULT 0,
    unknown     INTEGER NOT NULL DEFAULT 0,
    clean       INTEGER NOT NULL DEFAULT 0,
    result      TEXT    NOT NULL              -- BlocklistRun JSON
);
CREATE INDEX diagnostics_dnsbl_runs_at ON diagnostics_dnsbl_runs (checked_at);

-- Listing episodes: a (target, zone) pair from first to last sighting;
-- cleared_at is set when a later run finds it clean (0 = still listed).
CREATE TABLE diagnostics_dnsbl_listings (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    target     TEXT    NOT NULL,
    kind       TEXT    NOT NULL,
    zone       TEXT    NOT NULL,
    reason     TEXT    NOT NULL DEFAULT '',
    first_seen INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    cleared_at INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX diagnostics_dnsbl_listings_active ON diagnostics_dnsbl_listings (target, zone) WHERE cleared_at = 0;
