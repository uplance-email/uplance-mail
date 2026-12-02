-- Proof of the accepted terms of use: which version (internal/legal/terms
-- Version) an account accepted and when. One row per account and version,
-- so a later re-acceptance of new terms adds a row and keeps the earlier
-- one. Nothing else is kept: no address, no user agent, no IP address.
CREATE TABLE user_terms (
    user_id     INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    version     TEXT    NOT NULL,
    accepted_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, version)
);
