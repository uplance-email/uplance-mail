-- Discord account linking (internal/discord). One Discord account per
-- Uplance account and the other way round. Only the Discord user id is kept:
-- no username, no token, no address (the username is fetched on demand).
CREATE TABLE discord_links (
    user_id         INTEGER PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    discord_user_id TEXT    NOT NULL UNIQUE,             -- snowflake, decimal
    linked_at       INTEGER NOT NULL                     -- unix ms
);

-- Discord accounts whose link ended (unlinked, account deleted, relinked to
-- another Discord account) and whose roles must still be taken back. The
-- worker empties it; a row lives only until Discord confirmed (or 7 days).
CREATE TABLE discord_unlinks (
    discord_user_id TEXT    PRIMARY KEY,
    queued_at       INTEGER NOT NULL
) WITHOUT ROWID;

-- Every way a link ends (the unlink route, account deletion through any path
-- by ON DELETE CASCADE, a relink) queues the role removal here.
CREATE TRIGGER discord_links_ended AFTER DELETE ON discord_links
BEGIN
    INSERT OR IGNORE INTO discord_unlinks (discord_user_id, queued_at)
    VALUES (OLD.discord_user_id, CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER));
END;

-- Accounts that are not people (support, DMARC report and role mailboxes
-- such as postmaster@): left out of the early adopter ranking. Sticky on
-- purpose (no foreign key): once left out, an account stays left out after
-- it is deleted, so the ranks of later accounts never move.
CREATE TABLE discord_excluded (
    user_id INTEGER PRIMARY KEY
);
