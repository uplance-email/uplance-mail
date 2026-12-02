-- news feature tables. Owner: news (internal/news).
-- Announcements the team publishes to the Telegram group, Discord and the
-- homepage. Public text by design; no IP address, no reader data.

CREATE TABLE news_posts (
    id            INTEGER PRIMARY KEY,
    title         TEXT    NOT NULL DEFAULT '',
    body          TEXT    NOT NULL,
    link          TEXT    NOT NULL DEFAULT '',            -- https only
    pin           INTEGER NOT NULL DEFAULT 0,             -- pin in the Telegram group
    link_preview  INTEGER NOT NULL DEFAULT 1,             -- Telegram web page preview
    version       INTEGER NOT NULL DEFAULT 1,             -- +1 on every edit
    draft         INTEGER NOT NULL DEFAULT 0,             -- not published yet (release notes)
    author_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at    INTEGER NOT NULL,                       -- unix ms
    updated_at    INTEGER NOT NULL,
    deleted_at    INTEGER                                 -- NULL = live
);
CREATE INDEX news_posts_created ON news_posts (created_at);

-- One row per post and channel (telegram | discord | home).
CREATE TABLE news_deliveries (
    post_id     INTEGER NOT NULL REFERENCES news_posts(id) ON DELETE CASCADE,
    channel     TEXT    NOT NULL,
    status      TEXT    NOT NULL DEFAULT 'pending',       -- pending | sent | failed | deleted
    remote_id   TEXT    NOT NULL DEFAULT '',              -- Telegram message_id, Discord message id
    synced      INTEGER NOT NULL DEFAULT 0,               -- the post version the remote copy shows
    pinned      INTEGER NOT NULL DEFAULT 0,
    error_op    TEXT    NOT NULL DEFAULT '',              -- send | edit | delete (last failure)
    error_code  TEXT    NOT NULL DEFAULT '',              -- refused | unreachable | not_configured
    error       TEXT    NOT NULL DEFAULT '',              -- the remote's reason, secrets removed
    pin_error   TEXT    NOT NULL DEFAULT '',
    updated_at  INTEGER NOT NULL,
    PRIMARY KEY (post_id, channel)
);
