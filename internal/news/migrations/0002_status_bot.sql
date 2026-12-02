-- Status page incidents and maintenance, and the Telegram bot's subscribers.

-- A maintenance window or an incident ("Störung"), opened by an admin or by
-- the automatic checks (auto_check names the check; at most one open each).
CREATE TABLE news_incidents (
    id           INTEGER PRIMARY KEY,
    kind         TEXT    NOT NULL,                      -- incident | maintenance
    title        TEXT    NOT NULL,
    services     TEXT    NOT NULL DEFAULT '[]',         -- JSON array of service ids
    severity     TEXT    NOT NULL DEFAULT 'degraded',   -- degraded | outage (incidents)
    starts_at    INTEGER NOT NULL,                      -- unix ms; maintenance: the window
    ends_at      INTEGER,
    resolved_at  INTEGER,                               -- NULL = open
    auto_check   TEXT    NOT NULL DEFAULT '',
    created_at   INTEGER NOT NULL
);
CREATE INDEX news_incidents_open ON news_incidents (resolved_at);
CREATE UNIQUE INDEX news_incidents_auto ON news_incidents (auto_check) WHERE auto_check != '' AND resolved_at IS NULL;

-- The public timeline of an incident: its first text, updates, "behoben".
CREATE TABLE news_incident_updates (
    id           INTEGER PRIMARY KEY,
    incident_id  INTEGER NOT NULL REFERENCES news_incidents(id) ON DELETE CASCADE,
    state        TEXT    NOT NULL,                      -- investigating | update | resolved | scheduled
    text         TEXT    NOT NULL,
    post_id      INTEGER REFERENCES news_posts(id) ON DELETE SET NULL, -- the news post that announced it
    created_at   INTEGER NOT NULL
);
CREATE INDEX news_incident_updates_incident ON news_incident_updates (incident_id, id);

-- Private chats that asked the bot for news and status by /subscribe.
-- Only the chat id and the language: no name, no message, nothing else.
CREATE TABLE news_tg_subscribers (
    chat_id     INTEGER PRIMARY KEY,
    lang        TEXT    NOT NULL,                       -- de | en
    created_at  INTEGER NOT NULL
);
