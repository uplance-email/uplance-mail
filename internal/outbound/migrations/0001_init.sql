-- Outbound queue. One row per accepted submission, one row per envelope
-- recipient. Rows are kept after delivery for the admin view, per-user
-- failure lists and statistics, and pruned after a retention period.

CREATE TABLE outbound_messages (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    kind          TEXT    NOT NULL CHECK (kind IN ('user', 'forward', 'system')),
    user_id       INTEGER NOT NULL DEFAULT 0,          -- no FK: queue history outlives users
    mail_from     TEXT    NOT NULL,                    -- envelope sender as transmitted; '' = null sender
    header_from   TEXT    NOT NULL DEFAULT '',
    subject       TEXT    NOT NULL DEFAULT '',
    msg_id        TEXT    NOT NULL DEFAULT '',         -- RFC 5322 Message-ID (original or added), no brackets
    add_headers   TEXT    NOT NULL DEFAULT '',         -- header fields prepended at send time (Date, Message-ID)
    blob_id       INTEGER REFERENCES blobs (id),       -- retained while recipients are pending; NULL afterwards
    size          INTEGER NOT NULL,
    source        TEXT    NOT NULL DEFAULT '',
    client_ip     TEXT    NOT NULL DEFAULT '',
    forwarded_for TEXT    NOT NULL DEFAULT '',
    pending       INTEGER NOT NULL,                    -- recipients not yet delivered or failed
    created_at    INTEGER NOT NULL,
    done_at       INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX outbound_messages_user ON outbound_messages (user_id, id);
CREATE INDEX outbound_messages_done ON outbound_messages (done_at) WHERE pending = 0;

CREATE TABLE outbound_rcpts (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id       INTEGER NOT NULL REFERENCES outbound_messages (id) ON DELETE CASCADE,
    rcpt             TEXT    NOT NULL,
    domain           TEXT    NOT NULL,
    status           TEXT    NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'delivered', 'failed')),
    attempts         INTEGER NOT NULL DEFAULT 0,
    next_attempt_at  INTEGER NOT NULL,                 -- also used as a lease while an attempt runs
    last_attempt_at  INTEGER NOT NULL DEFAULT 0,
    last_code        INTEGER NOT NULL DEFAULT 0,       -- SMTP reply code of the last attempt
    last_status      TEXT    NOT NULL DEFAULT '',      -- enhanced status, e.g. '4.4.1'
    last_error       TEXT    NOT NULL DEFAULT '',
    remote_mta       TEXT    NOT NULL DEFAULT '',
    delay_notified   INTEGER NOT NULL DEFAULT 0,       -- a "delayed" DSN was sent
    done_at          INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX outbound_rcpts_due ON outbound_rcpts (next_attempt_at) WHERE status = 'queued';
CREATE INDEX outbound_rcpts_message ON outbound_rcpts (message_id);
CREATE INDEX outbound_rcpts_domain ON outbound_rcpts (domain);

-- Per-day counters (UTC day 'YYYY-MM-DD'): submitted, delivered, local, failed, deferred, dsn.
CREATE TABLE outbound_daily (
    day    TEXT    NOT NULL,
    metric TEXT    NOT NULL,
    n      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, metric)
);

-- Users flagged by the abuse heuristics (high bounce rate).
CREATE TABLE outbound_flags (
    user_id    INTEGER PRIMARY KEY,
    reason     TEXT    NOT NULL,
    bounces    INTEGER NOT NULL DEFAULT 0,
    sent       INTEGER NOT NULL DEFAULT 0,
    flagged_at INTEGER NOT NULL,
    cleared_at INTEGER NOT NULL DEFAULT 0
);

-- MTA-STS policy cache (RFC 8461).
CREATE TABLE outbound_mtasts (
    domain     TEXT    PRIMARY KEY,
    policy_id  TEXT    NOT NULL,
    mode       TEXT    NOT NULL,
    mx         TEXT    NOT NULL,                       -- newline-separated patterns
    max_age    INTEGER NOT NULL,                       -- seconds
    fetched_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
