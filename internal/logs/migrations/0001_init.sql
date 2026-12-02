-- Delivery log: one row per mail-flow event. Inbound SMTP transactions come
-- from smtpin (EventTransaction), outbound rows are mirrored from the
-- outbound queue tables by a background sync. Pruned after
-- logs.retention_days (default 30).
CREATE TABLE logs_delivery (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    at         INTEGER NOT NULL,
    direction  TEXT    NOT NULL CHECK (direction IN ('in', 'out')),
    event      TEXT    NOT NULL,                       -- 'smtp' (inbound transaction), 'queued', 'attempt'
    status     TEXT    NOT NULL,                       -- in: delivered|junk|forwarded|discarded|rejected|deferred; out: queued|delivered|local|deferred|failed
    kind       TEXT    NOT NULL DEFAULT '',            -- out: user|forward|system|dsn
    stage      TEXT    NOT NULL DEFAULT '',            -- in: connect|mail|rcpt|data|delivery
    check_name TEXT    NOT NULL DEFAULT '',
    code       INTEGER NOT NULL DEFAULT 0,
    enhanced   TEXT    NOT NULL DEFAULT '',
    reason     TEXT    NOT NULL DEFAULT '',
    session_id TEXT    NOT NULL DEFAULT '',
    remote_ip  TEXT    NOT NULL DEFAULT '',
    helo       TEXT    NOT NULL DEFAULT '',
    tls        TEXT    NOT NULL DEFAULT '',
    mail_from  TEXT    NOT NULL DEFAULT '',
    rcpts      TEXT    NOT NULL DEFAULT '[]',          -- JSON array
    msg_id     TEXT    NOT NULL DEFAULT '',
    size       INTEGER NOT NULL DEFAULT 0,
    remote_mta TEXT    NOT NULL DEFAULT '',
    queue_id   INTEGER NOT NULL DEFAULT 0,             -- outbound_messages.id
    attempt    INTEGER NOT NULL DEFAULT 0,
    user_id    INTEGER NOT NULL DEFAULT 0,             -- out: the sending user
    detail     TEXT    NOT NULL DEFAULT '{}'           -- JSON
);
CREATE INDEX logs_delivery_at ON logs_delivery (at);
CREATE INDEX logs_delivery_ip ON logs_delivery (remote_ip, id) WHERE remote_ip <> '';
CREATE INDEX logs_delivery_msgid ON logs_delivery (msg_id, id) WHERE msg_id <> '';
CREATE INDEX logs_delivery_session ON logs_delivery (session_id) WHERE session_id <> '';
CREATE INDEX logs_delivery_queue ON logs_delivery (queue_id) WHERE queue_id > 0;

-- Addresses of a delivery log row (envelope sender 'f', recipients 't'),
-- lowercased, for indexed address and domain search.
CREATE TABLE logs_delivery_addrs (
    entry_id INTEGER NOT NULL,
    role     TEXT    NOT NULL CHECK (role IN ('f', 't')),
    addr     TEXT    NOT NULL,
    domain   TEXT    NOT NULL,
    PRIMARY KEY (addr, entry_id, role)
) WITHOUT ROWID;
CREATE INDEX logs_delivery_addrs_domain ON logs_delivery_addrs (domain, entry_id);
CREATE INDEX logs_delivery_addrs_entry ON logs_delivery_addrs (entry_id);

-- Per-user activity: logins (aggregated per day, protocol, IP, client and
-- result when agg_key is set) and security-relevant audit_log entries.
CREATE TABLE logs_activity (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL,                       -- whose activity (no FK: pruned by age)
    actor_id   INTEGER NOT NULL DEFAULT 0,             -- who acted, when not the user (an administrator)
    at         INTEGER NOT NULL,                       -- first occurrence
    last_at    INTEGER NOT NULL,                       -- latest occurrence
    count      INTEGER NOT NULL DEFAULT 1,
    action     TEXT    NOT NULL,                       -- 'login', 'login_failed' or an audit action
    protocol   TEXT    NOT NULL DEFAULT '',            -- web|imap|smtp (audit: the actor)
    ip         TEXT    NOT NULL DEFAULT '',
    user_agent TEXT    NOT NULL DEFAULT '',
    target     TEXT    NOT NULL DEFAULT '',
    detail     TEXT    NOT NULL DEFAULT '{}',
    agg_key    TEXT
);
CREATE INDEX logs_activity_user ON logs_activity (user_id, last_at, id);
CREATE INDEX logs_activity_last ON logs_activity (last_at);
CREATE UNIQUE INDEX logs_activity_agg ON logs_activity (user_id, agg_key) WHERE agg_key IS NOT NULL;

-- Messages received and sent per user and UTC day ('YYYY-MM-DD').
CREATE TABLE logs_daily (
    user_id  INTEGER NOT NULL,
    day      TEXT    NOT NULL,
    received INTEGER NOT NULL DEFAULT 0,
    sent     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, day)
) WITHOUT ROWID;

-- Sync watermarks ('audit_id', 'outbound_msg_id', 'since').
CREATE TABLE logs_state (
    key   TEXT    PRIMARY KEY,
    value INTEGER NOT NULL
) WITHOUT ROWID;

-- Outbound recipients still being retried, with what the log already shows.
CREATE TABLE logs_outbound_track (
    rcpt_id  INTEGER PRIMARY KEY,
    attempts INTEGER NOT NULL
);
