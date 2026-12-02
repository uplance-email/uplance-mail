-- Admin alerts: one row per distinct alert. A repeat of the same alert
-- (same dedupe_key) within the dedupe window bumps count/last_at instead of
-- creating a new row. Pruned after 90 days.
CREATE TABLE notify_alerts (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    kind       TEXT    NOT NULL,                       -- event type, e.g. 'outbound.held', 'notify.disk_low'
    severity   TEXT    NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
    title      TEXT    NOT NULL,
    body       TEXT    NOT NULL DEFAULT '',
    link       TEXT    NOT NULL DEFAULT '',            -- SPA path, e.g. '/admin/queue'
    dedupe_key TEXT    NOT NULL,
    count      INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    last_at    INTEGER NOT NULL,
    mail_state TEXT    NOT NULL DEFAULT 'none' CHECK (mail_state IN ('none', 'pending', 'sent'))
);
CREATE INDEX notify_alerts_key  ON notify_alerts (dedupe_key, last_at);
CREATE INDEX notify_alerts_mail ON notify_alerts (mail_state) WHERE mail_state = 'pending';

-- Per admin read marks.
CREATE TABLE notify_reads (
    user_id  INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    alert_id INTEGER NOT NULL REFERENCES notify_alerts (id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, alert_id)
) WITHOUT ROWID;
CREATE INDEX notify_reads_alert ON notify_reads (alert_id);

-- Alert mails actually sent (for the per-hour limit). Pruned after 2 days.
CREATE TABLE notify_mail_log (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    sent_at INTEGER NOT NULL,
    alerts  INTEGER NOT NULL,
    digest  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX notify_mail_log_sent ON notify_mail_log (sent_at);

-- Web Push subscriptions, one per browser/device.
CREATE TABLE notify_push_subs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    endpoint     TEXT    NOT NULL UNIQUE,
    p256dh       TEXT    NOT NULL,
    auth         TEXT    NOT NULL,
    label        TEXT    NOT NULL DEFAULT '',
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER NOT NULL DEFAULT 0,
    failures     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX notify_push_subs_user ON notify_push_subs (user_id);

-- Per user notification preferences (absent row = defaults).
CREATE TABLE notify_prefs (
    user_id INTEGER PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    privacy TEXT    NOT NULL DEFAULT 'full' CHECK (privacy IN ('full', 'private')),
    mail    INTEGER NOT NULL DEFAULT 1,                -- push on new INBOX mail
    alerts  INTEGER NOT NULL DEFAULT 1                 -- push admin alerts (admins only)
);
