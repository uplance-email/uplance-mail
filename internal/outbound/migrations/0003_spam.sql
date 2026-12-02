-- Outbound spam block (spamscan.go): every user submission and forward is
-- scanned before remote delivery; suspicious mail is held for an admin,
-- spam and viruses are refused, repeat offenders lose the right to send.
--
--   outbound_messages.hold  ''     = deliverable
--                           'scan' = waiting for the background scan (forwards, SubmitTx)
--                           'held' = waiting for an admin (approve / reject)
ALTER TABLE outbound_messages ADD COLUMN hold TEXT NOT NULL DEFAULT '';
CREATE INDEX outbound_messages_hold ON outbound_messages (hold) WHERE hold <> '';

-- One row per scan that did not simply allow the message (held or
-- rejected), with the score breakdown. message_id is 0 for submissions that
-- were refused before they were queued.
CREATE TABLE outbound_spam (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id  INTEGER NOT NULL DEFAULT 0,          -- no FK: refused submissions have no queue row
    user_id     INTEGER NOT NULL DEFAULT 0,
    kind        TEXT    NOT NULL,                    -- submission kind: user / forward
    source      TEXT    NOT NULL DEFAULT '',
    verdict     TEXT    NOT NULL CHECK (verdict IN ('hold', 'reject')),
    score       REAL    NOT NULL DEFAULT 0,
    reasons     TEXT    NOT NULL DEFAULT '[]',       -- JSON [{points, reason}]
    virus       TEXT    NOT NULL DEFAULT '',
    mail_from   TEXT    NOT NULL DEFAULT '',
    subject     TEXT    NOT NULL DEFAULT '',
    rcpts       INTEGER NOT NULL DEFAULT 0,
    created_at  INTEGER NOT NULL,
    decision    TEXT    NOT NULL DEFAULT '' CHECK (decision IN ('', 'approved', 'rejected')),
    decided_by  INTEGER NOT NULL DEFAULT 0,
    decided_at  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX outbound_spam_user ON outbound_spam (user_id, created_at);
CREATE INDEX outbound_spam_message ON outbound_spam (message_id) WHERE message_id > 0;

-- Body fingerprints of recent user submissions (campaign detection), kept 48 h.
CREATE TABLE outbound_spam_hashes (
    hash       TEXT    NOT NULL,
    user_id    INTEGER NOT NULL,
    rcpts      INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX outbound_spam_hashes_hash ON outbound_spam_hashes (hash, created_at);
CREATE INDEX outbound_spam_hashes_at ON outbound_spam_hashes (created_at);

-- Users whose sending was suspended after repeated blocks (login still works).
CREATE TABLE outbound_spam_suspensions (
    user_id      INTEGER PRIMARY KEY,
    reason       TEXT    NOT NULL,
    blocks       INTEGER NOT NULL DEFAULT 0,
    suspended_at INTEGER NOT NULL,
    cleared_at   INTEGER NOT NULL DEFAULT 0,
    cleared_by   INTEGER NOT NULL DEFAULT 0
);
