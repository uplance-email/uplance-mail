-- Greylisting triplets: key = "<ip net>|<envelope sender>|<recipient>".
-- passed = 1 once the sender retried after the delay; such entries let mail
-- through without delay until last_seen is older than the retention period.
CREATE TABLE inbound_greylist (
    key        TEXT    PRIMARY KEY,
    first_seen INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    passed     INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE INDEX inbound_greylist_last_seen ON inbound_greylist (last_seen);

-- Sender domains that delivered mail passing both SPF and DKIM: never
-- greylisted until expires_at.
CREATE TABLE inbound_greylist_whitelist (
    domain     TEXT    PRIMARY KEY,
    expires_at INTEGER NOT NULL
) WITHOUT ROWID;

-- Daily counters for the admin API (day = YYYY-MM-DD, UTC).
CREATE TABLE inbound_stats (
    day    TEXT    NOT NULL,
    metric TEXT    NOT NULL,
    n      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, metric)
) WITHOUT ROWID;
