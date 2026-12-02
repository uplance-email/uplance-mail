-- Sending pools, IP warm-up and one-click unsubscribe (pools.go,
-- unsubscribe.go, docs/BULK.md).
--
--   outbound_messages.pool   '' = the main address; else the sending pool
--                            chosen at submission (the paying account's pool
--                            and a sender domain of the customer's own)
--   outbound_messages.unsub  1 = the message had no List-Unsubscribe: each
--                            remote copy gets a personal one-click link
--                            (RFC 8058), so it goes one recipient per
--                            transaction
--   outbound_rcpts.wait_ms   time spent held back by the warm-up cap; it
--                            extends the give-up deadline and the "delayed"
--                            notice, so waiting for the cap never bounces
ALTER TABLE outbound_messages ADD COLUMN pool TEXT NOT NULL DEFAULT '';
ALTER TABLE outbound_messages ADD COLUMN unsub INTEGER NOT NULL DEFAULT 0;
ALTER TABLE outbound_rcpts ADD COLUMN wait_ms INTEGER NOT NULL DEFAULT 0;
CREATE INDEX outbound_messages_pool ON outbound_messages (pool) WHERE pool <> '';

-- The active address of each pool, by its EHLO host name (the addresses
-- themselves are configuration, never stored). No row = the first one.
CREATE TABLE outbound_pool_active (
    pool       TEXT    PRIMARY KEY,
    host       TEXT    NOT NULL,
    changed_at INTEGER NOT NULL,
    changed_by INTEGER NOT NULL DEFAULT 0
);

-- Recipients sent from each pool address per UTC day (counts only: no
-- addresses, no message ids). The number of earlier days with sends is the
-- address's warm-up day.
CREATE TABLE outbound_pool_daily (
    host TEXT    NOT NULL,
    day  TEXT    NOT NULL,                             -- YYYY-MM-DD (UTC)
    sent INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (host, day)
);

-- Per paying account: recipients that unsubscribed (one-click link) or
-- bounced permanently from its pool mail. rcpt_hash = HMAC-SHA256 of the
-- lowercased address under the server's unsubscribe key, first 16 bytes:
-- never the address itself.
CREATE TABLE outbound_suppressions (
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    rcpt_hash  BLOB    NOT NULL,
    source     TEXT    NOT NULL CHECK (source IN ('unsubscribe', 'bounce')),
    created_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, rcpt_hash)
) WITHOUT ROWID;
