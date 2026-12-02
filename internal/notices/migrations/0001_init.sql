-- Notices to account holders (internal/notices): statements of reasons
-- (DSA Art. 17) and the held-mail notice. One row per notice; the text is
-- rendered when the notice is made, in the account's language, and kept as
-- it was sent. It names no message content (no subject, no text) and no IP
-- address; links carry a "{base}" placeholder for the public URL.
CREATE TABLE notices_items (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    kind          TEXT    NOT NULL,
    ref           TEXT    NOT NULL DEFAULT '',  -- what it is about, e.g. "queue:123"
    lang          TEXT    NOT NULL DEFAULT 'de',
    title         TEXT    NOT NULL,
    body          TEXT    NOT NULL,
    created_at    INTEGER NOT NULL,
    read_at       INTEGER NOT NULL DEFAULT 0,
    -- The mailbox copy: to mail_to (a hide-my-email alias of the account,
    -- so the queue never pairs the alias with the account) or, when '',
    -- the account's own address; mail_recovery also to its confirmed
    -- recovery address (a suspended account cannot sign in to read it).
    mail_to       TEXT    NOT NULL DEFAULT '',
    mail_recovery INTEGER NOT NULL DEFAULT 0,
    mail_state    TEXT    NOT NULL DEFAULT 'pending' CHECK (mail_state IN ('pending', 'sent', 'failed')),
    mail_tries    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX notices_items_user ON notices_items (user_id, id);
CREATE INDEX notices_items_pending ON notices_items (id) WHERE mail_state = 'pending';
CREATE INDEX notices_items_created ON notices_items (created_at);
