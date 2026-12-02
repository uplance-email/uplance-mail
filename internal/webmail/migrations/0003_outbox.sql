-- Undo send: a message the user sent waits here for web.undoSendSeconds
-- before it is handed to the outbound queue; cancelling it puts it back in
-- Drafts. Rows live for seconds; the module processes leftovers on start
-- (due ones are sent, ones caught mid-submit return to Drafts).
--
-- blob_id holds one reference (store.Tx.RetainBlob) released in code when the
-- row goes. user_id has no foreign key on purpose: a cascade could not drop
-- that reference, so rows of removed users are cleaned up by the worker.
CREATE TABLE webmail_outbox (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL,
    blob_id     INTEGER NOT NULL REFERENCES blobs (id),
    send_at     INTEGER NOT NULL,                  -- unix ms
    state       TEXT    NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'sending')),
    mail_from   TEXT    NOT NULL,
    rcpts       TEXT    NOT NULL,                  -- JSON array of envelope recipients
    bcc_header  TEXT    NOT NULL DEFAULT '',       -- "Bcc: ..." for the user's own copies
    meta        TEXT    NOT NULL DEFAULT '{}',     -- JSON: answered/forwarded message, client IP, contacts
    created_at  INTEGER NOT NULL
);
CREATE INDEX webmail_outbox_due  ON webmail_outbox (state, send_at);
CREATE INDEX webmail_outbox_user ON webmail_outbox (user_id);
