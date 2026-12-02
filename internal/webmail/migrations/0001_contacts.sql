-- Addresses a user has written to, for recipient autocomplete. Senders of
-- received mail come from the messages table directly.
CREATE TABLE webmail_contacts (
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    email      TEXT    NOT NULL COLLATE NOCASE,
    name       TEXT    NOT NULL DEFAULT '',
    uses       INTEGER NOT NULL DEFAULT 0,
    last_used  INTEGER NOT NULL,              -- unix ms
    PRIMARY KEY (user_id, email)
) WITHOUT ROWID;
