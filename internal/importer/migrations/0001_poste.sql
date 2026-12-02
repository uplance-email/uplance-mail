-- Bookkeeping of "uplancemail import poste" so that re-runs are idempotent.

-- Users created by the importer and the hash they were created with. A re-run
-- replaces the hash only while it is still this one (the user has not logged
-- in, which upgrades it, nor changed the password since).
CREATE TABLE importer_poste_users (
    user_id        INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    source_address TEXT    NOT NULL,
    password_hash  TEXT    NOT NULL,
    imported_at    INTEGER NOT NULL
);

-- One row per imported Maildir message: (user, source folder, Maildir unique
-- name). message_id is the id at import time (it changes when the message is
-- moved and may be gone); it is informational only.
CREATE TABLE importer_poste_messages (
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    folder      TEXT    NOT NULL,
    msg_key     TEXT    NOT NULL,
    message_id  INTEGER NOT NULL,
    imported_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, folder, msg_key)
) WITHOUT ROWID;
