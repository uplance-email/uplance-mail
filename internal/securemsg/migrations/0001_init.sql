-- Password-protected messages for recipients without a key (docs/E2EE.md,
-- stage C). The browser encrypts the message with a password (OpenPGP
-- SKESK, Argon2 S2K); the server keeps the ciphertext as a file under
-- <data>/securemsg/<file>.pgp until it expires, is revoked or burned.
--
-- access_hash = SHA-256 of an access key the browser derives from the
-- password (Argon2id with access_salt and access_kdf, then HKDF): the
-- server can count wrong attempts without ever seeing the password.
CREATE TABLE securemsg_messages (
    id          TEXT    PRIMARY KEY,          -- 128-bit random, hex
    user_id     INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    sender      TEXT    NOT NULL,             -- the From address
    sender_name TEXT    NOT NULL DEFAULT '',
    hint        TEXT    NOT NULL DEFAULT '',
    access_salt BLOB    NOT NULL,
    access_kdf  TEXT    NOT NULL,             -- JSON {"alg":"argon2id","t","m","p"}
    access_hash BLOB    NOT NULL,
    file        TEXT    NOT NULL,             -- file name under <data>/securemsg
    size        INTEGER NOT NULL,             -- ciphertext bytes
    created_at  INTEGER NOT NULL,             -- unix ms
    expires_at  INTEGER NOT NULL              -- unix ms
);
CREATE INDEX securemsg_messages_user ON securemsg_messages (user_id);
CREATE INDEX securemsg_messages_expiry ON securemsg_messages (expires_at);

-- One link per recipient: /s/<id>.
CREATE TABLE securemsg_links (
    id         TEXT    PRIMARY KEY,           -- 128-bit random, base64url
    message_id TEXT    NOT NULL REFERENCES securemsg_messages (id) ON DELETE CASCADE,
    recipient  TEXT    NOT NULL,
    failed     INTEGER NOT NULL DEFAULT 0,    -- wrong passwords so far
    burned     INTEGER NOT NULL DEFAULT 0,    -- too many wrong passwords: closed
    opened_at  INTEGER,                       -- unix ms, first correct password
    replied_at INTEGER                        -- unix ms, the one reply
) WITHOUT ROWID;
CREATE INDEX securemsg_links_message ON securemsg_links (message_id);
