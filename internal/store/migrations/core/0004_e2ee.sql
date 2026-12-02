-- Zero-access storage (docs/E2EE.md, stage A).
--
-- user_keys: one OpenPGP key per account generation. sealed_private is the
--   binary secret key under AES-256-GCM with the generation's account key
--   (AK); the AK itself is only stored wrapped, in key_slots.
-- key_slots: one wrapped copy of a generation's AK per secret that may open
--   it (account password, each app password, the recovery key).
-- blobs.sealed: the blob is an OpenPGP message to its owner's key.
-- messages.enc_meta: the sealed subject + preview of a sealed message (the
--   plaintext columns are then empty).
-- sessions.unlock: the session's AKs under a key derived from the cookie
--   token (the table only has its hash).
-- users.mail_apps: 0 = IMAP/SMTP/DAV logins refused (full zero-access).
-- users.recovery_confirmed_at: when the user said "I saved my recovery key".

CREATE TABLE user_keys (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id        INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    generation     INTEGER NOT NULL,
    fingerprint    TEXT    NOT NULL,                   -- uppercase hex v4 fingerprint
    public_key     BLOB    NOT NULL,                   -- binary transferable public key
    sealed_private BLOB    NOT NULL,
    active         INTEGER NOT NULL DEFAULT 1,         -- 1 = new mail is sealed to this key
    created_at     INTEGER NOT NULL,
    UNIQUE (user_id, fingerprint)
);
CREATE INDEX user_keys_user ON user_keys (user_id, generation);
CREATE UNIQUE INDEX user_keys_active ON user_keys (user_id) WHERE active = 1;

CREATE TABLE key_slots (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    generation INTEGER NOT NULL,
    kind       TEXT    NOT NULL CHECK (kind IN ('password', 'app', 'recovery')),
    ref        TEXT    NOT NULL DEFAULT '',            -- app_passwords.id for kind 'app'
    salt       BLOB    NOT NULL,
    kdf        TEXT    NOT NULL,                       -- JSON, see crypt.KDF
    wrapped    BLOB    NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE (user_id, generation, kind, ref)
);

-- Deleting an app password deletes its slot.
CREATE TRIGGER app_passwords_ad_slot AFTER DELETE ON app_passwords
BEGIN
    DELETE FROM key_slots WHERE user_id = OLD.user_id AND kind = 'app' AND ref = CAST(OLD.id AS TEXT);
END;

ALTER TABLE blobs ADD COLUMN sealed INTEGER NOT NULL DEFAULT 0;
ALTER TABLE messages ADD COLUMN enc_meta BLOB;
ALTER TABLE sessions ADD COLUMN unlock BLOB;
ALTER TABLE users ADD COLUMN mail_apps INTEGER NOT NULL DEFAULT 1;
ALTER TABLE users ADD COLUMN recovery_confirmed_at INTEGER NOT NULL DEFAULT 0;

-- Sealing existing mail swaps a message's blob for its sealed copy; UID,
-- flags and size (the plaintext RFC822.SIZE) stay. Any other blob change is
-- still refused.
DROP TRIGGER messages_immutable;
CREATE TRIGGER messages_immutable BEFORE UPDATE OF user_id, mailbox_id, uid, size ON messages
WHEN OLD.user_id <> NEW.user_id OR OLD.mailbox_id <> NEW.mailbox_id OR OLD.uid <> NEW.uid OR OLD.size <> NEW.size
BEGIN
    SELECT RAISE(ABORT, 'messages: user_id, mailbox_id, uid and size are immutable (move = copy + expunge)');
END;

CREATE TRIGGER messages_seal_only BEFORE UPDATE OF blob_id ON messages
WHEN OLD.blob_id <> NEW.blob_id AND COALESCE((SELECT sealed FROM blobs WHERE id = NEW.blob_id), 0) <> 1
BEGIN
    SELECT RAISE(ABORT, 'messages: blob_id may only change to a sealed blob');
END;

CREATE TRIGGER messages_au_blob AFTER UPDATE OF blob_id ON messages
WHEN OLD.blob_id <> NEW.blob_id
BEGIN
    UPDATE blobs SET refcount = refcount - 1 WHERE id = OLD.blob_id;
    UPDATE blobs SET refcount = refcount + 1 WHERE id = NEW.blob_id;
END;

-- Messages of a user whose blob is not sealed yet (the sealing job's queue).
CREATE INDEX blobs_plain ON blobs (id) WHERE sealed = 0;
