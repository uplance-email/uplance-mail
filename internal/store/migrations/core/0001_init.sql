-- Uplance Mail core schema. Owner: core (internal/store).
-- All timestamps are unix milliseconds (INTEGER). Booleans are 0/1.
-- This file is the locked baseline: never edit it again, add 0002_*.sql.
-- Feature packages own their tables in their own migration set (see migrate.go).

-- ---------------------------------------------------------------- accounts

-- Service plans: default quota and sending limits. The seeded row 1 ('free')
-- is the default tier. Count limits: -1 = unlimited, 0 = none allowed.
CREATE TABLE tiers (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT    NOT NULL UNIQUE,             -- lowercase: 'free', 'plus', ...
    is_default    INTEGER NOT NULL DEFAULT 0,          -- tier given to new signups (at most one row)
    quota_bytes   INTEGER NOT NULL DEFAULT 0,          -- default mailbox quota for users of the tier; 0 = unlimited
    send_per_hour INTEGER NOT NULL DEFAULT -1,         -- recipients per rolling hour
    send_per_day  INTEGER NOT NULL DEFAULT -1,         -- recipients per rolling 24 h
    max_rcpts     INTEGER NOT NULL DEFAULT -1,         -- recipients per message
    max_domains   INTEGER NOT NULL DEFAULT -1,         -- own domains a user may add
    max_aliases   INTEGER NOT NULL DEFAULT -1,         -- aliases a user may create on platform domains
    created_at    INTEGER NOT NULL
);
CREATE UNIQUE INDEX tiers_default ON tiers (is_default) WHERE is_default = 1;
INSERT INTO tiers (id, name, is_default, quota_bytes, send_per_hour, send_per_day, max_rcpts, max_domains, max_aliases, created_at)
VALUES (1, 'free', 1, 5368709120, 100, 500, 50, 3, 20, 0);

CREATE TABLE users (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    email          TEXT    NOT NULL UNIQUE,            -- canonical lowercase login = primary address
    display_name   TEXT    NOT NULL DEFAULT '',
    password_hash  TEXT    NOT NULL,                   -- argon2id PHC; imported $6$/bcrypt upgraded on login
    is_admin       INTEGER NOT NULL DEFAULT 0,
    status         TEXT    NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    quota_bytes    INTEGER NOT NULL DEFAULT 0,         -- 0 = unlimited
    used_bytes     INTEGER NOT NULL DEFAULT 0,         -- maintained by triggers on messages
    recovery_email TEXT    NOT NULL DEFAULT '',
    tier_id        INTEGER NOT NULL DEFAULT 1 REFERENCES tiers (id),
    send_per_hour  INTEGER,                            -- per-user override of the tier limit; NULL = use the tier's
    send_per_day   INTEGER,                            -- (same semantics: -1 = unlimited, 0 = sending blocked)
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL,
    last_login_at  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX users_tier ON users (tier_id);

CREATE TABLE domains (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    name             TEXT    NOT NULL UNIQUE,          -- lowercase ASCII (punycode for IDN)
    kind             TEXT    NOT NULL CHECK (kind IN ('platform', 'user')),
    owner_user_id    INTEGER REFERENCES users (id) ON DELETE CASCADE,  -- NULL for platform domains
    signup_open      INTEGER NOT NULL DEFAULT 0,       -- platform domain offered on the signup page
    verify_token     TEXT    NOT NULL,                 -- value of the DNS TXT ownership proof
    verified_at      INTEGER NOT NULL DEFAULT 0,       -- 0 = unverified: no mail is accepted for it
    dkim_selector    TEXT    NOT NULL DEFAULT '',
    dkim_private_key TEXT    NOT NULL DEFAULT '',      -- PEM (PKCS#8)
    created_at       INTEGER NOT NULL
);
CREATE INDEX domains_owner ON domains (owner_user_id);

-- One row per deliverable address. kind:
--   mailbox  = a user's own address (may also be used to log in)
--   alias    = extra address; delivers to user_id and/or address_forwards
--   catchall = local_part '*'; matches anything not matched exactly
-- user_id NULL means forward-only.
CREATE TABLE addresses (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    domain_id  INTEGER NOT NULL REFERENCES domains (id) ON DELETE CASCADE,
    local_part TEXT    NOT NULL,                       -- lowercase
    kind       TEXT    NOT NULL CHECK (kind IN ('mailbox', 'alias', 'catchall')),
    user_id    INTEGER REFERENCES users (id) ON DELETE CASCADE,
    enabled    INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    UNIQUE (domain_id, local_part)
);
CREATE INDEX addresses_user ON addresses (user_id);

CREATE TABLE address_forwards (
    address_id INTEGER NOT NULL REFERENCES addresses (id) ON DELETE CASCADE,
    target     TEXT    NOT NULL,                       -- full lowercase address, local or external
    PRIMARY KEY (address_id, target)
) WITHOUT ROWID;

-- Per-client credentials for IMAP/SMTP. secret_hash = hex(sha256(secret));
-- secrets are server-generated with >=100 bits of entropy, so a fast hash is fine.
CREATE TABLE app_passwords (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name         TEXT    NOT NULL,
    secret_hash  TEXT    NOT NULL UNIQUE,
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER NOT NULL DEFAULT 0,
    last_used_ip TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX app_passwords_user ON app_passwords (user_id);

-- Web sessions. id = hex(sha256(cookie token)); the token itself is never stored.
CREATE TABLE sessions (
    id           TEXT    PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    csrf_token   TEXT    NOT NULL,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    ip           TEXT    NOT NULL DEFAULT '',
    user_agent   TEXT    NOT NULL DEFAULT ''
) WITHOUT ROWID;
CREATE INDEX sessions_user ON sessions (user_id);
CREATE INDEX sessions_expires ON sessions (expires_at);

-- ---------------------------------------------------------------- mail store

-- Raw message bytes live on disk at blobs/ab/cd/<hash>. refcount is the number
-- of rows (messages, queue entries, ...) pointing at the blob; it is maintained
-- by triggers for messages. Rows reaching 0 are swept by the store at commit.
CREATE TABLE blobs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,      -- also the rowid of message_fts
    hash       TEXT    NOT NULL UNIQUE,                -- sha256 hex
    size       INTEGER NOT NULL,
    refcount   INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);
CREATE INDEX blobs_unreferenced ON blobs (id) WHERE refcount <= 0;

CREATE TABLE mailboxes (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id        INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name           TEXT    NOT NULL,                   -- full path, '/' hierarchy delimiter; "INBOX" is canonical
    special_use    TEXT    NOT NULL DEFAULT ''
                   CHECK (special_use IN ('', 'inbox', 'sent', 'drafts', 'junk', 'trash', 'archive')),
    uidvalidity    INTEGER NOT NULL,                   -- globally increasing, never reused
    uidnext        INTEGER NOT NULL DEFAULT 1,
    highest_modseq INTEGER NOT NULL DEFAULT 1,
    subscribed     INTEGER NOT NULL DEFAULT 1,
    total          INTEGER NOT NULL DEFAULT 0,         -- maintained by triggers
    unseen         INTEGER NOT NULL DEFAULT 0,         -- maintained by triggers
    created_at     INTEGER NOT NULL,
    UNIQUE (user_id, name)
);
CREATE UNIQUE INDEX mailboxes_special ON mailboxes (user_id, special_use) WHERE special_use <> '';

CREATE TABLE threads (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE
);

-- Message-ID -> thread, per user. Every id seen in Message-ID / References /
-- In-Reply-To of a thread's messages maps to that thread.
CREATE TABLE thread_refs (
    user_id   INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    ref       TEXT    NOT NULL,
    thread_id INTEGER NOT NULL REFERENCES threads (id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, ref)
) WITHOUT ROWID;
CREATE INDEX thread_refs_thread ON thread_refs (thread_id);

-- One row per (mailbox, message). The same blob in N mailboxes is N rows.
-- Immutable after insert except: modseq, flags, keywords, thread_id.
CREATE TABLE messages (
    id              INTEGER PRIMARY KEY AUTOINCREMENT, -- stable id used by the web API
    user_id         INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    mailbox_id      INTEGER NOT NULL REFERENCES mailboxes (id) ON DELETE CASCADE,
    uid             INTEGER NOT NULL,                  -- IMAP UID, unique + increasing per mailbox
    modseq          INTEGER NOT NULL,                  -- CONDSTORE mod-sequence of the last change
    blob_id         INTEGER NOT NULL REFERENCES blobs (id),
    thread_id       INTEGER NOT NULL REFERENCES threads (id),
    size            INTEGER NOT NULL,                  -- RFC822.SIZE
    internal_date   INTEGER NOT NULL,                  -- IMAP INTERNALDATE
    flags           INTEGER NOT NULL DEFAULT 0,        -- bitmask: 1 Seen, 2 Answered, 4 Flagged, 8 Deleted, 16 Draft
    keywords        TEXT    NOT NULL DEFAULT '',       -- space-separated IMAP keywords, sorted, e.g. '$Forwarded $Junk'
    -- cached header fields (list views never open the blob)
    message_id      TEXT    NOT NULL DEFAULT '',       -- Message-ID without <>
    in_reply_to     TEXT    NOT NULL DEFAULT '',
    subject         TEXT    NOT NULL DEFAULT '',
    from_name       TEXT    NOT NULL DEFAULT '',
    from_addr       TEXT    NOT NULL DEFAULT '',       -- lowercase
    sent_at         INTEGER NOT NULL DEFAULT 0,        -- Date header; 0 = absent
    envelope        TEXT    NOT NULL DEFAULT '{}',     -- JSON: from/sender/replyTo/to/cc/bcc [{name,email}], references []
    preview         TEXT    NOT NULL DEFAULT '',
    has_attachments INTEGER NOT NULL DEFAULT 0,
    UNIQUE (mailbox_id, uid)
);
CREATE INDEX messages_list   ON messages (mailbox_id, internal_date DESC, id DESC);
CREATE INDEX messages_modseq ON messages (mailbox_id, modseq);
CREATE INDEX messages_thread ON messages (thread_id);
CREATE INDEX messages_blob   ON messages (blob_id);
CREATE INDEX messages_msgid  ON messages (user_id, message_id);

-- Tombstones for QRESYNC (VANISHED) and incremental web sync.
CREATE TABLE expunged (
    mailbox_id  INTEGER NOT NULL REFERENCES mailboxes (id) ON DELETE CASCADE,
    uid         INTEGER NOT NULL,
    modseq      INTEGER NOT NULL,
    expunged_at INTEGER NOT NULL,
    PRIMARY KEY (mailbox_id, uid)
) WITHOUT ROWID;
CREATE INDEX expunged_modseq ON expunged (mailbox_id, modseq);

-- Derived counters. Keeping them in triggers means no code path (including
-- ON DELETE CASCADE) can forget them.
CREATE TRIGGER messages_ai AFTER INSERT ON messages
BEGIN
    UPDATE mailboxes SET total = total + 1, unseen = unseen + ((NEW.flags & 1) = 0) WHERE id = NEW.mailbox_id;
    UPDATE users SET used_bytes = used_bytes + NEW.size WHERE id = NEW.user_id;
    UPDATE blobs SET refcount = refcount + 1 WHERE id = NEW.blob_id;
END;

CREATE TRIGGER messages_ad AFTER DELETE ON messages
BEGIN
    UPDATE mailboxes SET total = total - 1, unseen = unseen - ((OLD.flags & 1) = 0) WHERE id = OLD.mailbox_id;
    UPDATE users SET used_bytes = used_bytes - OLD.size WHERE id = OLD.user_id;
    UPDATE blobs SET refcount = refcount - 1 WHERE id = OLD.blob_id;
    DELETE FROM threads
     WHERE id = OLD.thread_id
       AND NOT EXISTS (SELECT 1 FROM messages WHERE thread_id = OLD.thread_id);
END;

CREATE TRIGGER messages_au_seen AFTER UPDATE OF flags ON messages
WHEN (OLD.flags & 1) <> (NEW.flags & 1)
BEGIN
    UPDATE mailboxes
       SET unseen = unseen + CASE WHEN (NEW.flags & 1) = 0 THEN 1 ELSE -1 END
     WHERE id = NEW.mailbox_id;
END;

CREATE TRIGGER messages_immutable BEFORE UPDATE OF user_id, mailbox_id, uid, blob_id, size ON messages
WHEN OLD.user_id <> NEW.user_id OR OLD.mailbox_id <> NEW.mailbox_id OR OLD.uid <> NEW.uid
  OR OLD.blob_id <> NEW.blob_id OR OLD.size <> NEW.size
BEGIN
    SELECT RAISE(ABORT, 'messages: user_id, mailbox_id, uid, blob_id and size are immutable (move = copy + expunge)');
END;

-- Full-text index, one row per blob (rowid = blobs.id), so COPY/MOVE never
-- touch it. Contentless: the text itself is not stored twice.
CREATE VIRTUAL TABLE message_fts USING fts5 (
    subject, sender, recipients, body, attachments,
    content = '', contentless_delete = 1,
    tokenize = "unicode61 remove_diacritics 2"
);

-- ---------------------------------------------------------------- account settings
--
-- Written by the accounts/domains/admin HTTP features through the typed store
-- methods in usersettings.go; read by signup, outbound (identities, limits)
-- and the post-delivery rules stage (vacation, forwarding, filters).

-- Local parts nobody may register through self-service (signup, user-created
-- aliases) on platform domains. Admins and the CLI are not restricted.
CREATE TABLE reserved_names (
    name       TEXT    PRIMARY KEY,                    -- lowercase local part
    reason     TEXT    NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
) WITHOUT ROWID;
INSERT INTO reserved_names (name, reason, created_at) VALUES
    ('abuse', 'rfc2142', 0), ('admin', 'role', 0), ('administrator', 'role', 0), ('billing', 'role', 0),
    ('bounce', 'system', 0), ('bounces', 'system', 0), ('contact', 'role', 0), ('daemon', 'system', 0),
    ('dmarc', 'system', 0), ('ftp', 'rfc2142', 0), ('help', 'role', 0), ('hostmaster', 'rfc2142', 0),
    ('info', 'role', 0), ('mail', 'system', 0), ('mailer-daemon', 'system', 0), ('news', 'rfc2142', 0),
    ('no-reply', 'system', 0), ('noc', 'rfc2142', 0), ('noreply', 'system', 0), ('nobody', 'system', 0),
    ('postmaster', 'rfc2142', 0), ('root', 'system', 0), ('sales', 'role', 0), ('security', 'rfc2142', 0),
    ('support', 'role', 0), ('system', 'system', 0), ('usenet', 'rfc2142', 0), ('uucp', 'rfc2142', 0),
    ('webmaster', 'rfc2142', 0), ('www', 'rfc2142', 0);

CREATE TABLE signatures (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name       TEXT    NOT NULL,
    html       TEXT    NOT NULL DEFAULT '',            -- sanitized by the writer
    text       TEXT    NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX signatures_user ON signatures (user_id);

-- A From address a user composes with. Permission to actually send as the
-- address is checked when saving and again at submit time (Store.CanSendAs).
CREATE TABLE identities (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    email        TEXT    NOT NULL,                     -- lowercase
    display_name TEXT    NOT NULL DEFAULT '',
    reply_to     TEXT    NOT NULL DEFAULT '',
    signature_id INTEGER REFERENCES signatures (id) ON DELETE SET NULL,
    is_default   INTEGER NOT NULL DEFAULT 0,
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL,
    UNIQUE (user_id, email)
);
CREATE UNIQUE INDEX identities_default ON identities (user_id) WHERE is_default = 1;

-- Vacation auto-reply (one row per user; absent = off).
CREATE TABLE user_vacation (
    user_id       INTEGER PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    enabled       INTEGER NOT NULL DEFAULT 0,
    subject       TEXT    NOT NULL DEFAULT '',
    body_text     TEXT    NOT NULL DEFAULT '',
    body_html     TEXT    NOT NULL DEFAULT '',
    starts_at     INTEGER NOT NULL DEFAULT 0,          -- 0 = no lower bound
    ends_at       INTEGER NOT NULL DEFAULT 0,          -- 0 = no upper bound
    interval_days INTEGER NOT NULL DEFAULT 7,          -- at most one reply per sender in this period
    updated_at    INTEGER NOT NULL
);

-- Whole-mailbox forwarding (one row per user; absent = off).
CREATE TABLE user_forwarding (
    user_id    INTEGER PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    enabled    INTEGER NOT NULL DEFAULT 0,
    keep_copy  INTEGER NOT NULL DEFAULT 1,             -- 0 = forward only, nothing is filed locally
    updated_at INTEGER NOT NULL
);
CREATE TABLE user_forward_targets (
    user_id     INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    target      TEXT    NOT NULL,                      -- full lowercase address
    verified_at INTEGER NOT NULL DEFAULT 0,            -- 0 = not confirmed yet: must not be forwarded to
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (user_id, target)
) WITHOUT ROWID;

-- User mail filters, evaluated in position order at delivery time.
-- conditions / actions are JSON arrays of FilterCondition / FilterAction.
CREATE TABLE user_filters (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    position   INTEGER NOT NULL,
    name       TEXT    NOT NULL DEFAULT '',
    enabled    INTEGER NOT NULL DEFAULT 1,
    match_all  INTEGER NOT NULL DEFAULT 1,             -- 1 = all conditions must match, 0 = any
    conditions TEXT    NOT NULL DEFAULT '[]',
    actions    TEXT    NOT NULL DEFAULT '[]',
    stop       INTEGER NOT NULL DEFAULT 0,             -- 1 = skip later filters when this one matches
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX user_filters_user ON user_filters (user_id, position);

-- Per-user key/value preferences (UI state etc.). Keys are prefixed by their
-- owner: 'web.theme', 'mail.conversation_view'.
CREATE TABLE user_settings (
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    key        TEXT    NOT NULL,
    value      TEXT    NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, key)
) WITHOUT ROWID;

-- ---------------------------------------------------------------- misc

-- Instance-wide key/value settings. Keys are dotted and prefixed by their
-- owner ('core.', '<module>.'). Core keys: see the Setting* constants.
CREATE TABLE settings (
    key        TEXT    PRIMARY KEY,                    -- dotted, prefixed by owner: 'core.x', 'queue.y'
    value      TEXT    NOT NULL,
    updated_at INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE counters (
    name  TEXT    PRIMARY KEY,
    value INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE rate_limit_events (
    bucket TEXT    NOT NULL,                           -- e.g. 'login:ip:203.0.113.9'
    at     INTEGER NOT NULL
);
CREATE INDEX rate_limit_events_bucket ON rate_limit_events (bucket, at);

CREATE TABLE audit_log (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    at      INTEGER NOT NULL,
    user_id INTEGER,                                   -- acting user; NULL for system/CLI (no FK: survives user deletion)
    actor   TEXT    NOT NULL DEFAULT '',               -- 'web', 'cli', 'imap', 'smtp', 'system'
    action  TEXT    NOT NULL,                          -- dotted verb: 'auth.login', 'user.create', ...
    target  TEXT    NOT NULL DEFAULT '',
    ip      TEXT    NOT NULL DEFAULT '',
    detail  TEXT    NOT NULL DEFAULT '{}'              -- JSON
);
CREATE INDEX audit_log_at ON audit_log (at);
CREATE INDEX audit_log_user ON audit_log (user_id, at);

INSERT INTO settings (key, value, updated_at) VALUES ('core.signup.enabled', '1', 0);
