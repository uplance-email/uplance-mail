-- Setup links (setup.go, internal/store/setup.go): an account made by an
-- administrator, a domain owner or the CLI waits without a password until
-- the person it is for chooses one through a single-use link:
--   setup    first password of such an account (data = '')
-- SQLite cannot change a CHECK constraint, so the table is made again (its
-- rows are short-lived links; nothing refers to them).
CREATE TABLE accounts_tokens_new (
    id         TEXT    PRIMARY KEY,
    kind       TEXT    NOT NULL CHECK (kind IN ('reset', 'recovery', 'forward', 'setup')),
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    data       TEXT    NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at    INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
INSERT INTO accounts_tokens_new (id, kind, user_id, data, created_at, expires_at, used_at)
    SELECT id, kind, user_id, data, created_at, expires_at, used_at FROM accounts_tokens;
DROP TABLE accounts_tokens;
ALTER TABLE accounts_tokens_new RENAME TO accounts_tokens;
CREATE INDEX accounts_tokens_user ON accounts_tokens (user_id, kind);
CREATE INDEX accounts_tokens_expires ON accounts_tokens (expires_at);
