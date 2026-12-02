-- One-time tokens behind the links the accounts feature mails out:
--   reset    password reset (data = '')
--   recovery confirm a recovery email address (data = the address)
--   forward  confirm a forwarding target (data = the target address)
-- id is hex(sha256(token)); the token itself only exists in the mailed link.
CREATE TABLE accounts_tokens (
    id         TEXT    PRIMARY KEY,
    kind       TEXT    NOT NULL CHECK (kind IN ('reset', 'recovery', 'forward')),
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    data       TEXT    NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at    INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE INDEX accounts_tokens_user ON accounts_tokens (user_id, kind);
CREATE INDEX accounts_tokens_expires ON accounts_tokens (expires_at);
