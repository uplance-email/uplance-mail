-- Two-factor authentication (owner "auth"; see internal/auth/mfa.go).
--
-- 2FA is ON for a user when they have a confirmed TOTP secret or at least one
-- passkey. Recovery codes exist only while it is on. Nothing here is touched
-- by a password change or reset: recovering the password never removes 2FA.

-- Authenticator app (RFC 6238: SHA-1, 6 digits, 30 s). One per user.
CREATE TABLE auth_totp (
    user_id      INTEGER PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    secret       TEXT    NOT NULL,                     -- base32 shared secret (must be readable to verify codes)
    confirmed_at INTEGER NOT NULL DEFAULT 0,           -- 0 = enrollment started but no code confirmed yet: not active
    last_step    INTEGER NOT NULL DEFAULT 0,           -- highest accepted 30 s time step: a code is never accepted twice
    created_at   INTEGER NOT NULL
) WITHOUT ROWID;

-- The WebAuthn user handle: random, stable, tells an authenticator nothing
-- about the account. Created with the first passkey.
CREATE TABLE auth_passkey_users (
    user_id INTEGER PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    handle  BLOB    NOT NULL UNIQUE
) WITHOUT ROWID;

-- Passkeys / security keys. A credential only works for the relying party ID
-- it was created for, which is the web host the user was on (rp_id); it is
-- offered and accepted on that host only.
CREATE TABLE auth_passkeys (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    rp_id         TEXT    NOT NULL,
    credential_id BLOB    NOT NULL UNIQUE,
    name          TEXT    NOT NULL,
    data          TEXT    NOT NULL,                    -- JSON credential record: public key, flags, signature counter
    created_at    INTEGER NOT NULL,
    last_used_at  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX auth_passkeys_user ON auth_passkeys (user_id, rp_id);

-- Single-use fallback codes. code_hash = hex(sha256(prefix + code)); codes are
-- server-generated with 80 bits of entropy, so a fast hash is fine.
CREATE TABLE auth_recovery_codes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash  TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    used_at    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX auth_recovery_codes_user ON auth_recovery_codes (user_id);

-- Short-lived server-side state, addressed by a random token of which only
-- the SHA-256 is stored (id). kind:
--   mfa              password accepted, second factor pending (NOT a session)
--   passkey_login    usernameless passkey sign-in ceremony (user_id NULL)
--   passkey_register passkey registration ceremony
--   reauth_passkey   passkey ceremony for confirming a security change
--   reauth           "password (+ second factor) just confirmed": allows one security change
-- auth_epoch is the user's epoch when the row was created; a credential
-- change in between voids it. Rows are deleted when used and when expired.
CREATE TABLE auth_challenges (
    id         TEXT    PRIMARY KEY,
    kind       TEXT    NOT NULL,
    user_id    INTEGER REFERENCES users (id) ON DELETE CASCADE,
    auth_epoch INTEGER NOT NULL DEFAULT 0,
    session_id TEXT    NOT NULL DEFAULT '',            -- web session the row belongs to ('' before sign-in)
    rp_id      TEXT    NOT NULL DEFAULT '',            -- relying party of the WebAuthn ceremony in data
    data       TEXT    NOT NULL DEFAULT '',            -- JSON: WebAuthn session data (challenge), passkey name
    failures   INTEGER NOT NULL DEFAULT 0,             -- wrong second factors tried against this token
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX auth_challenges_expires ON auth_challenges (expires_at);
CREATE INDEX auth_challenges_user ON auth_challenges (user_id, kind);
