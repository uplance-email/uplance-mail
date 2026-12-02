-- Security hardening: per-user authentication epoch and known login clients.

-- auth_epoch is bumped whenever existing credentials or sessions must stop
-- working (password set/reset, app password revoked, account suspended).
-- Long-lived protocol sessions (IMAP) compare it on every command.
ALTER TABLE users ADD COLUMN auth_epoch INTEGER NOT NULL DEFAULT 0;

-- Clients (IPv4 address or IPv6 /64) that logged in successfully to an
-- account. Failed logins from them are not counted against the per-account
-- bucket, so strangers cannot lock the owner out of their own devices.
CREATE TABLE auth_known_clients (
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client_key TEXT    NOT NULL,
    last_at    INTEGER NOT NULL,
    PRIMARY KEY (user_id, client_key)
) WITHOUT ROWID;
CREATE INDEX auth_known_clients_last ON auth_known_clients (last_at);
