-- Privacy (Mullvad-style accounts):
--
-- 1. Account numbers. Every user gets a random 34-character account number
--    (internal/accountnum) to sign in to the web app with: no name and no
--    email address needed. Existing users get theirs right after the
--    migrations (store.assignAccountNumbers: numbers come from crypto/rand,
--    which SQL cannot call); new users get one in Tx.CreateUser.
--    account_number_confirmed_at: when the user said "I have saved it".
--
-- 2. No client IP addresses on disk. Sessions, app passwords and the audit
--    log stop recording them; the remembered login clients (IP addresses)
--    and the persistent login/sign-up rate-limit buckets (named after IP
--    addresses and login names) move to memory (internal/auth). The old
--    values are dropped here; the store then runs VACUUM once with
--    secure_delete on, so they do not linger in free pages.

ALTER TABLE users ADD COLUMN account_number TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN account_number_confirmed_at INTEGER NOT NULL DEFAULT 0;
CREATE UNIQUE INDEX users_account_number ON users (account_number) WHERE account_number <> '';

ALTER TABLE sessions DROP COLUMN ip;
ALTER TABLE app_passwords DROP COLUMN last_used_ip;
ALTER TABLE audit_log DROP COLUMN ip;

DROP INDEX auth_known_clients_last;
DROP TABLE auth_known_clients;

DELETE FROM rate_limit_events WHERE bucket LIKE 'auth:%' OR bucket LIKE 'accounts:%' OR bucket LIKE 'rules:srsip:%';
