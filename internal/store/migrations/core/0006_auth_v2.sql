-- Sign-in v2 (docs/E2EE.md, stage B): the password stays in the browser.
--
-- users.auth_salt: 16 bytes; the browser derives master = Argon2id(password,
--   auth_salt) and from it the auth key and the password KEK.
-- users.auth_kdf: the crypt.KDF JSON of that Argon2id ('' = the server's default,
--   keyring.Service.KDF).
-- users.auth_verifier: sha256(auth key), set once the account is on v2.
-- users.auth_version: 1 = password_hash (switches at the next password
--   sign-in), 2 = auth_verifier only (password_hash is '').
-- sessions.client_box: a v2 tab's account keys under a key only that tab
--   holds, so a reload does not ask for the password again.

ALTER TABLE users ADD COLUMN auth_salt BLOB;
ALTER TABLE users ADD COLUMN auth_kdf TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN auth_verifier BLOB;
ALTER TABLE users ADD COLUMN auth_version INTEGER NOT NULL DEFAULT 1;
UPDATE users SET auth_salt = randomblob(16) WHERE auth_salt IS NULL;
ALTER TABLE sessions ADD COLUMN client_box BLOB;
