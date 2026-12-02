-- Two-factor sign-in is required for every staff role by default
-- (auth.require_2fa_admins, internal/auth/mfa.go): support can reset a
-- customer's password and 2FA, so a staff account without a second factor
-- is one phished password away from taking over customer accounts.
-- Existing installs get the setting on, unless an administrator set it
-- explicitly ("0" stays). Staff without 2FA keep their own account and are
-- shown where to turn it on; the CLI can still switch it off
-- (uplancemail setting set auth.require_2fa_admins 0).
INSERT INTO settings (key, value, updated_at)
VALUES ('auth.require_2fa_admins', '1', CAST(strftime('%s', 'now') AS INTEGER) * 1000)
ON CONFLICT (key) DO NOTHING;
