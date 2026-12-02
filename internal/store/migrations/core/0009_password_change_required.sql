-- When a reset by someone else (an administrator, a domain owner, the CLI)
-- put the account into "password change required" (ms; 0 = not required).
-- While set, a web session may only change the password (and read /api/me,
-- the key material, sign out); every protocol login is refused
-- (docs/E2EE.md, "Reset by someone else"). The user's own password change
-- clears it.

ALTER TABLE users ADD COLUMN password_change_required_at INTEGER NOT NULL DEFAULT 0;
