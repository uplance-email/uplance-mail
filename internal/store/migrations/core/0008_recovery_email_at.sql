-- When the recovery email address was last set (ms; 0 = never, or before
-- this column existed). A reset by someone else lists and clears an address
-- set since the reset (docs/E2EE.md, "Reset by someone else").

ALTER TABLE users ADD COLUMN recovery_email_at INTEGER NOT NULL DEFAULT 0;
