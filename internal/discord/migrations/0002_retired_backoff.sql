-- Role ids replaced (or cleared) in the settings. The old role is taken back
-- from every linked member at the next resync; the row stays until a resync
-- has done that for everyone, so a restart does not forget it.
CREATE TABLE discord_retired_roles (
    role_id    TEXT    PRIMARY KEY,                       -- snowflake, decimal
    retired_at INTEGER NOT NULL                           -- unix ms
) WITHOUT ROWID;

-- Back-off of the unlink queue: a row Discord refused is tried again at
-- next_attempt_at (exponential), so it never blocks the rows behind it.
-- 0 = due now (the trigger leaves the default).
ALTER TABLE discord_unlinks ADD COLUMN next_attempt_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE discord_unlinks ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;
CREATE INDEX discord_unlinks_due ON discord_unlinks (next_attempt_at, queued_at);
