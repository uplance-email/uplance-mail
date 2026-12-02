-- Per-alias sending block (docs/ARCHITECTURE.md 5b, "Sanctions"). Spam blocks
-- and bounce-rate flags of mail sent from an alias count for that alias, not
-- for its owner's account: at the limit the outbound module sets
-- send_blocked, and submissions from the alias (any +tag) are refused with
-- 554 5.7.1. The alias still receives. A flag, not a time: nothing to set
-- next to the spam log. Only deleting the alias clears it.
ALTER TABLE aliases_aliases ADD COLUMN send_blocked INTEGER NOT NULL DEFAULT 0;

-- One row per alias blocked for sending, with the day only (unix days) and
-- no alias: while a user has aliases.send_block_strikes (default 3) of them
-- within 30 days, creating aliases is refused. Never shown in an admin view.
CREATE TABLE aliases_strikes (
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    day     INTEGER NOT NULL
);
CREATE INDEX aliases_strikes_user ON aliases_strikes (user_id, day);
