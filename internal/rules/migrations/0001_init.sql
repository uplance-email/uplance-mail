-- Vacation auto-replies sent: at most one per (user, sender) within the
-- user's interval; a newer vacation text (user_vacation.updated_at) resets it.
CREATE TABLE rules_vacation_log (
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    sender     TEXT    NOT NULL,
    replied_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, sender)
) WITHOUT ROWID;
CREATE INDEX rules_vacation_log_replied ON rules_vacation_log (replied_at);

-- Messages (by content hash) a user's rules forwarded: the same bytes
-- coming back to the same user are a forwarding loop and are not forwarded again.
CREATE TABLE rules_forward_log (
    user_id      INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    hash         TEXT    NOT NULL,
    forwarded_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, hash)
) WITHOUT ROWID;
CREATE INDEX rules_forward_log_at ON rules_forward_log (forwarded_at);
