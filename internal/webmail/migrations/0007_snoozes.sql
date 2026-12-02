-- Snooze ("Später erinnern"): a message moved to the user's "Snoozed"
-- mailbox waits here for its wake time; the module's worker then files it
-- in INBOX again, unread and dated now, so it shows at the top. Only rows
-- move: sealed mail is never decrypted for this.
--
-- message_id is the message in the Snoozed mailbox. A message moved or
-- deleted by any client gets a new id or none, and the cascade drops its
-- row: the snooze ends with it.
CREATE TABLE webmail_snoozes (
    message_id  INTEGER PRIMARY KEY REFERENCES messages (id) ON DELETE CASCADE,
    user_id     INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    wake_at     INTEGER NOT NULL,                  -- unix ms
    created_at  INTEGER NOT NULL
);
CREATE INDEX webmail_snoozes_due  ON webmail_snoozes (wake_at);
CREATE INDEX webmail_snoozes_user ON webmail_snoozes (user_id);
