-- Scheduled send: a message can wait in webmail_outbox until a time the
-- user picked (kind 'scheduled'), not only for the undo-send window
-- (kind 'undo'). encrypted rows hold a PGP/MIME message the browser
-- encrypted (POST /api/mail/send-encrypted with sendAt); the server cannot
-- read them. save_sent 0: no copy in Sent (the per-Bcc copies of an
-- encrypted message). Plain rows wait in plaintext on the LUKS volume, as
-- undo-send rows always did (docs/E2EE.md).
ALTER TABLE webmail_outbox ADD COLUMN kind TEXT NOT NULL DEFAULT 'undo' CHECK (kind IN ('undo', 'scheduled'));
ALTER TABLE webmail_outbox ADD COLUMN encrypted INTEGER NOT NULL DEFAULT 0;
ALTER TABLE webmail_outbox ADD COLUMN save_sent INTEGER NOT NULL DEFAULT 1;
CREATE INDEX webmail_outbox_user_kind ON webmail_outbox (user_id, kind, send_at);
