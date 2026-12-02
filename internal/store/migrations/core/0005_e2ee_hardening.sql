-- Hardening of zero-access storage (docs/E2EE.md).
--
-- blobs.fts: 1 = the blob has a row in message_fts. Blobs that only a
--   feature table holds (the outbound queue, undo-send and scheduled mail)
--   are not indexed: for a keyed sender that would put the plaintext of
--   outgoing mail into the database. A mailbox append that reuses such a
--   blob indexes it then.
-- user_keys.by_other: 1 = the generation was made when an administrator or
--   a domain owner set the password (keyring.ResetByOther). The user's own
--   next password change drops what that person could have added (the
--   recovery slot, app passwords) and clears it.
--
-- (FTS5 'secure-delete' is not set: it has no effect on a
-- contentless_delete table, whose deletes are tombstones. A deleted row's
-- words leave the file at the next 'optimize', see Store.Compact.)

ALTER TABLE blobs ADD COLUMN fts INTEGER NOT NULL DEFAULT 1;
ALTER TABLE user_keys ADD COLUMN by_other INTEGER NOT NULL DEFAULT 0;
