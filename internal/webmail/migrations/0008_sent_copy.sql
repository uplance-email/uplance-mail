-- Hide-my-email aliases (docs/ARCHITECTURE.md 5b, docs/E2EE.md stage C): an
-- end-to-end message from an alias is encrypted to the recipients only, so
-- that no key id ties the alias to the account. The browser sends the Sent
-- copy as a message of its own, encrypted to the user only; a scheduled one
-- keeps it here until it goes. sent_blob_id holds one reference
-- (store.Tx.RetainBlob) released in code with the row, like blob_id; 0 = the
-- Sent copy is the outgoing message itself.
ALTER TABLE webmail_outbox ADD COLUMN sent_blob_id INTEGER NOT NULL DEFAULT 0;
