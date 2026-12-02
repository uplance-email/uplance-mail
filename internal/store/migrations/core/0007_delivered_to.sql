-- The envelope recipient a message was delivered to (docs/ARCHITECTURE.md
-- 5b, docs/E2EE.md "what the server sees").
--
-- messages.delivered_to: the user's address, alias or catch-all match that
--   the SMTP RCPT TO resolved to, lower case and without a "+tag"
--   (store.BaseAddress), written by internal/delivery. The web client
--   answers from this address: mail to a hide-my-email alias is never
--   answered from the account address because of what the sender wrote into
--   To or Cc. '' = no envelope: IMAP APPEND, Sent copies, drafts, and mail
--   delivered before this column existed. A COPY or MOVE keeps it.

ALTER TABLE messages ADD COLUMN delivered_to TEXT NOT NULL DEFAULT '';
