-- Sending pools and trusted senders (internal/store/sendpolicy.go,
-- docs/BULK.md). A pool is a named set of extra outbound addresses
-- (UPLANCEMAIL_OUTBOUND_POOLS) that carries a bulk customer's mail, so its
-- volume never touches the reputation of the main address.
--
--   tiers.send_pool  NULL = the main address; else a pool name
--   users.send_pool  NULL = the tier's; '' = the main address (override);
--                    else a pool name
--   users.trusted_sender  1 = the outbound spam scan leaves out the bulk,
--                    campaign and new-account scores (content scores,
--                    holds, rejects and suspensions still apply)
--
-- Pool mail also needs a sender domain of the customer's own (kind 'user');
-- platform domains always leave through the main address.

ALTER TABLE tiers ADD COLUMN send_pool TEXT;
ALTER TABLE users ADD COLUMN send_pool TEXT;
ALTER TABLE users ADD COLUMN trusted_sender INTEGER NOT NULL DEFAULT 0;
