-- Team mailboxes of the paid plans (docs/BILLING.md): how many mailboxes a
-- user may create on their own domains. They share the plan's storage.
--
--   business      25
--   business_pro  unlimited (-1)
--
-- The free tier keeps its 10 (0001_init.sql). The tiers are found by name
-- (core 0013_business_tiers.sql). A limit an admin already set for one of
-- them (/admin/tiers) is kept (INSERT OR IGNORE).

INSERT OR IGNORE INTO domains_tier_limits (tier_id, max_mailboxes) SELECT id, 25 FROM tiers WHERE name = 'business';
INSERT OR IGNORE INTO domains_tier_limits (tier_id, max_mailboxes) SELECT id, -1 FROM tiers WHERE name = 'business_pro';
