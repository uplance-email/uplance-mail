-- Paid plans (internal/billing, docs/BILLING.md). Two tiers the Stripe
-- plans map to by name: 'business' and 'business_pro'. Admins may edit
-- their limits afterwards like any other tier (/admin/tiers); the names are
-- what UPLANCEMAIL_BILLING_PLANS refers to, so keep them when editing.
--
--   business      100 GiB, 25 own domains, 500 aliases, 500 recipients/h,
--                 5,000/day, 100 per message
--   business_pro  250 GiB, the same limits; send_pool stays NULL: the owner
--                 assigns a pool per customer after approving bulk sending
--                 (docs/BULK.md)
--
-- The free tier is left exactly as it is. A tier of the same name made by
-- hand before this migration is kept as it is (no second row, no change).

INSERT INTO tiers (name, is_default, quota_bytes, send_per_hour, send_per_day, max_rcpts, max_domains, max_aliases, created_at)
SELECT 'business', 0, 107374182400, 500, 5000, 100, 25, 500,
       CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)
WHERE NOT EXISTS (SELECT 1 FROM tiers WHERE name = 'business');

INSERT INTO tiers (name, is_default, quota_bytes, send_per_hour, send_per_day, max_rcpts, max_domains, max_aliases, created_at)
SELECT 'business_pro', 0, 268435456000, 500, 5000, 100, 25, 500,
       CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)
WHERE NOT EXISTS (SELECT 1 FROM tiers WHERE name = 'business_pro');
