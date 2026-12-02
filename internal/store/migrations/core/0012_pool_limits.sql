-- Send limits for pool mail only (internal/store/sendpolicy.go,
-- docs/BULK.md). A bulk customer's higher volume is allowed for mail that
-- leaves through its sending pool; everything else it sends (platform
-- addresses, personal mail) keeps the normal limits (send_per_hour/day), so
-- a hijacked bulk account cannot push its volume through the main address.
-- NULL = the same as the normal limits; -1 = unlimited; 0 = none.

ALTER TABLE users ADD COLUMN pool_send_per_hour INTEGER;
ALTER TABLE users ADD COLUMN pool_send_per_day INTEGER;
