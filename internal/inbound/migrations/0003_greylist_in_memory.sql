-- Greylisting triplets name the connecting server's address ("<ip net>|
-- <sender>|<recipient>"), so they move to memory (greylist.go): no IP
-- address is stored on disk. Losing them on a restart only means one more
-- delayed retry. The domain whitelist (no addresses) stays. The store
-- vacuums the database once afterwards (internal/store/privacy.go).
DROP INDEX inbound_greylist_last_seen;
DROP TABLE inbound_greylist;
