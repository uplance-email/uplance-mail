-- No client IP addresses on disk: a message waiting for undo-send no longer
-- remembers the client's address in meta (compose.go). Older rows lose it
-- here; the store vacuums the database once afterwards
-- (internal/store/privacy.go).
UPDATE webmail_outbox SET meta = json_remove(meta, '$.clientIp')
 WHERE json_valid(meta) AND json_type(meta, '$.clientIp') IS NOT NULL;
