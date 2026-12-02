-- No client IP addresses on disk: queued submissions stop recording the
-- submitting client's address (submit.Switch already clears it, and the
-- queue no longer writes the column). The store vacuums the database once
-- afterwards (internal/store/privacy.go), so old values do not linger.
ALTER TABLE outbound_messages DROP COLUMN client_ip;
