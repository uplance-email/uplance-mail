-- Checkout Sessions of deleted accounts (internal/billing orphans.go). An
-- account deleted while its checkout is still open must not end up with a
-- running, charged subscription: every way an account is deleted removes
-- its billing_checkouts rows (ON DELETE CASCADE), and this trigger queues
-- the sessions that were not completed yet. The worker expires an open one;
-- one completed in the meantime has its subscription cancelled and its
-- first payment refunded (the admins are told). Old rows (pruned after 7
-- days; sessions expire after 24 hours) are not queued.
CREATE TABLE billing_orphan_sessions (
    session_id      TEXT    PRIMARY KEY,                 -- cs_…
    queued_at       INTEGER NOT NULL,
    next_attempt_at INTEGER NOT NULL DEFAULT 0,
    attempts        INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

CREATE TRIGGER billing_checkouts_ended AFTER DELETE ON billing_checkouts
WHEN OLD.session_id <> '' AND OLD.completed_at = 0
     AND OLD.created_at > CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER) - 2 * 86400000
BEGIN
    INSERT OR IGNORE INTO billing_orphan_sessions (session_id, queued_at)
    VALUES (OLD.session_id, CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER));
END;
