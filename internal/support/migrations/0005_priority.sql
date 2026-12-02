-- Notices of illegal content (DSA Art. 16, report.go) are worked first:
-- priority 1 = high, 0 = normal. lang is the language the notifier wrote
-- in ("de", "en"; '' = unknown, German): the decision mail follows it.
ALTER TABLE support_tickets ADD COLUMN priority INTEGER NOT NULL DEFAULT 0;
ALTER TABLE support_tickets ADD COLUMN lang TEXT NOT NULL DEFAULT '';
CREATE INDEX support_tickets_priority ON support_tickets (status, priority, updated_at);
