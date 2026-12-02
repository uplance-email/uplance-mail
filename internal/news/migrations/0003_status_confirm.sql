-- Re-audit of the status page and the channels.

-- An automatic incident a user could cause (outbound queue, disk space) is
-- not public until the owner publishes it: public = 0 hides it from /status,
-- the bot and the channels. Admin incidents and the other checks are public.
ALTER TABLE news_incidents ADD COLUMN public INTEGER NOT NULL DEFAULT 1;
-- When the automatic checks posted the incident to the channels (unix ms):
-- the cap of one automatic post per check per day and three per day overall.
ALTER TABLE news_incidents ADD COLUMN auto_posted_at INTEGER;
CREATE INDEX news_incidents_auto_posted ON news_incidents (auto_posted_at) WHERE auto_posted_at IS NOT NULL;

-- Where a delivery went: the Telegram chat, or the Discord webhook id ('' =
-- sent before this column existed). Edits and deletes go only to the same place.
ALTER TABLE news_deliveries ADD COLUMN target TEXT NOT NULL DEFAULT '';
