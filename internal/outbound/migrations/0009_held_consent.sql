-- Held mail and the secrecy of telecommunications (docs/TEAM.md "Held
-- mail"): moderators see a held message's traffic data and the automated
-- result only. Its content (subject, text excerpt, attachment names) only
-- once the sender allowed a review of that one message.
--
--   consent  ''          not asked (forwards; rows from before this migration)
--            'asked'     the sender was told and may answer until consent_until
--            'granted'   the sender allowed moderators to look at the content
--            'withdrawn' the sender withdrew the message (deleted unsent)
--
-- The subject is no longer stored with the spam entry at all: nobody may
-- read it there, and with consent the review reads the message itself.
ALTER TABLE outbound_spam ADD COLUMN consent TEXT NOT NULL DEFAULT ''
    CHECK (consent IN ('', 'asked', 'granted', 'withdrawn'));
ALTER TABLE outbound_spam ADD COLUMN consent_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE outbound_spam ADD COLUMN consent_until INTEGER NOT NULL DEFAULT 0;
UPDATE outbound_spam SET subject = '' WHERE subject <> '';
