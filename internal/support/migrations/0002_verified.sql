-- Whether the From of a customer mail was authenticated (DMARC pass). The
-- team sees "sender not verified" on mail where it was not. App messages,
-- team replies and notes are verified; rows from before this column were
-- not checked and count as verified.
ALTER TABLE support_messages ADD COLUMN verified INTEGER NOT NULL DEFAULT 1;
