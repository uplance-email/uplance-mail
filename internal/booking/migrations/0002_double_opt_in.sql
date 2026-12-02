-- Double opt-in, frozen texts, persistent recipient limits, opt-outs and
-- slug holds (booking review 2026-12).
--
-- A booking first HOLDS its slot (status 'held', hold_until) and the visitor
-- gets one mail with a confirm link (its SHA-256 in confirm_hash). The
-- owner's notice is made and sealed at that moment and kept sealed in
-- notice/notice_meta until the visitor confirms; then it is filed into the
-- owner's inbox and the columns are emptied. title and location are the
-- page's at confirmation: later mails use these, not the page's current text.

ALTER TABLE booking_bookings ADD COLUMN confirm_hash BLOB;
ALTER TABLE booking_bookings ADD COLUMN hold_until INTEGER;
ALTER TABLE booking_bookings ADD COLUMN confirmed_at INTEGER;
ALTER TABLE booking_bookings ADD COLUMN title TEXT;
ALTER TABLE booking_bookings ADD COLUMN location TEXT;
ALTER TABLE booking_bookings ADD COLUMN notice BLOB;        -- OpenPGP message to the owner's key: the notice's RFC 5322 text
ALTER TABLE booking_bookings ADD COLUMN notice_meta BLOB;   -- sealed subject and preview of it
ALTER TABLE booking_bookings ADD COLUMN notice_size INTEGER;
ALTER TABLE booking_bookings ADD COLUMN notice_msgid TEXT;
CREATE UNIQUE INDEX booking_bookings_confirm ON booking_bookings (confirm_hash) WHERE confirm_hash IS NOT NULL;
CREATE INDEX booking_bookings_held ON booking_bookings (hold_until) WHERE status = 'held';
CREATE INDEX booking_bookings_confirmed ON booking_bookings (page_id, confirmed_at);

UPDATE booking_bookings SET confirmed_at = created_at,
    title = (SELECT p.title FROM booking_pages p WHERE p.id = booking_bookings.page_id),
    location = (SELECT p.location FROM booking_pages p WHERE p.id = booking_bookings.page_id);

-- One row per booking request to an address, keyed by the HMAC of the
-- normalised address (lower case, no +tag, Gmail without dots); pruned
-- after 48 hours. Not the address.
CREATE TABLE booking_rcpt_events (
    mac BLOB    NOT NULL,
    at  INTEGER NOT NULL
);
CREATE INDEX booking_rcpt_events_mac ON booking_rcpt_events (mac, at);

-- Addresses that asked for no more booking mail (the same HMAC). Kept.
CREATE TABLE booking_optout (
    mac        BLOB    PRIMARY KEY,
    created_at INTEGER NOT NULL
);

-- Slugs of deleted or renamed pages stay blocked for others for 30 days.
CREATE TABLE booking_slug_holds (
    slug    TEXT    PRIMARY KEY,
    user_id INTEGER,
    until   INTEGER NOT NULL
);
