-- booking feature tables. Owner: booking (internal/booking).
-- Booking pages: an account publishes /book/<slug>, visitors pick a free
-- slot. What a visitor types (name, address, note) is sealed to the owner's
-- key in booking_bookings.details; the address is also kept readable in
-- booking_bookings.email, but only until the slot is over (or cancelled), for
-- the confirmation, reminder and cancellation mails. No IP address, no user
-- agent: the form's limits live in memory. Retention: see worker.go.

CREATE TABLE booking_pages (
    id                INTEGER PRIMARY KEY,
    user_id           INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    slug              TEXT    NOT NULL UNIQUE,              -- a-z0-9 and single hyphens, 3 to 40
    title             TEXT    NOT NULL,                     -- public
    description       TEXT    NOT NULL DEFAULT '',          -- public
    duration_min      INTEGER NOT NULL,                     -- 15 | 30 | 45 | 60 | 90
    time_zone         TEXT    NOT NULL,                     -- IANA name of the availability
    availability      TEXT    NOT NULL DEFAULT '[]',        -- JSON [{day 0-6 (Sunday 0), start, end}] minutes after local midnight
    buffer_before_min INTEGER NOT NULL DEFAULT 0,
    buffer_after_min  INTEGER NOT NULL DEFAULT 0,
    min_notice_hours  INTEGER NOT NULL DEFAULT 0,
    horizon_days      INTEGER NOT NULL DEFAULT 30,
    max_per_day       INTEGER NOT NULL DEFAULT 0,           -- 0 = no cap
    location          TEXT    NOT NULL DEFAULT '',          -- shown to people who booked, not on the page
    calendar_ids      TEXT    NOT NULL DEFAULT '[]',        -- JSON: dav collection ids the owner's browser reads for free/busy
    freebusy          INTEGER NOT NULL DEFAULT 0,           -- 1 = the owner's browser uploads busy times
    busy_from         INTEGER,                              -- unix ms: the window the last upload covered
    busy_until        INTEGER,
    busy_updated_at   INTEGER,
    paused            INTEGER NOT NULL DEFAULT 0,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL
);
CREATE INDEX booking_pages_user ON booking_pages (user_id, id);

-- Busy intervals uploaded by the owner's browser (start and end only; no
-- title, no calendar, nothing else of the event). Replaced on every upload.
CREATE TABLE booking_busy (
    page_id  INTEGER NOT NULL REFERENCES booking_pages (id) ON DELETE CASCADE,
    start_at INTEGER NOT NULL,                              -- unix ms
    end_at   INTEGER NOT NULL
);
CREATE INDEX booking_busy_page ON booking_busy (page_id, start_at);

CREATE TABLE booking_bookings (
    id            INTEGER PRIMARY KEY,
    page_id       INTEGER NOT NULL REFERENCES booking_pages (id) ON DELETE CASCADE,
    user_id       INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    uid           TEXT    NOT NULL,                         -- iCalendar UID of the appointment
    start_at      INTEGER NOT NULL,                         -- unix ms
    end_at        INTEGER NOT NULL,
    status        TEXT    NOT NULL DEFAULT 'confirmed',     -- confirmed | cancelled
    cancel_hash   BLOB    NOT NULL UNIQUE,                  -- sha256 of the visitor's cancel token
    details       BLOB    NOT NULL,                         -- OpenPGP message to the owner's key: {"name","email","note"}
    email         TEXT,                                     -- the visitor's address, readable until the slot is over; then NULL
    lang          TEXT,                                     -- de | en, of the visitor's mails; purged with email
    tz            TEXT,                                     -- the visitor's time zone for those mails; purged with email
    reminder_due  INTEGER,                                  -- unix ms; NULL = none or sent
    added_at      INTEGER,                                  -- the owner put it into their calendar
    cancelled_by  TEXT,                                     -- visitor | owner
    cancelled_at  INTEGER,
    created_at    INTEGER NOT NULL
);
CREATE INDEX booking_bookings_page ON booking_bookings (page_id, start_at);
CREATE INDEX booking_bookings_user ON booking_bookings (user_id, start_at);
CREATE INDEX booking_bookings_reminder ON booking_bookings (reminder_due) WHERE reminder_due IS NOT NULL;
CREATE INDEX booking_bookings_email ON booking_bookings (end_at) WHERE email IS NOT NULL;

-- Booking pages per tier (-1 = unlimited; set on /admin/tiers). Tiers
-- without a row use the instance setting booking.max_pages (default 1).
CREATE TABLE booking_tier_limits (
    tier_id   INTEGER PRIMARY KEY REFERENCES tiers (id) ON DELETE CASCADE,
    max_pages INTEGER NOT NULL
);
INSERT OR IGNORE INTO booking_tier_limits (tier_id, max_pages) SELECT id, 10 FROM tiers WHERE name = 'business';
INSERT OR IGNORE INTO booking_tier_limits (tier_id, max_pages) SELECT id, -1 FROM tiers WHERE name = 'business_pro';
