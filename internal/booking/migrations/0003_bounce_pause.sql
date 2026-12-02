-- Booking requests of an owner paused because their request mails (to
-- addresses nobody has verified) bounced too often (booking review N1). The
-- bounces are rate events "outbound:booking:<user>" written by the outbound
-- queue; they never count against the owner's own mail. A row is made when
-- the count in 24 hours reaches booking.bounce_pause (the owner and the
-- administrators are told once) and removed when it falls below again.
CREATE TABLE booking_paused (
    user_id INTEGER PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    bounces INTEGER NOT NULL,
    since   INTEGER NOT NULL
);
