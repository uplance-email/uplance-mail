package booking

import (
	"context"
	"time"
)

// Purge runs the retention as if it were now.
func Purge(now time.Time) (addresses, bookings int64, err error) {
	c, err := current.purge(context.Background(), now)
	return c.Addresses, c.Bookings, err
}

// Remind sends the reminders due at now.
func Remind(now time.Time) error { return current.remind(context.Background(), now) }
