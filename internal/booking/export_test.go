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

// UpdatePauses runs the bounce pause check as if it were now.
func UpdatePauses(now time.Time) error { return current.updatePauses(context.Background(), now) }

// Remind sends the reminders due at now.
func Remind(now time.Time) error { return current.remind(context.Background(), now) }
