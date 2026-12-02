package support

import (
	"context"
	"time"
)

// Purge runs the ticket retention as if it were now.
func Purge(now time.Time) (int64, error) { return current.purge(context.Background(), now) }
