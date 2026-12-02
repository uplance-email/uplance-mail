package jobs

import (
	"context"
	"time"
)

// Purge runs the application retention as if it were now.
func Purge(now time.Time) (int64, error) { return current.purge(context.Background(), now) }

// Slugify exposes slugify.
func Slugify(title string) string { return slugify(title) }
