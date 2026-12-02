package dmarcreports

import (
	"context"
	"time"
)

// SetResolver makes the next started app use r for reverse DNS (also
// offline); the returned function restores the previous resolver.
func SetResolver(r Resolver) func() {
	old := resolverOverride
	resolverOverride = r
	return func() { resolverOverride = old }
}

// RunNow runs one scan of the running app's report mailboxes.
func RunNow(ctx context.Context) { current.RunOnce(ctx) }

// LastStatus returns the running app's ingest status.
func LastStatus() Status { return current.snapshot() }

// PruneAt runs the retention job as of now.
func PruneAt(ctx context.Context, now time.Time) { current.prune(ctx, now) }
