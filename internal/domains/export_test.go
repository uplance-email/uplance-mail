package domains

import (
	"context"
	"time"
)

// SetResolver makes the next started app use r for DNS; the returned
// function restores the previous resolver.
func SetResolver(r Resolver) func() {
	old := resolverOverride
	resolverOverride = r
	return func() { resolverOverride = old }
}

// RecheckNow runs one background pass of the running app's domains service.
func RecheckNow(ctx context.Context) { current.recheckAll(ctx) }

// SetNow replaces the clock of the running app's domains service (DKIM
// rotation timing).
func SetNow(f func() time.Time) { current.now = f }

// DKIMMaintainNow runs one pass of the DKIM housekeeping (retire keys whose
// grace period ended, remind about old keys).
func DKIMMaintainNow(ctx context.Context) { current.dkimMaintain(ctx) }

// SetBeforePoolWrite makes the running app's domains service call f just
// before it writes a storage pool change (nil = nothing).
func SetBeforePoolWrite(f func()) { current.beforePoolWrite = f }
