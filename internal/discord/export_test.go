package discord

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"uplancemail/internal/app"
)

// SetTestHooks routes every Discord call through rt, logs to h and makes
// waits quick; the returned func restores the defaults.
func SetTestHooks(rt http.RoundTripper, h slog.Handler) func() {
	oldPace, oldWait := pace, retryWait
	testTransport, testLog, pace = rt, h, 0
	retryWait = func(time.Duration) time.Duration { return time.Millisecond }
	return func() { testTransport, testLog, pace, retryWait = nil, nil, oldPace, oldWait }
}

func svc(a *app.App) *service {
	v, _ := services.Load(a)
	return v.(*service)
}

// SyncResult mirrors syncResult for tests.
type SyncResult = syncResult

// Resync runs a resync now (waiting for one the worker is running).
func Resync(a *app.App) *SyncResult {
	s := svc(a)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if r := s.resync(context.Background()); r != nil {
			return r
		}
		time.Sleep(10 * time.Millisecond)
	}
	return nil
}

// ProcessUnlinks runs the worker's queued role removals now.
func ProcessUnlinks(a *app.App) { svc(a).processUnlinks(context.Background(), "") }

// PendingUnlinks counts the queued role removals.
func PendingUnlinks(a *app.App) int {
	var n int
	_ = a.Store.Reader().QueryRow(`SELECT count(*) FROM discord_unlinks`).Scan(&n)
	return n
}

// Advance moves the service's clock forward by d.
func Advance(a *app.App, d time.Duration) { svc(a).skew.Add(int64(d)) }

// ForgetNames empties the username cache.
func ForgetNames(a *app.App) {
	s := svc(a)
	s.mu.Lock()
	s.names = map[string]cachedName{}
	s.mu.Unlock()
}

// EndBackoff lifts a back-off after a 429.
func EndBackoff(a *app.App) { svc(a).cl.blockedUntil.Store(0) }

// Restart replaces the service with a fresh one, as after a restart: only
// what the database holds is kept. (The HTTP routes stay bound to the old
// one; Resync and ProcessUnlinks use the new one.)
func Restart(a *app.App) { services.Store(a, newService(a)) }

// SyncStaff runs the worker's staff role sync now, as its minute tick does.
func SyncStaff(a *app.App) { svc(a).syncStaff(context.Background()) }

// AuditResult mirrors auditResult for tests.
type AuditResult = auditResult

// CheckRoles runs the role check against the member list now.
func CheckRoles(a *app.App) *AuditResult { return svc(a).checkRoles(context.Background()) }

// FailLinkLookups makes every link lookup of the unlink queue and the role
// check fail with err (nil = read the database again).
func FailLinkLookups(a *app.App, err error) {
	s := svc(a)
	if err == nil {
		s.linkedErr.Store(nil)
		return
	}
	s.linkedErr.Store(&err)
}
