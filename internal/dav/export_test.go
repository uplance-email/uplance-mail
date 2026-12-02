package dav

// What the external tests (package dav_test) reach of the sealing job.

import (
	"context"
	"log/slog"
	"time"

	"uplancemail/internal/app"
)

const (
	SealBatch                    = sealBatch
	SettingSealCheckpointPending = settingSealCheckpointPending
	SettingSealCheckpointLast    = settingSealCheckpointLast
	SealCheckpointRetry          = sealCheckpointRetry
	SealCheckpointMaxWait        = sealCheckpointMaxWait
	SettingSealCompactPending    = settingSealCompactPending
	SettingSealCompactLast       = settingSealCompactLast
)

func sealJobOf(a *app.App) *sealJob {
	v, _ := modules.Load(a)
	return v.(*module).sealer
}

// SealRound runs one round of the app's sealing job.
func SealRound(ctx context.Context, a *app.App) (SealCounts, error) {
	return sealJobOf(a).runOnce(ctx)
}

// SetSealHook sets what runs between sealing a batch and writing it.
func SetSealHook(a *app.App, f func()) {
	j := sealJobOf(a)
	j.mu.Lock()
	j.beforeWrite = f
	j.mu.Unlock()
}

// SetSealLog sends the job's log to l.
func SetSealLog(a *app.App, l *slog.Logger) {
	j := sealJobOf(a)
	j.mu.Lock()
	j.log = l
	j.mu.Unlock()
}

// SetSealCheckpoint replaces the job's WAL checkpoint (nil: the store's).
func SetSealCheckpoint(a *app.App, f func(context.Context) error) {
	j := sealJobOf(a)
	j.mu.Lock()
	if f == nil {
		f = j.m.st.Checkpoint
	}
	j.checkpoint = f
	j.mu.Unlock()
}

// SetSealCompact replaces the job's VACUUM (nil: the store's).
func SetSealCompact(a *app.App, f func(context.Context) error) {
	j := sealJobOf(a)
	j.mu.Lock()
	if f == nil {
		f = j.m.st.Compact
	}
	j.compact = f
	j.mu.Unlock()
}

// SetSealClock sets the job's clock.
func SetSealClock(a *app.App, now func() time.Time) {
	j := sealJobOf(a)
	j.mu.Lock()
	j.now = now
	j.mu.Unlock()
}

// RestartSealJob forgets what the job holds in memory, as a restart does.
func RestartSealJob(a *app.App) {
	j := sealJobOf(a)
	j.mu.Lock()
	j.failed, j.pendingSaved, j.pass, j.passUsers = map[int64]bool{}, false, SealCounts{}, map[int64]bool{}
	j.cpFailures, j.retryAt, j.vacFailures, j.vacRetryAt = 0, time.Time{}, 0, time.Time{}
	j.mu.Unlock()
}
