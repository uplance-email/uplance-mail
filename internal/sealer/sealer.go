// Package sealer seals the existing mail of users who have a key
// (docs/E2EE.md, stage A): new mail is sealed on arrival, and this job works
// through what was stored before, in small batches, so it never holds up
// deliveries. Only the public key is needed, so it runs whether or not the
// user is logged in.
//
// A message keeps its UID, flags and MODSEQ: mail apps see no change. Once
// the job has sealed something and has no more work it can do (the backlog
// is done, or only blobs that failed are left), the database is checkpointed
// and vacuumed (at most every CompactEvery), so the plaintext pages are gone
// from the file. That "compaction needed" flag and the time of the last run
// are kept in the settings table, so a restart does not lose them.
package sealer

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/store"
)

const (
	// PollInterval is how often an idle job looks for new work.
	PollInterval = 30 * time.Second
	// BatchSize is the number of blobs sealed per user and round; each one
	// is its own short write transaction.
	BatchSize = 25
	// CompactEvery bounds how often the database file is rebuilt.
	CompactEvery = 6 * time.Hour
	// CompactRetry is the wait after a compaction whose WAL checkpoint was
	// kept busy by a reader.
	CompactRetry = 5 * time.Minute
)

// Settings keys (the settings table survives restarts).
const (
	SettingCompactPending = "sealer.compact.pending" // "1": mail was sealed since the last compaction
	SettingCompactLast    = "sealer.compact.last"    // unix ms of the last completed compaction
)

func init() {
	app.Register(app.Module{
		Name: "sealer",
		Start: func(ctx context.Context, a *app.App) error {
			s := New(a.Store, a.Log.With("pkg", "sealer"))
			a.Go("sealer", func() error { s.loop(ctx); return nil })
			return nil
		},
	})
}

// Sealer is the background job. RunOnce is safe for concurrent use (calls
// are serialized).
type Sealer struct {
	st  *store.Store
	log *slog.Logger

	// Pause between two blobs: gives deliveries the writer lock.
	Pause time.Duration
	now   func() time.Time

	mu           sync.Mutex
	failed       map[int64]bool // blob ids that could not be sealed (until restart)
	pendingSaved bool           // SettingCompactPending is known to be set
	retryAt      time.Time      // no compaction before (after a busy checkpoint)
}

// New returns a job for st.
func New(st *store.Store, log *slog.Logger) *Sealer {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Sealer{st: st, log: log, Pause: 20 * time.Millisecond, now: time.Now, failed: map[int64]bool{}}
}

func (s *Sealer) loop(ctx context.Context) {
	for {
		n, err := s.RunOnce(ctx)
		if err != nil && ctx.Err() == nil {
			s.log.Warn("sealing round failed", "err", err)
		}
		wait := PollInterval
		if n > 0 {
			wait = time.Second // more is waiting: keep going, gently
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// RunOnce seals up to BatchSize blobs of every user with a backlog and,
// when a round seals nothing (no more work it can do), compacts the database
// if mail was sealed since the last compaction. It returns the number of
// messages sealed.
func (s *Sealer) RunOnce(ctx context.Context) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	users, err := s.st.UsersToSeal(ctx)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, uid := range users {
		n, err := s.sealUser(ctx, uid)
		total += n
		if err != nil {
			return total, err
		}
	}
	if total == 0 {
		return 0, s.maybeCompact(ctx)
	}
	return total, nil
}

// maybeCompact runs Store.Compact when the persisted flag says it is needed
// and the last run is at least CompactEvery ago.
func (s *Sealer) maybeCompact(ctx context.Context) error {
	now := s.now()
	if now.Before(s.retryAt) {
		return nil
	}
	v, _, err := s.st.GetSetting(ctx, SettingCompactPending)
	if err != nil || v != "1" {
		return err
	}
	lv, _, err := s.st.GetSetting(ctx, SettingCompactLast)
	if err != nil {
		return err
	}
	if ms, _ := strconv.ParseInt(lv, 10, 64); ms > 0 && now.Sub(time.UnixMilli(ms)) < CompactEvery {
		return nil
	}
	if err := s.st.Compact(ctx); err != nil {
		if errors.Is(err, store.ErrCheckpointBusy) {
			s.retryAt = now.Add(CompactRetry)
			s.log.Info("database compaction postponed: a reader kept the checkpoint busy", "retry_in", CompactRetry)
			return nil
		}
		return err
	}
	done := s.now()
	// Last time first: a crash in between leaves the flag set, and the next
	// run comes CompactEvery later.
	if err := s.st.SetSetting(ctx, SettingCompactLast, strconv.FormatInt(done.UnixMilli(), 10)); err != nil {
		return err
	}
	if err := s.st.DeleteSetting(ctx, SettingCompactPending); err != nil {
		return err
	}
	s.pendingSaved = false
	s.log.Info("database compacted after sealing", "took", done.Sub(now).Round(time.Millisecond))
	return nil
}

// markPending persists that a compaction is needed.
func (s *Sealer) markPending(ctx context.Context) error {
	if s.pendingSaved {
		return nil
	}
	if err := s.st.SetSetting(ctx, SettingCompactPending, "1"); err != nil {
		return err
	}
	s.pendingSaved = true
	return nil
}

func (s *Sealer) sealUser(ctx context.Context, userID int64) (int, error) {
	blobs, err := s.st.PlainBlobs(ctx, userID, BatchSize+len(s.failed))
	if err != nil {
		return 0, err
	}
	sealed, tried := 0, 0
	defer func() {
		if sealed > 0 {
			if err := s.markPending(context.WithoutCancel(ctx)); err != nil {
				s.log.Warn("cannot record that the database needs compaction", "err", err)
			}
		}
	}()
	for _, id := range blobs {
		if s.failed[id] || tried >= BatchSize {
			continue
		}
		if err := ctx.Err(); err != nil {
			return sealed, err
		}
		tried++
		n, err := s.st.SealExisting(ctx, userID, id)
		if err != nil {
			if ctx.Err() != nil {
				return sealed, ctx.Err()
			}
			s.failed[id] = true
			s.log.Warn("cannot seal a message; skipped until restart", "user", userID, "blob", id, "err", err)
			continue
		}
		sealed += n
		if s.Pause > 0 {
			select {
			case <-ctx.Done():
				return sealed, ctx.Err()
			case <-time.After(s.Pause):
			}
		}
	}
	if sealed == 0 {
		return 0, nil
	}
	plain, all, err := s.st.SealProgress(ctx, userID)
	if err != nil {
		return sealed, err
	}
	s.log.Info("sealed existing mail", "user", userID, "sealed", sealed, "remaining", plain, "total", all)
	if plain == 0 {
		s.log.Info("all mail of the user is sealed", "user", userID)
	}
	return sealed, nil
}
