// Package backup makes automatic, encrypted, off-site backups of the data
// directory to an S3-compatible bucket (e.g. Garage, path-style).
// Owner: the backup feature, together with web/src/features/admin/backup
// and docs/BACKUP.md (setup and restore runbook).
//
// One run = one archive object <prefix><UTC time>-<host>.tar.gz.age:
// a tar stream (database snapshot made with VACUUM INTO, message blobs,
// ACME and other files of the data directory) → gzip → age encryption →
// streamed multipart upload, then <same>.manifest.json, then retention
// pruning (daily / weekly / monthly). Only the database snapshot is ever
// written to disk (<data>/backup/tmp); nothing is uploaded unencrypted, and
// while the configuration is incomplete backups are disabled.
//
// Runs happen daily at UPLANCEMAIL_BACKUP_SCHEDULE (server time), on demand
// from the admin UI, or from the CLI ("uplancemail backup run|list|restore").
// Each is recorded in backup_runs; the outcome is published to every admin
// as "backup.succeeded" / "backup.failed". The archive is produced on its
// own goroutine on a niced, idle-I/O thread; no store lock is held while
// uploading (the snapshot holds only a SQLite read transaction).
//
// Routes (admin):
//
//	GET  /api/admin/backup          configuration summary (no secrets), state, next run, last runs
//	POST /api/admin/backup/run      start a backup now (202; 409 running / not_configured)
//	GET  /api/admin/backup/remote   archives in the bucket, newest first
//
// Environment: UPLANCEMAIL_BACKUP_S3_ENDPOINT, _S3_BUCKET, _S3_ACCESS_KEY,
// _S3_SECRET_KEY, _S3_REGION, _S3_PATH_STYLE (true), _S3_PREFIX
// ("uplance-mail/"), UPLANCEMAIL_BACKUP_AGE_RECIPIENTS (age public keys,
// comma separated) or UPLANCEMAIL_BACKUP_PASSPHRASE (age scrypt),
// UPLANCEMAIL_BACKUP_SCHEDULE (HH:MM, default 03:30, or "off"),
// UPLANCEMAIL_BACKUP_KEEP_DAILY (7), _KEEP_WEEKLY (4), _KEEP_MONTHLY (6).
package backup

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/config"
	"uplancemail/internal/events"
	"uplancemail/internal/store"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Bus events, published to every admin.
const (
	EventSucceeded events.Type = "backup.succeeded"
	EventFailed    events.Type = "backup.failed"
)

// Run triggers.
const (
	TriggerSchedule = "schedule"
	TriggerAdmin    = "admin"
	TriggerCLI      = "cli"
)

// testBucket, when set by tests, replaces the S3 bucket (even offline).
var testBucket Bucket

func init() {
	var svc *Service
	app.Register(app.Module{
		Name:       "backup",
		Migrations: app.SubFS(migrationsFS, "migrations"),
		Init: func(a *app.App) error {
			svc = New(a.Cfg, a.Store, a.Bus, a.Log.With("module", "backup"))
			svc.routes(a)
			return nil
		},
		Start: func(ctx context.Context, a *app.App) error {
			svc.ctx, svc.cancel = context.WithCancel(ctx)
			svc.recoverStale(ctx)
			if svc.cfg.Ready() && !svc.cfg.ScheduleOff && svc.bucket != nil {
				a.Go("backup-schedule", func() error { svc.loop(svc.ctx); return nil })
			} else if !svc.cfg.Ready() {
				svc.log.Info("backups disabled: not configured", "missing", svc.cfg.Missing, "problems", svc.cfg.Problems)
			}
			return nil
		},
		Stop: func(ctx context.Context) error {
			if svc.cancel != nil {
				svc.cancel()
			}
			done := make(chan struct{})
			go func() { svc.wg.Wait(); close(done) }()
			select {
			case <-done:
			case <-ctx.Done():
			}
			return nil
		},
	})
}

// Service runs backups and records them.
type Service struct {
	cfg     Config
	st      *store.Store
	bus     *events.Bus
	log     *slog.Logger
	bucket  Bucket // nil when not configured (or offline)
	bErr    error  // why bucket is nil, if configured
	dataDir string
	host    string
	now     func() time.Time
	getenv  func(string) string

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu      sync.Mutex
	running *Run
}

// New builds the service from the configuration. bus may be nil (CLI).
func New(c *config.Config, st *store.Store, bus *events.Bus, log *slog.Logger) *Service {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &Service{cfg: LoadConfig(c.Getenv), st: st, bus: bus, log: log, dataDir: c.DataDir, host: c.Hostname,
		now: time.Now, ctx: context.Background(), getenv: c.Getenv}
	if s.host == "" || s.host == "localhost" {
		if h, err := os.Hostname(); err == nil {
			s.host = h
		}
	}
	if s.cfg.Ready() {
		s.bucket, s.bErr = Open(s.cfg, c.Offline())
	}
	return s
}

// Open returns the configured bucket (the test bucket, when one is set).
// Offline (UPLANCEMAIL_OFFLINE=1) there is no bucket.
func Open(c Config, offline bool) (Bucket, error) {
	switch {
	case testBucket != nil:
		return testBucket, nil
	case !c.Ready():
		return nil, ErrNotConfigured
	case offline:
		return nil, errors.New("backup: offline mode (UPLANCEMAIL_OFFLINE=1)")
	}
	return OpenBucket(c)
}

// UseBucketForTests makes Open return b until the returned func is called.
func UseBucketForTests(b Bucket) (restore func()) {
	testBucket = b
	return func() { testBucket = nil }
}

// Config returns the parsed configuration.
func (s *Service) Config() Config { return s.cfg }

// Bucket returns the bucket, or an error saying why there is none.
func (s *Service) Bucket() (Bucket, error) {
	if !s.cfg.Ready() {
		return nil, ErrNotConfigured
	}
	if s.bucket == nil {
		return nil, s.bErr
	}
	return s.bucket, nil
}

func (s *Service) runner() *Runner {
	return &Runner{Cfg: s.cfg, Bucket: s.bucket, DataDir: s.dataDir, Host: s.host, Version: Version(), Log: s.log, Now: s.now}
}

// Version is the build's version (app.Version): the release tag, else the
// VCS revision (12 chars) or "dev".
func Version() string { return app.Version() }

// ErrRunning is returned when a backup is already running in this process.
var ErrRunning = errors.New("backup: a backup is already running")

// begin claims the single run slot and records the run.
func (s *Service) begin(ctx context.Context, trigger, actor string) (*Run, error) {
	if _, err := s.Bucket(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running != nil {
		return nil, ErrRunning
	}
	r := &Run{Trigger: trigger, Actor: actor, Status: StatusRunning, StartedAt: s.now().UTC().Truncate(time.Millisecond)}
	if err := s.insertRun(ctx, r); err != nil {
		return nil, err
	}
	s.running = r
	return r, nil
}

// RunNow makes a backup synchronously (scheduler, CLI).
func (s *Service) RunNow(ctx context.Context, trigger, actor string) (*Run, error) {
	r, err := s.begin(ctx, trigger, actor)
	if err != nil {
		return nil, err
	}
	return s.execute(ctx, r)
}

// StartRun starts a backup in the background (admin "Back up now").
func (s *Service) StartRun(trigger, actor string) (*Run, error) {
	r, err := s.begin(s.ctx, trigger, actor)
	if err != nil {
		return nil, err
	}
	cp := *r
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		_, _ = s.execute(s.ctx, r)
	}()
	return &cp, nil
}

func (s *Service) execute(ctx context.Context, r *Run) (*Run, error) {
	res, err := s.runner().Run(ctx)
	fin := s.now().UTC().Truncate(time.Millisecond)
	r.FinishedAt = &fin
	if err != nil {
		r.Status, r.Error = StatusFailed, err.Error()
	} else {
		r.Status, r.Key, r.Warning = StatusOK, res.Key, res.Warning
		r.Bytes, r.RawBytes, r.ArchiveSHA256 = res.Manifest.ArchiveBytes, res.Manifest.RawBytes, res.Manifest.ArchiveSHA256
		r.Objects, r.Blobs, r.Pruned = res.Manifest.Files, res.Manifest.Blobs, len(res.Pruned)
	}
	// Record even if ctx was cancelled (shutdown) so the row is not left running.
	if uerr := s.finishRun(context.WithoutCancel(ctx), r); uerr != nil {
		s.log.Warn("backup: cannot record run", "err", uerr)
	}
	s.mu.Lock()
	s.running = nil
	s.mu.Unlock()
	if err != nil {
		s.log.Error("backup failed", "trigger", r.Trigger, "err", err)
		s.notify(context.WithoutCancel(ctx), EventFailed, r)
		return r, err
	}
	s.notify(ctx, EventSucceeded, r)
	return r, nil
}

// Running returns a copy of the run in progress, or nil.
func (s *Service) Running() *Run {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running == nil {
		return nil
	}
	cp := *s.running
	return &cp
}

// notify publishes ev to every admin.
func (s *Service) notify(ctx context.Context, typ events.Type, r *Run) {
	if s.bus == nil || s.st == nil {
		return
	}
	users, err := s.st.ListUsers(ctx)
	if err != nil {
		s.log.Warn("backup: cannot list admins for notification", "err", err)
		return
	}
	// archiveSha256 is what "backup restore -sha256" checks the archive against.
	data := map[string]any{"runId": r.ID, "key": r.Key, "bytes": r.Bytes, "archiveSha256": r.ArchiveSHA256, "error": r.Error}
	var evs []events.Event
	for _, u := range users {
		if u.IsAdmin {
			evs = append(evs, events.Event{Type: typ, UserID: u.ID, Data: data})
		}
	}
	if len(evs) > 0 {
		s.bus.Publish(evs...)
	}
}

// loop runs a backup every day at the configured time.
func (s *Service) loop(ctx context.Context) {
	for {
		next := s.cfg.NextRun(s.now())
		t := time.NewTimer(time.Until(next))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		if _, err := s.RunNow(ctx, TriggerSchedule, ""); errors.Is(err, ErrRunning) {
			s.log.Info("backup: scheduled run skipped, one is already running")
		}
	}
}

// ---------------------------------------------------------------- runs table

// Run statuses.
const (
	StatusRunning = "running"
	StatusOK      = "ok"
	StatusFailed  = "failed"
)

// Run is one row of backup_runs.
type Run struct {
	ID         int64      `json:"id"`
	Trigger    string     `json:"trigger"`
	Actor      string     `json:"actor"`
	Status     string     `json:"status"`
	StartedAt  time.Time  `json:"startedAt"`
	FinishedAt *time.Time `json:"finishedAt"`
	Key        string     `json:"key"`
	Bytes      int64      `json:"bytes"`
	RawBytes   int64      `json:"rawBytes"`
	Objects    int        `json:"objects"`
	Blobs      int        `json:"blobs"`
	Pruned     int        `json:"pruned"`
	Error      string     `json:"error"`
	Warning    string     `json:"warning"`

	ArchiveSHA256 string `json:"archiveSha256"` // of the uploaded (encrypted) archive
}

// keepRuns is how many rows backup_runs keeps.
const keepRuns = 500

func (s *Service) insertRun(ctx context.Context, r *Run) error {
	if s.st == nil {
		return nil
	}
	return s.st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO backup_runs (trigger, actor, status, started_at) VALUES (?, ?, ?, ?)`,
			r.Trigger, r.Actor, r.Status, r.StartedAt.UnixMilli())
		if err != nil {
			return err
		}
		r.ID, err = res.LastInsertId()
		return err
	})
}

func (s *Service) finishRun(ctx context.Context, r *Run) error {
	if s.st == nil {
		return nil
	}
	return s.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE backup_runs SET status = ?, finished_at = ?, object_key = ?, bytes = ?, raw_bytes = ?,
			objects = ?, blobs = ?, pruned = ?, error = ?, warning = ?, archive_sha256 = ? WHERE id = ?`,
			r.Status, r.FinishedAt.UnixMilli(), r.Key, r.Bytes, r.RawBytes, r.Objects, r.Blobs, r.Pruned, r.Error, r.Warning, r.ArchiveSHA256, r.ID)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM backup_runs WHERE id <= ?`, r.ID-keepRuns)
		return err
	})
}

// recoverStale marks runs this server left 'running' (crash, kill) failed.
// CLI runs are left alone: they may be running in another process.
func (s *Service) recoverStale(ctx context.Context) {
	if s.st == nil {
		return
	}
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE backup_runs SET status = 'failed', finished_at = ?, error = 'interrupted: the server stopped during the backup'
			WHERE status = 'running' AND trigger != 'cli'`, tx.Now())
		return err
	})
	if err != nil {
		s.log.Warn("backup: cannot recover stale runs", "err", err)
	}
}

// Runs returns the latest runs, newest first.
func (s *Service) Runs(ctx context.Context, limit int) ([]Run, error) {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT id, trigger, actor, status, started_at, finished_at, object_key, bytes,
		raw_bytes, objects, blobs, pruned, error, warning, archive_sha256 FROM backup_runs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Run{}
	for rows.Next() {
		var r Run
		var started, finished int64
		if err := rows.Scan(&r.ID, &r.Trigger, &r.Actor, &r.Status, &started, &finished, &r.Key, &r.Bytes,
			&r.RawBytes, &r.Objects, &r.Blobs, &r.Pruned, &r.Error, &r.Warning, &r.ArchiveSHA256); err != nil {
			return nil, err
		}
		r.StartedAt = time.UnixMilli(started).UTC()
		if finished > 0 {
			t := time.UnixMilli(finished).UTC()
			r.FinishedAt = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// lastSuccess is the start of the newest successful run.
func (s *Service) lastSuccess(ctx context.Context) (*time.Time, error) {
	var ms int64
	err := s.st.Reader().QueryRowContext(ctx, `SELECT started_at FROM backup_runs WHERE status = 'ok' ORDER BY id DESC LIMIT 1`).Scan(&ms)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("backup: %w", err)
	}
	t := time.UnixMilli(ms).UTC()
	return &t, nil
}
