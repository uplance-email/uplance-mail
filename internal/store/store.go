// Package store is the single owner of persistent state: the SQLite metadata
// database and the on-disk blob store.
//
// Concurrency model: one writer connection guarded by a mutex (all writes go
// through Store.Write, which also serializes blob file creation/removal), and
// a pool of read-only connections (WAL, so readers never block the writer).
//
// Feature packages add their own tables through RegisterMigrations and access
// them with Store.Write (a *Tx) and Store.Reader; they never write to core
// tables directly — use the typed methods so UID/MODSEQ, counters, blob
// refcounts and events stay consistent.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"

	"uplancemail/internal/blob"
	"uplancemail/internal/events"
)

// Sentinel errors. Compare with errors.Is.
var (
	ErrNotFound      = errors.New("store: not found")
	ErrExists        = errors.New("store: already exists")
	ErrQuotaExceeded = errors.New("store: quota exceeded")
	ErrInvalid       = errors.New("store: invalid argument")
	// ErrAuthV2: a v1 password hash was to be stored for an account on
	// sign-in v2 (docs/E2EE.md). That would be a downgrade, so it is refused.
	ErrAuthV2 = errors.New("store: the account signs in with v2")
)

// Options configures Open.
type Options struct {
	Dir             string           // data directory; holds uplancemail.db and blobs/
	Bus             events.Publisher // optional; receives events after commit
	Logger          *slog.Logger     // optional
	MaxMessageBytes int64            // limit enforced by PrepareMessage; 0 = unlimited
	// SpoolDir stages incoming plaintext outside the data volume (RAM on the
	// production host). "" = $UPLANCEMAIL_SPOOL_DIR, else DefaultSpoolDir.
	SpoolDir string
}

// DefaultSpoolDir is the spool used when neither Options.SpoolDir nor
// $UPLANCEMAIL_SPOOL_DIR is set: under the OS temp dir, which is RAM on the
// RAM-only host.
func DefaultSpoolDir() string { return filepath.Join(os.TempDir(), "uplancemail-spool") }

// Store is safe for concurrent use.
type Store struct {
	w, r   *sql.DB
	wmu    sync.Mutex // held for the whole of every write transaction
	blobs  *blob.Store
	bus    events.Publisher
	log    *slog.Logger
	maxMsg int64
	now    func() time.Time
	dir    string                            // the data directory (absolute), where the database lives
	pairs  atomic.Pointer[map[string]string] // paired platform domains (paired.go)
}

// Open opens (creating if necessary) the database under opts.Dir and applies
// all registered migrations.
func Open(ctx context.Context, opts Options) (*Store, error) {
	if opts.Dir == "" {
		return nil, fmt.Errorf("%w: empty data dir", ErrInvalid)
	}
	dir, err := filepath.Abs(opts.Dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	spool := opts.SpoolDir
	if spool == "" {
		spool = os.Getenv("UPLANCEMAIL_SPOOL_DIR")
	}
	if spool == "" {
		spool = DefaultSpoolDir()
	}
	bs, err := blob.OpenSpool(dir, spool)
	if err != nil {
		return nil, err
	}
	s := &Store{blobs: bs, bus: opts.Bus, log: opts.Logger, maxMsg: opts.MaxMessageBytes, now: time.Now, dir: dir}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}

	dbPath := filepath.ToSlash(filepath.Join(dir, "uplancemail.db"))
	if !strings.HasPrefix(dbPath, "/") {
		dbPath = "/" + dbPath // C:/x -> /C:/x (SQLite URI form on Windows)
	}
	base := (&url.URL{Scheme: "file", Path: dbPath}).String()
	// secure_delete: content SQLite frees (deleted rows, dropped columns) is
	// overwritten with zeros instead of lingering in free pages of the file.
	common := "_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)&_pragma=secure_delete(1)"

	s.w, err = sql.Open("sqlite", base+"?"+common+"&_pragma=journal_mode(WAL)&_txlock=immediate")
	if err != nil {
		return nil, fmt.Errorf("store: open: %w", err)
	}
	s.w.SetMaxOpenConns(1)
	if err := s.w.PingContext(ctx); err != nil {
		s.w.Close()
		return nil, fmt.Errorf("store: open %s: %w", dbPath, err)
	}
	if err := s.migrate(ctx); err != nil {
		s.w.Close()
		return nil, err
	}

	s.r, err = sql.Open("sqlite", base+"?"+common+"&_pragma=query_only(1)")
	if err != nil {
		s.w.Close()
		return nil, fmt.Errorf("store: open reader: %w", err)
	}
	s.r.SetMaxOpenConns(8)
	s.r.SetMaxIdleConns(8)
	if err := s.r.PingContext(ctx); err != nil {
		s.Close()
		return nil, fmt.Errorf("store: open reader: %w", err)
	}
	return s, nil
}

// Close releases the database handles.
func (s *Store) Close() error {
	var err error
	if s.r != nil {
		err = s.r.Close()
	}
	if werr := s.w.Close(); err == nil {
		err = werr
	}
	return err
}

// Reader returns the read-only connection pool, for feature packages that
// query their own tables. Writes through it fail (query_only).
func (s *Store) Reader() *sql.DB { return s.r }

// Blobs exposes the blob store for reading committed blobs.
func (s *Store) Blobs() *blob.Store { return s.blobs }

// Tx is a write transaction. Core mutations are methods on *Tx so feature
// packages can compose them atomically with writes to their own tables.
type Tx struct {
	*sql.Tx
	s      *Store
	events []events.Event
	sweep  bool     // some statement may have dropped a blob refcount to zero
	done   []func() // run after a successful commit, still under the writer lock
}

// after runs fn once the transaction has committed.
func (tx *Tx) after(fn func()) { tx.done = append(tx.done, fn) }

// Now returns the transaction's clock reading in unix milliseconds.
func (tx *Tx) Now() int64 { return tx.s.now().UnixMilli() }

// Emit queues an event to be published if and when the transaction commits.
func (tx *Tx) Emit(ev events.Event) { tx.events = append(tx.events, ev) }

// Write runs fn inside the single write transaction. If fn returns an error
// the transaction is rolled back and the error returned unchanged. Events
// queued with Emit are published after a successful commit.
//
// fn must not call Store methods that write (deadlock) and should not do slow
// I/O: every other writer waits.
func (s *Store) Write(ctx context.Context, fn func(tx *Tx) error) error {
	evs, err := s.lockedWrite(ctx, fn)
	if err == nil && s.bus != nil && len(evs) > 0 {
		s.bus.Publish(evs...)
	}
	return err
}

// lockedWrite runs writeLocked under the writer lock. The lock is released
// by defer: if fn panics (and a caller up the stack recovers, as the HTTP
// layer does) the transaction is rolled back and the store stays usable.
func (s *Store) lockedWrite(ctx context.Context, fn func(tx *Tx) error) ([]events.Event, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return s.writeLocked(ctx, fn)
}

func (s *Store) writeLocked(ctx context.Context, fn func(tx *Tx) error) (evs []events.Event, err error) {
	sqlTx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("store: begin: %w", err)
	}
	tx := &Tx{Tx: sqlTx, s: s}
	committed := false
	defer func() {
		if !committed {
			sqlTx.Rollback()
		}
	}()
	if err := fn(tx); err != nil {
		return nil, err
	}
	var dead []string
	if tx.sweep {
		if dead, err = tx.sweepBlobs(ctx); err != nil {
			return nil, err
		}
	}
	if err := sqlTx.Commit(); err != nil {
		return nil, fmt.Errorf("store: commit: %w", err)
	}
	committed = true
	for _, fn := range tx.done {
		fn()
	}
	// Still under wmu: nobody can re-create these blobs concurrently.
	for _, h := range dead {
		if err := s.blobs.Remove(h); err != nil {
			s.log.Warn("blob remove failed; GC will retry", "hash", h, "err", err)
		}
	}
	return tx.events, nil
}

// sweepBlobs deletes blob rows (and their FTS rows) whose refcount reached
// zero and returns their hashes so the files can be removed after commit.
func (tx *Tx) sweepBlobs(ctx context.Context) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, hash, fts FROM blobs WHERE refcount <= 0`)
	if err != nil {
		return nil, fmt.Errorf("store: sweep blobs: %w", err)
	}
	var ids []int64
	var hashes []string
	indexed := map[int64]bool{}
	for rows.Next() {
		var id int64
		var h string
		var fts bool
		if err := rows.Scan(&id, &h, &fts); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
		hashes = append(hashes, h)
		indexed[id] = fts
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for _, id := range ids {
		if indexed[id] {
			if _, err := tx.ExecContext(ctx, `DELETE FROM message_fts WHERE rowid = ?`, id); err != nil {
				return nil, fmt.Errorf("store: sweep fts: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM blobs WHERE id = ?`, id); err != nil {
			return nil, fmt.Errorf("store: sweep blobs: %w", err)
		}
	}
	return hashes, nil
}

// GCBlobs removes blob files that have no row (leftovers of rolled-back
// transactions or crashes) and stale staging files.
//
// Why this cannot race an append of identical content: a blob file is only
// ever created inside a write transaction, under the writer lock, by the same
// transaction that inserts (or finds) its row. GC decides and deletes per file
// under that lock, so "file without row" means no transaction is using it;
// and a Prepared that is still alive re-links the file on its next Commit.
// The lock is taken per file, so writers are never blocked for long.
func (s *Store) GCBlobs(ctx context.Context) (removed int, err error) {
	if n, err := s.blobs.CleanTemp(24 * time.Hour); err == nil {
		removed += n
	}
	// Rows at refcount 0 can only exist if a feature released a blob outside
	// a sweeping transaction; collect them too.
	if _, err = s.lockedWrite(ctx, func(tx *Tx) error { tx.sweep = true; return nil }); err != nil {
		return removed, err
	}
	err = s.blobs.Walk(func(hash string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Cheap unlocked pre-check; the common case is "row exists".
		var one int
		err := s.r.QueryRowContext(ctx, `SELECT 1 FROM blobs WHERE hash = ?`, hash).Scan(&one)
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		s.wmu.Lock()
		defer s.wmu.Unlock()
		err = s.w.QueryRowContext(ctx, `SELECT 1 FROM blobs WHERE hash = ?`, hash).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			if s.blobs.Remove(hash) == nil {
				removed++
			}
			return nil
		}
		return err
	})
	return removed, err
}

// ---- small helpers shared by the query files ----

type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func isUniqueViolation(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func msTime(ms int64) time.Time {
	if ms == 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms)
}

func timeMS(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}
