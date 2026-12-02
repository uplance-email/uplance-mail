package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"sync"
)

//go:embed migrations/core/*.sql
var coreMigrations embed.FS

// Migration convention
//
// Every package that owns tables owns a migration set identified by an owner
// name (lowercase, e.g. "queue"). A set is a flat fs.FS of files named
//
//	NNNN_short_description.sql      (NNNN = 0001, 0002, ... per owner)
//
// Numbers are scoped to the owner, so parallel feature work never collides.
// Sets are applied "core" first, then the other owners alphabetically, each in
// version order; every file runs in its own transaction and is recorded in
// schema_migrations(owner, version). Applied files are immutable: a changed
// checksum or a new file numbered below the highest applied one is an error.
//
// Rules for feature sets: create only tables/indexes/triggers prefixed with
// "<owner>_"; reference core tables by foreign key freely; do not ALTER or
// write core tables (ask core for a new migration instead).

var (
	migMu   sync.Mutex
	migSets = map[string]fs.FS{}
)

var (
	ownerRe = regexp.MustCompile(`^[a-z][a-z0-9]{1,30}$`)
	fileRe  = regexp.MustCompile(`^(\d{4})_[a-z0-9_]+\.sql$`)
)

// RegisterMigrations adds a feature's migration set. Call it from an init
// function (or via app.Register) before the store is opened. It panics on
// misuse, like database/sql.Register.
func RegisterMigrations(owner string, fsys fs.FS) {
	migMu.Lock()
	defer migMu.Unlock()
	if !ownerRe.MatchString(owner) || owner == "core" {
		panic("store: invalid migration owner " + strconv.Quote(owner))
	}
	if _, dup := migSets[owner]; dup {
		panic("store: migrations registered twice for owner " + owner)
	}
	migSets[owner] = fsys
}

type migration struct {
	version  int
	name     string
	sql      string
	checksum string
}

func loadMigrations(owner string, fsys fs.FS) ([]migration, error) {
	ents, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("store: migrations %s: %w", owner, err)
	}
	var out []migration
	seen := map[int]string{}
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		m := fileRe.FindStringSubmatch(e.Name())
		if m == nil {
			return nil, fmt.Errorf("store: migrations %s: bad file name %q (want NNNN_name.sql)", owner, e.Name())
		}
		v, _ := strconv.Atoi(m[1])
		if prev, dup := seen[v]; dup {
			return nil, fmt.Errorf("store: migrations %s: version %04d used by %s and %s", owner, v, prev, e.Name())
		}
		seen[v] = e.Name()
		data, err := fs.ReadFile(fsys, e.Name())
		if err != nil {
			return nil, err
		}
		// Checksums ignore CRLF so a Windows checkout matches a Linux build.
		sum := sha256.Sum256(bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")))
		out = append(out, migration{version: v, name: e.Name(), sql: string(data), checksum: hex.EncodeToString(sum[:])})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	return out, nil
}

func (s *Store) migrate(ctx context.Context) error {
	core, err := fs.Sub(coreMigrations, "migrations/core")
	if err != nil {
		return err
	}
	migMu.Lock()
	owners := make([]string, 0, len(migSets))
	sets := map[string]fs.FS{"core": core}
	for o, f := range migSets {
		owners = append(owners, o)
		sets[o] = f
	}
	migMu.Unlock()
	sort.Strings(owners)
	owners = append([]string{"core"}, owners...)

	s.wmu.Lock()
	defer s.wmu.Unlock()
	if _, err := s.w.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		owner      TEXT    NOT NULL,
		version    INTEGER NOT NULL,
		name       TEXT    NOT NULL,
		checksum   TEXT    NOT NULL,
		applied_at INTEGER NOT NULL,
		PRIMARY KEY (owner, version)
	) WITHOUT ROWID`); err != nil {
		return fmt.Errorf("store: migrate: %w", err)
	}
	var appliedBefore int
	if err := s.w.QueryRowContext(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&appliedBefore); err != nil {
		return fmt.Errorf("store: migrate: %w", err)
	}

	for _, owner := range owners {
		migs, err := loadMigrations(owner, sets[owner])
		if err != nil {
			return err
		}
		applied := map[int]string{}
		maxApplied := 0
		rows, err := s.w.QueryContext(ctx, `SELECT version, checksum FROM schema_migrations WHERE owner = ?`, owner)
		if err != nil {
			return fmt.Errorf("store: migrate: %w", err)
		}
		for rows.Next() {
			var v int
			var sum string
			if err := rows.Scan(&v, &sum); err != nil {
				rows.Close()
				return err
			}
			applied[v] = sum
			maxApplied = max(maxApplied, v)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, m := range migs {
			if sum, ok := applied[m.version]; ok {
				if sum != m.checksum {
					return fmt.Errorf("store: migration %s/%s was modified after being applied; "+
						"add a new migration instead (in dev: delete the data dir)", owner, m.name)
				}
				continue
			}
			if m.version < maxApplied {
				return fmt.Errorf("store: migration %s/%s is numbered below already applied version %04d", owner, m.name, maxApplied)
			}
			if _, err := s.writeLocked(ctx, func(tx *Tx) error {
				if _, err := tx.ExecContext(ctx, m.sql); err != nil {
					return fmt.Errorf("store: migration %s/%s: %w", owner, m.name, err)
				}
				_, err := tx.ExecContext(ctx,
					`INSERT INTO schema_migrations (owner, version, name, checksum, applied_at) VALUES (?, ?, ?, ?, ?)`,
					owner, m.version, m.name, m.checksum, tx.Now())
				return err
			}); err != nil {
				return err
			}
			s.log.Info("applied migration", "owner", owner, "file", m.name)
		}
	}
	return s.postMigrate(ctx, appliedBefore == 0)
}
