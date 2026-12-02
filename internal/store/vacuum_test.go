package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"testing"
)

// Compact puts SQLite's temporary files (VACUUM's copy of the database) on
// the data volume, and does not start without room for it.
func TestCompactTempDirAndSpace(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	var during string
	beforeVacuum = func() {
		_ = f.s.r.QueryRowContext(ctx, `PRAGMA temp_store_directory`).Scan(&during)
	}
	defer func() { beforeVacuum = nil }()
	if err := f.s.Compact(ctx); err != nil {
		t.Fatal(err)
	}
	if during != f.s.vacuumTempDir() {
		t.Fatalf("temp dir during the VACUUM %q, want %q", during, f.s.vacuumTempDir())
	}
	if fi, err := os.Stat(during); err != nil || !fi.IsDir() {
		t.Fatalf("temp dir: %v", err)
	}
	var after string // no row: SQLite's default
	if err := f.s.w.QueryRowContext(ctx, `PRAGMA temp_store_directory`).Scan(&after); !errors.Is(err, sql.ErrNoRows) || after != "" {
		t.Fatalf("temp dir after Compact %q (want the default): %v", after, err)
	}
	var store int
	if err := f.s.w.QueryRowContext(ctx, `PRAGMA temp_store`).Scan(&store); err != nil || store == 2 {
		t.Fatalf("temp_store %d (2 = memory): %v", store, err)
	}

	defer func(orig func(string) (int64, int64, error)) { freeSpace = orig }(freeSpace)
	freeSpace = func(string) (int64, int64, error) { return 1024, 1 << 40, nil }
	if err := f.s.Compact(ctx); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("Compact without room: %v", err)
	}
}
