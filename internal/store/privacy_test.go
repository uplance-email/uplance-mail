package store

import (
	"bytes"
	"context"
	"database/sql"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"uplancemail/internal/accountnum"
)

// An instance from before core migration 0003: users without account
// numbers, client IP addresses in sessions, app passwords, the audit log,
// the remembered login clients and persistent login buckets. Opening it
// with the current code gives every user a unique account number, drops
// every one of those addresses, and vacuums once so that none of them is
// left anywhere in the database file.
func TestPrivacyMigration(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	const ip = "203.0.113.77"

	// Build the old database by hand: core migrations 0001 and 0002 only.
	core, err := fs.Sub(coreMigrations, "migrations/core")
	if err != nil {
		t.Fatal(err)
	}
	migs, err := loadMigrations("core", core)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "uplancemail.db")
	if _, err := os.Stat(dbPath); err == nil {
		t.Fatal("unexpected existing database")
	}
	old := openRaw(t, dbPath)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := old.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`CREATE TABLE schema_migrations (owner TEXT NOT NULL, version INTEGER NOT NULL, name TEXT NOT NULL,
		checksum TEXT NOT NULL, applied_at INTEGER NOT NULL, PRIMARY KEY (owner, version)) WITHOUT ROWID`)
	for _, m := range migs {
		if m.version > 2 {
			break
		}
		exec(m.sql)
		exec(`INSERT INTO schema_migrations VALUES ('core', ?, ?, ?, 0)`, m.version, m.name, m.checksum)
	}
	exec(`INSERT INTO domains (id, name, kind, verify_token, verified_at, created_at) VALUES (1, 'example.org', 'platform', 'x', 1, 0)`)
	for i, email := range []string{"alice", "bob", "carol"} {
		id := i + 1
		exec(`INSERT INTO users (id, email, password_hash, created_at, updated_at) VALUES (?, ?, 'x', 0, 0)`, id, email+"@example.org")
		exec(`INSERT INTO addresses (domain_id, local_part, kind, user_id, created_at) VALUES (1, ?, 'mailbox', ?, 0)`, email, id)
		exec(`INSERT INTO sessions (id, user_id, csrf_token, created_at, expires_at, last_seen_at, ip, user_agent)
			VALUES (?, ?, 'c', 0, 9999999999999, 0, ?, 'Firefox')`, "s"+email, id, ip)
		exec(`INSERT INTO app_passwords (user_id, name, secret_hash, created_at, last_used_ip) VALUES (?, 'phone', ?, 0, ?)`, id, "h"+email, ip)
		exec(`INSERT INTO audit_log (at, user_id, actor, action, ip) VALUES (0, ?, 'web', 'auth.login', ?)`, id, ip)
		exec(`INSERT INTO auth_known_clients (user_id, client_key, last_at) VALUES (?, ?, 0)`, id, ip)
	}
	exec(`INSERT INTO rate_limit_events (bucket, at) VALUES (?, 0), (?, 0), ('outbound:user:1', 0)`,
		"auth:client:"+ip, "accounts:signup:"+ip)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	if !fileContains(t, dir, ip) {
		t.Fatal("test setup: the old database should contain the address")
	}

	s, err := Open(ctx, Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	users, err := s.ListUsers(ctx)
	if err != nil || len(users) != 3 {
		t.Fatalf("users: %d, %v", len(users), err)
	}
	seen := map[string]bool{}
	for _, u := range users {
		if !accountnum.Valid(u.AccountNumber) || seen[u.AccountNumber] {
			t.Fatalf("user %s: account number %q", u.Email, u.AccountNumber)
		}
		seen[u.AccountNumber] = true
		if !u.AccountNumberConfirmedAt.IsZero() {
			t.Fatalf("user %s: number confirmed by the migration", u.Email)
		}
		got, err := s.UserByAccountNumber(ctx, strings.ToLower(accountnum.Format(u.AccountNumber)))
		if err != nil || got.ID != u.ID {
			t.Fatalf("UserByAccountNumber(%s): %v", u.Email, err)
		}
	}
	// Sessions and app passwords survive, without addresses.
	var n int
	if err := s.Reader().QueryRow(`SELECT (SELECT count(*) FROM sessions) + (SELECT count(*) FROM app_passwords)`).Scan(&n); err != nil || n != 6 {
		t.Fatalf("sessions + app passwords: %d, %v", n, err)
	}
	if err := s.Reader().QueryRow(`SELECT count(*) FROM rate_limit_events`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("rate_limit_events: %d left, want only the outbound one (%v)", n, err)
	}
	for _, col := range [][2]string{{"sessions", "ip"}, {"app_passwords", "last_used_ip"}, {"audit_log", "ip"}} {
		if ok, err := s.hasColumn(ctx, col[0], col[1]); err != nil || ok {
			t.Fatalf("%s.%s still exists (%v)", col[0], col[1], err)
		}
	}
	var vac string
	if err := s.Reader().QueryRow(`SELECT value FROM settings WHERE key = ?`, settingPrivacyVacuum).Scan(&vac); err != nil || vac == "" {
		t.Fatalf("vacuum not recorded: %q %v", vac, err)
	}
	// Numbers are assigned once: a second start keeps them.
	before := map[int64]string{}
	for _, u := range users {
		before[u.ID] = u.AccountNumber
	}
	s.Close()
	if fileContains(t, dir, ip) {
		t.Fatal("the old address is still somewhere in the database files")
	}
	s, err = Open(ctx, Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	users, _ = s.ListUsers(ctx)
	for _, u := range users {
		if before[u.ID] != u.AccountNumber {
			t.Fatalf("user %s: number changed on restart", u.Email)
		}
	}
	// New users get theirs at creation; confirming sticks.
	u, err := s.CreateUser(ctx, CreateUserParams{Email: "dave@example.org", PasswordHash: "x", AllowV1: true})
	if err != nil || !accountnum.Valid(u.AccountNumber) || seen[u.AccountNumber] {
		t.Fatalf("new user: %+v %v", u, err)
	}
	if err := s.ConfirmAccountNumber(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if u, _ = s.UserByID(ctx, u.ID); u.AccountNumberConfirmedAt.IsZero() {
		t.Fatal("confirmation not stored")
	}
	if err := s.ConfirmAccountNumber(ctx, 9999); err == nil {
		t.Fatal("confirming an unknown user succeeded")
	}
}

func openRaw(t *testing.T, path string) *sql.DB {
	t.Helper()
	p := filepath.ToSlash(path)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: p}).String()+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	return db
}

// fileContains reports whether any file of the database (main file, WAL,
// journal) contains s.
func fileContains(t *testing.T, dir, s string) bool {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "uplancemail.db") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte(s)) {
			return true
		}
	}
	return false
}

// hasColumn reports whether table exists and has column.
func (s *Store) hasColumn(ctx context.Context, table, column string) (bool, error) {
	var n int
	err := s.w.QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_info(?) WHERE name = ?`, table, column).Scan(&n)
	return n > 0, err
}
