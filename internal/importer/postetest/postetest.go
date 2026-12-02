// Package postetest builds a synthetic Poste.io data directory (/data) for
// tests: users.db with a plausible schema and Maildirs with flagged messages.
package postetest

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/GehirnInc/crypt/sha512_crypt"
	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

// Passwords of the fixture's mailboxes.
var Passwords = map[string]string{
	"admin@uplance.cloud":    "admin password one",
	"heads@uplance.cloud":    "heads password two",
	"noreply@casacloner.com": "drop password three",
}

// InfoSep separates a Maildir file's unique part from its flags. ":" cannot
// appear in Windows file names; Dovecot then uses "!" (maildir_sep).
var InfoSep = func() string {
	if runtime.GOOS == "windows" {
		return "!"
	}
	return ":"
}()

// Build writes the fixture into dir (the equivalent of /data).
func Build(t testing.TB, dir string) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	sha := func(pw string) string {
		h, err := sha512_crypt.New().Generate([]byte(pw), []byte("$6$Xb7yHn2kQpL0aZ1s"))
		if err != nil {
			t.Fatal(err)
		}
		return "{SHA512-CRYPT}" + h
	}
	bc, err := bcrypt.GenerateFromPassword([]byte(Passwords["heads@uplance.cloud"]), 4)
	if err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`CREATE TABLE domains (name TEXT PRIMARY KEY, created TEXT, forward TEXT)`,
		`INSERT INTO domains (name, created) VALUES ('uplance.cloud', '2024-01-01'), ('casacloner.com', '2024-02-01')`,
		// The users table as a live Poste.io instance has it (columns trimmed to the ones that matter).
		`CREATE TABLE users (address CLOB NOT NULL, username CLOB NOT NULL, password CLOB NOT NULL, home CLOB NOT NULL,
			uid INTEGER NOT NULL DEFAULT 8, gid INTEGER NOT NULL DEFAULT 8, name CLOB DEFAULT NULL, disabled BOOLEAN NOT NULL DEFAULT 0,
			domainAdmin BOOLEAN NOT NULL DEFAULT 0, superAdmin BOOLEAN NOT NULL DEFAULT 0, created DATETIME NOT NULL,
			redirectOnly BOOLEAN DEFAULT NULL, redirectTo CLOB DEFAULT NULL, discard BOOLEAN NOT NULL DEFAULT 0,
			quota BIGINT DEFAULT NULL, domainName CLOB DEFAULT NULL, PRIMARY KEY(address))`,
		`CREATE TABLE aliases (source TEXT, destination TEXT)`,
		`INSERT INTO aliases VALUES ('info@casacloner.com', 'noreply@casacloner.com, owner@example.org')`,
		`CREATE TABLE log (id INTEGER PRIMARY KEY, "from" TEXT, "to" TEXT)`,
		`INSERT INTO log ("from", "to") VALUES ('x@y.z', 'a@b.c')`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	users := []struct {
		addr, pw, name, redirect string
		only, admin, domainAdmin int
		limit                    any
	}{
		{"admin@uplance.cloud", sha(Passwords["admin@uplance.cloud"]), "Admin", "", 0, 1, 1, nil},
		{"heads@uplance.cloud", "{BLF-CRYPT}" + string(bc), "Heads", "", 0, 0, 0, 100},
		{"noreply@casacloner.com", sha(Passwords["noreply@casacloner.com"]), "Drop", "", 0, 0, 1, nil},
		{"privacy@uplance.cloud", sha("unused password"), "", "owner@example.org", 1, 0, 0, nil},
		{"abuse@uplance.cloud", sha("unused password"), "", "owner@example.org", 1, 0, 0, nil},
		{"support@casacloner.com", "{PLAIN}secret", "Support", "", 0, 0, 0, nil},
	}
	for _, u := range users {
		local, domain, _ := strings.Cut(u.addr, "@")
		if _, err := db.Exec(`INSERT INTO users (address, username, domainName, password, name, home, redirectTo, redirectOnly,
			superAdmin, domainAdmin, quota, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '2024-03-01 10:00:00')`,
			u.addr, local, domain, u.pw, u.name, "/data/domains/"+domain+"/"+local, u.redirect, u.only, u.admin, u.domainAdmin, u.limit); err != nil {
			t.Fatal(err)
		}
	}

	base := time.Date(2025, 3, 1, 12, 0, 0, 0, time.UTC)
	admin := filepath.Join(dir, "domains", "uplance.cloud", "admin", "Maildir")
	for _, f := range []string{"", ".Sent", ".Junk", ".Archive.2024", ".&AMQ-rger", ".Trash"} {
		MakeFolder(t, filepath.Join(admin, f))
	}
	if err := os.WriteFile(filepath.Join(admin, "dovecot-keywords"), []byte("0 $Label1\n1 Important\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	AddMessage(t, admin, "", "cur", "1740830400.M1P1.mail", "FSa", "Welcome", base)
	AddMessage(t, admin, "", "new", "1740834000.M2P1.mail", "", "Unread hello", base.Add(time.Hour))
	AddMessage(t, admin, ".Sent", "cur", "1740837600.M3P1.mail", "S", "My reply", base.Add(2*time.Hour))
	AddMessage(t, admin, ".Junk", "cur", "1740841200.M4P1.mail", "S", "Buy now", base.Add(3*time.Hour))
	AddMessage(t, admin, ".Archive.2024", "cur", "1740844800.M5P1.mail", "RS", "Old thread", base.Add(4*time.Hour))
	AddMessage(t, admin, ".&AMQ-rger", "cur", "1740848400.M6P1.mail", "DT", "Ärger", base.Add(5*time.Hour))

	// heads: LAYOUT=fs style home without a Maildir/ subdirectory.
	heads := filepath.Join(dir, "domains", "uplance.cloud", "heads")
	MakeFolder(t, heads)
	MakeFolder(t, filepath.Join(heads, "Projects", "Alpha"))
	AddMessage(t, heads, "", "cur", "1740830401.M7P1.mail", "S", "Heads inbox", base)
	AddMessage(t, heads, "Projects/Alpha", "cur", "1740830402.M8P1.mail", "F", "Alpha plan", base)
	// Too large for a 64 KB limit.
	big := AddMessage(t, heads, "", "cur", "1740830403.M9P1.mail", "S", "Huge", base)
	f, err := os.OpenFile(big, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(strings.Repeat("0123456789abcdef\n", 8000))
	f.Close()
	os.Chtimes(big, base, base)

	drop := filepath.Join(dir, "domains", "casacloner.com", "noreply", "Maildir")
	MakeFolder(t, drop)
	AddMessage(t, drop, "", "cur", "1740830404.M10P1.mail", "S", "Drop mail", base)
}

// MakeFolder creates a Maildir folder (cur, new, tmp).
func MakeFolder(t testing.TB, dir string) {
	t.Helper()
	for _, s := range []string{"cur", "new", "tmp"} {
		if err := os.MkdirAll(filepath.Join(dir, s), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if filepath.Base(dir)[0] == '.' {
		os.WriteFile(filepath.Join(dir, "maildirfolder"), nil, 0o644)
	}
}

// AddMessage writes a message file (LF line endings, as Dovecot stores
// them) with the given mtime and returns its path.
func AddMessage(t testing.TB, root, folder, sub, unique, flags, subject string, date time.Time) string {
	t.Helper()
	body := fmt.Sprintf("From: Sender <sender@example.org>\nTo: someone@uplance.cloud\nSubject: %s\n"+
		"Date: %s\nMessage-ID: <%s@example.org>\n\nHello %s.\n", subject, date.Format(time.RFC1123Z), unique, subject)
	name := unique
	if sub == "cur" {
		name += InfoSep + "2," + flags
	}
	p := filepath.Join(root, filepath.FromSlash(folder), sub, name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, date, date); err != nil {
		t.Fatal(err)
	}
	return p
}
