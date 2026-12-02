package importer

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/auth"
	"uplancemail/internal/domains"
	"uplancemail/internal/importer/postetest"
	"uplancemail/internal/store"
)

func openStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), store.Options{Dir: t.TempDir(), MaxMessageBytes: 64 << 10})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func source(t *testing.T, dir string) *Source {
	t.Helper()
	src, err := OpenSource(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	return src
}

func runImport(t *testing.T, st *store.Store, dir string, dry bool) *Report {
	t.Helper()
	rep, err := Run(context.Background(), st, source(t, dir), Options{DryRun: dry, Messages: true, DKIM: true, MaxMessageBytes: 64 << 10})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	rep.Print(&buf)
	t.Log(buf.String())
	return rep
}

func TestParsing(t *testing.T) {
	if got := decodeMUTF7("&AMQ-rger"); got != "Ärger" {
		t.Errorf("mutf7: %q", got)
	}
	if got := decodeMUTF7("Entw&APw-rfe &- x"); got != "Entwürfe & x" {
		t.Errorf("mutf7: %q", got)
	}
	f, kw := ParseFlags("DFPRSTab", map[byte]string{'a': "$Label1"})
	if f != store.FlagDraft|store.FlagFlagged|store.FlagAnswered|store.FlagSeen|store.FlagDeleted ||
		!slices.Equal(kw, []string{"$Forwarded", "$Label1"}) {
		t.Errorf("flags %b %v", f, kw)
	}
	if k, fl := splitInfo("1700000000.M1P2.host,S=123,W=130:2,RS"); k != "1700000000.M1P2.host,S=123,W=130" || fl != "RS" {
		t.Errorf("splitInfo %q %q", k, fl)
	}
	if got := splitTargets(`["A@x.io", "b@y.io"]`); !slices.Equal(got, []string{"a@x.io", "b@y.io"}) {
		t.Errorf("targets %v", got)
	}
	if got := splitTargets("a@x.io,\nb@y.io c@z.io"); len(got) != 3 {
		t.Errorf("targets %v", got)
	}
	ft := time.Unix(1700000000, 0)
	if d := internalDate("1700000000.x", ft.Add(-48*time.Hour)); !d.Equal(ft.Add(-48 * time.Hour)) {
		t.Errorf("mtime (APPENDed old mail) should win: %v", d)
	}
	if d := internalDate("1700000000.x", time.Now()); !d.Equal(ft) {
		t.Errorf("copied file (fresh mtime) should use the file name: %v", d)
	}
	var out bytes.Buffer
	io.Copy(&out, newCRLFReader(strings.NewReader("a\nb\r\nc\n")))
	if out.String() != "a\r\nb\r\nc\r\n" {
		t.Errorf("crlf: %q", out.String())
	}
	if HashScheme("{SHA512-CRYPT}$6$salt$hash") != "{SHA512-CRYPT}$6$" || HashScheme("$2y$10$abc") != "$2y$" {
		t.Error("HashScheme")
	}
}

func TestInspect(t *testing.T) {
	dir := t.TempDir()
	postetest.Build(t, dir)
	var buf bytes.Buffer
	if err := Inspect(context.Background(), dir, &buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	t.Log(out)
	for _, want := range []string{"users (6 rows)", "redirectTo    redirectTo", "redirectOnly  redirectOnly", "{SHA512-CRYPT}$6$", "{BLF-CRYPT}$2a$",
		"forward-only", `".&AMQ-rger"`, "Ärger", "Archive/2024 [archive]", "Projects/Alpha", "layout fs", "info@casacloner.com ->"} {
		if !strings.Contains(out, want) {
			t.Errorf("inspect output lacks %q", want)
		}
	}
	if strings.Contains(out, "Xb7yHn2kQpL0aZ1s") {
		t.Error("inspect printed a password hash")
	}
}

func TestImport(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	postetest.Build(t, dir)
	st := openStore(t)

	// Dry run: a full report, no changes.
	rep := runImport(t, st, dir, true)
	if rep.UsersCreated != 4 || rep.AddressesCreated != 3 || rep.MsgImported != 9 || rep.MsgTooLarge != 1 {
		t.Fatalf("dry run: %+v", rep)
	}
	if us, _ := st.ListUsers(ctx); len(us) != 0 {
		t.Fatalf("dry run created users")
	}
	if ds, _ := st.ListDomains(ctx, 0); len(ds) != 0 {
		t.Fatalf("dry run created domains")
	}

	rep = runImport(t, st, dir, false)
	if rep.UsersCreated != 4 || rep.AddressesCreated != 3 || rep.MsgImported != 9 || rep.MsgTooLarge != 1 || rep.MsgFailed != 0 {
		t.Fatalf("import: %+v", rep)
	}
	for _, d := range []string{"uplance.cloud", "casacloner.com"} {
		dom, err := st.DomainByName(ctx, d)
		if err != nil || dom.Kind != store.DomainPlatform || !dom.Verified() || dom.DKIMPrivateKey == "" {
			t.Fatalf("domain %s: %+v %v", d, dom, err)
		}
	}
	user := func(email string) *store.User {
		t.Helper()
		u, err := st.UserByEmail(ctx, email)
		if err != nil {
			t.Fatalf("%s: %v", email, err)
		}
		return u
	}
	admin, heads, drop := user("admin@uplance.cloud"), user("heads@uplance.cloud"), user("noreply@casacloner.com")
	// A Poste.io superadmin is never made an administrator: only the owner
	// gives that role (internal/admin, roles.go), and the report says so.
	if admin.IsAdmin || admin.StaffRole != "" || heads.IsAdmin || drop.DisplayName != "Drop" || heads.QuotaBytes != 100<<20 {
		t.Fatalf("user attributes: admin=%v heads=%+v drop=%q", admin.IsAdmin, heads, drop.DisplayName)
	}
	if strings.HasPrefix(admin.PasswordHash, "{") || !strings.HasPrefix(admin.PasswordHash, "$6$") || !strings.HasPrefix(heads.PasswordHash, "$2") {
		t.Fatalf("hashes not imported verbatim: %q %q", admin.PasswordHash, heads.PasswordHash)
	}
	if admin.AuthVersion != 1 || heads.AuthVersion != 1 {
		t.Fatal("imported hashes must stay sign-in v1 (mail apps keep their password)")
	}
	// No supported hash: an account waiting for its setup link, never a
	// random v1 hash.
	if sup := user("support@casacloner.com"); !sup.SetupPending() || sup.AuthVersion != 2 || sup.PasswordHash != "" {
		t.Fatalf("unsupported hash: %+v", sup)
	}
	if !strings.Contains(reportText(rep), "admin@uplance.cloud: created (password {SHA512-CRYPT}$6$; Poste.io superadmin: NOT made an administrator") {
		t.Errorf("report does not name the superadmin:\n%s", reportText(rep))
	}

	// Forwards.
	a, _, err := st.LookupAddress(ctx, "privacy@uplance.cloud")
	if err != nil || a.UserID != 0 || !slices.Equal(a.Forwards, []string{"owner@example.org"}) {
		t.Fatalf("privacy: %+v %v", a, err)
	}
	a, _, err = st.LookupAddress(ctx, "info@casacloner.com")
	if err != nil || a.UserID != drop.ID || !slices.Equal(a.Forwards, []string{"owner@example.org"}) {
		t.Fatalf("info: %+v %v", a, err)
	}

	// Mail.
	boxes, err := st.ListMailboxes(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]*store.Mailbox{}
	for _, mb := range boxes {
		byName[mb.Name] = mb
	}
	for name, n := range map[string]int{"INBOX": 2, "Sent": 1, "Junk": 1, "Archive/2024": 1, "Ärger": 1, "Trash": 0} {
		if mb := byName[name]; mb == nil || mb.Total != n {
			t.Errorf("admin mailbox %s: %+v, want %d messages", name, mb, n)
		}
	}
	msgs, err := st.ListMessages(ctx, store.ListParams{MailboxID: byName["INBOX"].ID})
	if err != nil || len(msgs) != 2 {
		t.Fatalf("inbox: %v %v", msgs, err)
	}
	base := time.Date(2025, 3, 1, 12, 0, 0, 0, time.UTC)
	for _, m := range msgs {
		switch m.Subject {
		case "Welcome":
			if m.Flags != store.FlagSeen|store.FlagFlagged || !slices.Equal(m.Keywords, []string{"$Label1"}) || !m.InternalDate.Equal(base) {
				t.Errorf("Welcome: flags %b kw %v date %v", m.Flags, m.Keywords, m.InternalDate)
			}
			f, err := st.OpenMessage(ctx, m)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := io.ReadAll(f)
			f.Close()
			if !bytes.Contains(raw, []byte("Subject: Welcome\r\n")) || bytes.Contains(bytes.ReplaceAll(raw, []byte("\r\n"), nil), []byte("\n")) {
				t.Errorf("line endings not normalized: %q", raw)
			}
		case "Unread hello":
			if m.Flags != 0 {
				t.Errorf("new/ message has flags %b", m.Flags)
			}
		default:
			t.Errorf("unexpected %q", m.Subject)
		}
	}
	if m, _ := st.ListMessages(ctx, store.ListParams{MailboxID: byName["Ärger"].ID}); len(m) != 1 || m[0].Flags != store.FlagDraft|store.FlagDeleted {
		t.Errorf("Ärger flags: %+v", m)
	}
	if mb, err := st.MailboxByName(ctx, heads.ID, "Projects/Alpha"); err != nil || mb.Total != 1 {
		t.Errorf("heads Projects/Alpha: %+v %v", mb, err)
	}

	// Re-run: nothing new, and an existing account that a Poste.io
	// superadmin's address matches is not made an administrator either.
	rep = runImport(t, st, dir, false)
	if rep.UsersCreated != 0 || rep.UsersExisting != 4 || rep.AddressesCreated != 0 || rep.MsgImported != 0 || rep.MsgAlreadyThere != 9 {
		t.Fatalf("re-run: %+v", rep)
	}
	if u := user("admin@uplance.cloud"); u.IsAdmin || u.StaffRole != "" {
		t.Fatalf("re-run made the superadmin an administrator: %+v", u)
	}
	if !strings.Contains(reportText(rep), "admin@uplance.cloud: exists (Poste.io superadmin: NOT made an administrator") {
		t.Errorf("re-run report does not name the superadmin:\n%s", reportText(rep))
	}
	// A message arriving at Poste.io before the cutover, and a password change.
	postetest.AddMessage(t, filepath.Join(dir, "domains", "uplance.cloud", "admin", "Maildir"), ".Sent", "cur",
		"1740900000.M11P1.mail", "S", "Late mail", base.Add(24*time.Hour))
	db, err := sql.Open("sqlite", filepath.Join(dir, "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	newHash, _ := auth.HashPassword("drop password four") // stands in for a new Poste.io hash
	if _, err := db.Exec(`UPDATE users SET password = ? WHERE address = 'noreply@casacloner.com'`, "{ARGON2ID}"+newHash); err != nil {
		t.Fatal(err)
	}
	db.Close()
	rep = runImport(t, st, dir, true)
	if rep.MsgImported != 1 || rep.MsgAlreadyThere != 9 {
		t.Fatalf("dry re-run: %+v", rep)
	}
	rep = runImport(t, st, dir, false)
	if rep.MsgImported != 1 || rep.MsgAlreadyThere != 9 {
		t.Fatalf("incremental run: %+v", rep)
	}
	if mb, _ := st.MailboxByName(ctx, admin.ID, "Sent"); mb.Total != 2 {
		t.Errorf("Sent total %d", mb.Total)
	}

	// Log in with the original passwords; legacy hashes are upgraded.
	as := auth.New(st, auth.Options{})
	for addr, pw := range map[string]string{"admin@uplance.cloud": postetest.Passwords["admin@uplance.cloud"],
		"heads@uplance.cloud": postetest.Passwords["heads@uplance.cloud"], "noreply@casacloner.com": "drop password four"} {
		if _, err := as.AuthenticateProtocol(ctx, "imap", addr, pw, "127.0.0.1"); err != nil {
			t.Errorf("login %s: %v", addr, err)
		}
		if u := user(addr); !strings.HasPrefix(u.PasswordHash, "$argon2id$") {
			t.Errorf("%s: hash not upgraded", addr)
		}
	}
	if _, err := as.AuthenticateProtocol(ctx, "imap", "noreply@casacloner.com", postetest.Passwords["noreply@casacloner.com"], "127.0.0.1"); err == nil {
		t.Error("old password still accepted after the source changed it")
	}

	// After the login upgraded the hash, a re-import leaves the password alone.
	db, _ = sql.Open("sqlite", filepath.Join(dir, "users.db"))
	db.Exec(`UPDATE users SET password = '{SHA512-CRYPT}$6$abcdefghijklmnop$` + strings.Repeat("x", 86) + `' WHERE address = 'admin@uplance.cloud'`)
	db.Close()
	runImport(t, st, dir, false)
	if _, err := as.AuthenticateProtocol(ctx, "imap", "admin@uplance.cloud", postetest.Passwords["admin@uplance.cloud"], "127.0.0.2"); err != nil {
		t.Errorf("re-import overwrote a password in use: %v", err)
	}
}

func TestDomainFilter(t *testing.T) {
	dir := t.TempDir()
	postetest.Build(t, dir)
	st := openStore(t)
	rep, err := Run(context.Background(), st, source(t, dir), Options{Domains: []string{"casacloner.com"}, Messages: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.UsersCreated != 2 || rep.AddressesCreated != 1 || rep.MsgImported != 1 {
		t.Fatalf("filtered: %+v", rep)
	}
	if _, err := st.DomainByName(context.Background(), "uplance.cloud"); err == nil {
		t.Error("filtered-out domain imported")
	}
}

// Poste.io's domainAdmin = 1 makes the user an administrator of its own
// domain; super admins need no grant. Re-runs change nothing.
func TestImportDomainAdmin(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	postetest.Build(t, dir)
	st := openStore(t)

	rep := runImport(t, st, dir, true)
	if !slices.ContainsFunc(rep.Items, func(it Item) bool {
		return it.Name == "noreply@casacloner.com" && strings.Contains(it.Detail, "domain admin of casacloner.com")
	}) {
		t.Fatalf("dry run does not report the domain admin: %+v", rep.Items)
	}
	runImport(t, st, dir, false)
	isAdmin := func(email, domain string) bool {
		t.Helper()
		u, err := st.UserByEmail(ctx, email)
		if err != nil {
			t.Fatal(err)
		}
		d, err := st.DomainByName(ctx, domain)
		if err != nil {
			t.Fatal(err)
		}
		ok, err := domains.IsDomainAdmin(ctx, st, d.ID, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !isAdmin("noreply@casacloner.com", "casacloner.com") {
		t.Fatal("noreply@casacloner.com is not domain admin of casacloner.com")
	}
	if isAdmin("noreply@casacloner.com", "uplance.cloud") || isAdmin("admin@uplance.cloud", "uplance.cloud") ||
		isAdmin("heads@uplance.cloud", "uplance.cloud") {
		t.Fatal("unexpected domain admin grant")
	}
	rep = runImport(t, st, dir, false)
	for _, it := range rep.Items {
		if strings.Contains(it.Detail, "domain admin") {
			t.Fatalf("re-run grants again: %+v", it)
		}
	}
}

// An account or alias with a "+" in its local part cannot be created here
// (store.NewLocalPartError). The dry run refuses it like the real run, and
// both name every affected address before anything changes; the real run
// used to pass the dry run and then abort half-way.
func TestImportRefusesPlusAddresses(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	postetest.Build(t, dir)
	db, err := sql.Open("sqlite", filepath.Join(dir, "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO aliases VALUES ('sales+eu@casacloner.com', 'noreply@casacloner.com')`,
		`INSERT INTO users (address, username, domainName, password, name, home, redirectTo, redirectOnly, superAdmin, domainAdmin, quota, created)
			VALUES ('ops+x@uplance.cloud', 'ops+x', 'uplance.cloud', '{PLAIN}secret', '', '/data/domains/uplance.cloud/ops+x', '', 0, 0, 0, NULL, '2024-03-01 10:00:00')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	st := openStore(t)
	for _, dry := range []bool{true, false} {
		rep, err := Run(ctx, st, source(t, dir), Options{DryRun: dry, Messages: true, MaxMessageBytes: 64 << 10})
		if err == nil || !strings.Contains(err.Error(), "sales+eu@casacloner.com") || !strings.Contains(err.Error(), "ops+x@uplance.cloud") {
			t.Fatalf("dry=%v: err %v", dry, err)
		}
		var refused []string
		for _, it := range rep.Items {
			if it.Kind == "refused" {
				refused = append(refused, it.Name)
			}
		}
		slices.Sort(refused)
		if !slices.Equal(refused, []string{"ops+x@uplance.cloud", "sales+eu@casacloner.com"}) {
			t.Fatalf("dry=%v: refused %v", dry, refused)
		}
	}
	if _, err := st.DomainByName(ctx, "uplance.cloud"); err == nil {
		t.Fatal("the refused run changed something")
	}
	// Left out, the rest imports.
	if _, err := Run(ctx, st, source(t, dir), Options{Users: []string{"admin@uplance.cloud", "noreply@casacloner.com"}}); err != nil {
		t.Fatal(err)
	}
}

// reportText is the report as the CLI prints it.
func reportText(rep *Report) string {
	var b bytes.Buffer
	rep.Print(&b)
	return b.String()
}
