package backup

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"

	"uplancemail/internal/apptest"
	"uplancemail/internal/events"
)

func envMap(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func readyEnv(t *testing.T) (map[string]string, *age.X25519Identity) {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		EnvEndpoint: "https://vault.example.test", EnvBucket: "uplance-mail", EnvAccessKey: "AK", EnvSecretKey: "SK",
		EnvRegion: "garage", EnvRecipients: id.Recipient().String(), EnvSchedule: "off",
	}, id
}

func TestConfig(t *testing.T) {
	c := LoadConfig(envMap(nil))
	if c.Ready() || len(c.Missing) != 5 || c.Prefix != "uplance-mail/" || !c.PathStyle || c.Schedule() != "03:30" ||
		c.Keep != (Keep{7, 4, 6}) {
		t.Fatalf("defaults: %+v", c)
	}
	env, _ := readyEnv(t)
	env[EnvSchedule] = "04:05"
	env[EnvPrefix] = "/x"
	c = LoadConfig(envMap(env))
	if !c.Ready() || c.Endpoint != "vault.example.test" || !c.Secure || c.Encryption() != "age" || c.Prefix != "x/" || c.Schedule() != "04:05" {
		t.Fatalf("ready: %+v", c)
	}
	now := time.Date(2026, 11, 25, 4, 5, 0, 0, time.Local)
	if n := c.NextRun(now); !n.Equal(now.AddDate(0, 0, 1)) {
		t.Fatalf("next run %v", n)
	}

	// Passphrase instead of keys; too short is refused.
	delete(env, EnvRecipients)
	env[EnvPassphrase] = "short"
	if c = LoadConfig(envMap(env)); c.Ready() || len(c.Problems) != 1 {
		t.Fatalf("short passphrase: %+v", c.Problems)
	}
	env[EnvPassphrase] = "a long enough passphrase"
	if c = LoadConfig(envMap(env)); !c.Ready() || c.Encryption() != "passphrase" {
		t.Fatalf("passphrase: %+v", c)
	}
	// Bad values are problems, not silently ignored.
	env[EnvRecipients] = "age1nope"
	env[EnvEndpoint] = "ftp://x"
	env[EnvKeepDaily] = "-1"
	if c = LoadConfig(envMap(env)); c.Ready() || len(c.Problems) != 3 {
		t.Fatalf("problems: %q", c.Problems)
	}
}

func TestNotConfigured(t *testing.T) {
	r := &Runner{Cfg: LoadConfig(envMap(nil)), Bucket: NewMemBucket(), DataDir: t.TempDir()}
	if _, err := r.Run(context.Background()); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("run: %v", err)
	}
	// Encryption is mandatory even if everything else is there.
	env, _ := readyEnv(t)
	delete(env, EnvRecipients)
	if c := LoadConfig(envMap(env)); c.Ready() {
		t.Fatal("ready without encryption")
	}
	var buf bytes.Buffer
	if err := writeArchive(context.Background(), &buf, nil, t.TempDir(), "", &Manifest{}, time.Now); !errors.Is(err, ErrNotConfigured) || buf.Len() > 0 {
		t.Fatalf("unencrypted archive written: %v", err)
	}

	envT := apptest.Start(t)
	envT.Domain("example.test")
	envT.Admin("admin@example.test", "admin password 123")
	c := envT.Login("admin@example.test", "admin password 123")
	var st statusDTO
	if code := c.Get("/api/admin/backup", &st); code != 200 || st.Configured || len(st.Missing) != 5 || len(st.EnvVars) == 0 || st.NextRun != nil {
		t.Fatalf("status %d %+v", code, st)
	}
	var e apptest.APIError
	if code := c.Do("POST", "/api/admin/backup/run", nil, nil, &e); code != 409 || e.Error.Code != "not_configured" {
		t.Fatalf("run: %d %+v", code, e)
	}
	if code := c.Do("GET", "/api/admin/backup/remote", nil, nil, &e); code != 409 || e.Error.Code != "not_configured" {
		t.Fatalf("remote: %d %+v", code, e)
	}
	// Admin only.
	envT.User("u@example.test", "user password 123")
	if code := envT.Login("u@example.test", "user password 123").Get("/api/admin/backup", nil); code != 403 {
		t.Fatalf("user: %d", code)
	}
}

func TestRetention(t *testing.T) {
	loc := time.UTC
	now := time.Date(2026, 11, 25, 3, 30, 0, 0, loc)
	var as []Remote
	for i := 0; i < 400; i++ { // one archive per day, two on the newest day
		as = append(as, Remote{Key: fmt.Sprint("d", i), CreatedAt: now.AddDate(0, 0, -i)})
	}
	as = append(as, Remote{Key: "early", CreatedAt: now.Add(-2 * time.Hour)})
	prune := SelectPrune(as, Keep{Daily: 7, Weekly: 4, Monthly: 6}, loc)
	pruned := map[string]bool{}
	for _, p := range prune {
		pruned[p.Key] = true
	}
	kept := len(as) - len(prune)
	// 7 daily (d0..d6), weekly adds up to 3 older Sundays-ish, monthly up to 6 months.
	if kept < 7 || kept > 7+4+6 || pruned["d0"] || !pruned["early"] {
		t.Fatalf("kept %d, prune %v", kept, prune)
	}
	for i := 0; i < 7; i++ {
		if pruned[fmt.Sprint("d", i)] {
			t.Fatalf("daily d%d pruned", i)
		}
	}
	if !pruned["d399"] || !pruned["d200"] {
		t.Fatal("old archives kept")
	}
	// Oldest monthly kept is within ~6 months.
	for _, a := range as {
		if !pruned[a.Key] && now.Sub(a.CreatedAt) > 190*24*time.Hour {
			t.Fatalf("kept too old: %s %v", a.Key, a.CreatedAt)
		}
	}
	if SelectPrune(as, Keep{}, loc) != nil {
		t.Fatal("all-zero policy pruned")
	}
}

// TestSnapshotUnderWrites: VACUUM INTO gives a consistent snapshot while a
// writer keeps committing transactions of two rows each.
func TestSnapshotUnderWrites(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "uplancemail.db")
	db, err := sql.Open("sqlite", sqliteURI(path, "_pragma=journal_mode(WAL)&_pragma=busy_timeout(10000)"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TABLE t (id INTEGER PRIMARY KEY, pair INTEGER, pad TEXT)`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	var written atomic.Int64
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ctx.Err() == nil; i++ {
			tx, err := db.Begin()
			if err != nil {
				t.Error(err)
				return
			}
			for j := 0; j < 2; j++ {
				if _, err := tx.Exec(`INSERT INTO t (pair, pad) VALUES (?, ?)`, i, strings.Repeat("x", 500)); err != nil {
					t.Error(err)
					tx.Rollback()
					return
				}
			}
			if err := tx.Commit(); err != nil {
				t.Error(err)
				return
			}
			written.Add(2)
		}
	}()
	defer func() { cancel(); wg.Wait() }()
	for written.Load() < 50 {
		time.Sleep(time.Millisecond)
	}
	for i := 0; i < 5; i++ {
		snap, err := Snapshot(context.Background(), path, dir)
		if err != nil {
			t.Fatal(err)
		}
		s, err := sql.Open("sqlite", sqliteURI(snap, "mode=ro"))
		if err != nil {
			t.Fatal(err)
		}
		var ok string
		var n, pairs int
		if err := s.QueryRow(`PRAGMA integrity_check`).Scan(&ok); err != nil || ok != "ok" {
			t.Fatalf("integrity: %v %s", err, ok)
		}
		if err := s.QueryRow(`SELECT count(*), count(DISTINCT pair) FROM t`).Scan(&n, &pairs); err != nil {
			t.Fatal(err)
		}
		s.Close()
		os.Remove(snap)
		if n == 0 || n != 2*pairs {
			t.Fatalf("torn snapshot: %d rows, %d pairs", n, pairs)
		}
	}
}

// makeDataDir builds a small data directory with a database, blobs, ACME
// files and things that must be excluded.
func makeDataDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	db, err := sql.Open("sqlite", sqliteURI(filepath.Join(dir, dbName), "_pragma=journal_mode(WAL)"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE blobs (id INTEGER PRIMARY KEY, hash TEXT, size INTEGER, refcount INTEGER)`); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"message one", "message two", "message three"} {
		h := sha256hex(body)
		write(t, filepath.Join(dir, "blobs", h[0:2], h[2:4], h), body)
		if _, err := db.Exec(`INSERT INTO blobs (hash, size, refcount) VALUES (?, ?, 1)`, h, len(body)); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(dir, "acme", "acme-v02", "account.key"), "ACME KEY")
	write(t, filepath.Join(dir, "tmp", "staged"), "excluded")
	write(t, filepath.Join(dir, "backup", "other"), "excluded")
	write(t, filepath.Join(dir, "webmail", "uploads", "1", "x"), "excluded")
	return dir
}

func sha256hex(s string) string {
	_, h, _ := hashBytes([]byte(s))
	return h
}

func hashBytes(b []byte) (int64, string, error) {
	f, err := os.CreateTemp("", "h")
	if err != nil {
		return 0, "", err
	}
	defer os.Remove(f.Name())
	f.Write(b)
	f.Close()
	return hashFile(f.Name())
}

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRunRestoreRoundTrip(t *testing.T) {
	env, id := readyEnv(t)
	data := makeDataDir(t)
	b := NewMemBucket()
	clock := time.Date(2026, 11, 25, 3, 30, 0, 0, time.UTC)
	r := &Runner{Cfg: LoadConfig(envMap(env)), Bucket: b, DataDir: data, Host: "mail.example.test", Version: "test",
		Now: func() time.Time { return clock }}
	res, err := r.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := "uplance-mail/20261125T033000Z-mail.example.test.tar.gz.age"
	if res.Key != want || res.Manifest.Blobs != 3 || res.Manifest.Files != 5 || res.Manifest.Skipped != 0 {
		t.Fatalf("result %+v", res)
	}
	if ents, _ := os.ReadDir(filepath.Join(data, "backup", "tmp")); len(ents) != 0 {
		t.Fatalf("snapshot left behind: %v", ents)
	}

	// The object is encrypted: no plaintext in it.
	rc, err := b.Get(context.Background(), want)
	if err != nil {
		t.Fatal(err)
	}
	var raw bytes.Buffer
	raw.ReadFrom(rc)
	if bytes.Contains(raw.Bytes(), []byte("ACME KEY")) || !bytes.HasPrefix(raw.Bytes(), []byte("age-encryption.org/v1")) {
		t.Fatal("archive is not encrypted")
	}
	m, err := FetchManifest(context.Background(), b, want)
	if err != nil || m.ArchiveBytes != int64(raw.Len()) || m.DBSHA256 != res.Manifest.DBSHA256 {
		t.Fatalf("manifest %v %+v", err, m)
	}

	// Wrong key: refused.
	other, _ := age.GenerateX25519Identity()
	if _, err := Restore(context.Background(), bytes.NewReader(raw.Bytes()), []age.Identity{other}, t.TempDir()); err == nil {
		t.Fatal("decrypted with the wrong key")
	}
	// Right key: restored and verified.
	out := filepath.Join(t.TempDir(), "restore")
	rep, err := Restore(context.Background(), bytes.NewReader(raw.Bytes()), []age.Identity{id}, out)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK() || rep.Blobs != 3 || rep.Integrity != "ok" || rep.MissingBlobs != 0 || len(rep.Warnings) != 0 {
		t.Fatalf("report %+v", rep)
	}
	if got, _ := os.ReadFile(filepath.Join(out, "acme", "acme-v02", "account.key")); string(got) != "ACME KEY" {
		t.Fatalf("acme file: %q", got)
	}
	for _, x := range []string{"tmp", "backup", "webmail"} {
		if _, err := os.Stat(filepath.Join(out, x)); err == nil {
			t.Fatalf("%s was archived", x)
		}
	}
	// Not into a non-empty directory.
	if _, err := Restore(context.Background(), bytes.NewReader(raw.Bytes()), []age.Identity{id}, out); err == nil {
		t.Fatal("restored over existing data")
	}
	// A truncated archive fails.
	if _, err := Restore(context.Background(), bytes.NewReader(raw.Bytes()[:raw.Len()-100]), []age.Identity{id}, t.TempDir()); err == nil {
		t.Fatal("truncated archive accepted")
	}

	// Passphrase round trip.
	delete(env, EnvRecipients)
	env[EnvPassphrase] = "correct horse battery staple"
	r.Cfg = LoadConfig(envMap(env))
	clock = clock.Add(time.Minute)
	res, err = r.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rc, _ = b.Get(context.Background(), res.Key)
	ids, _ := Identities("", "correct horse battery staple")
	if rep, err := Restore(context.Background(), rc, ids, t.TempDir()); err != nil || !rep.OK() {
		t.Fatalf("passphrase restore: %v %+v", err, rep)
	}
}

func TestPrune(t *testing.T) {
	env, _ := readyEnv(t)
	env[EnvKeepDaily], env[EnvKeepWeekly], env[EnvKeepMonthly] = "3", "0", "0"
	data := makeDataDir(t)
	b := NewMemBucket()
	// Another host's archive and a foreign object under the prefix stay.
	b.Put(context.Background(), "uplance-mail/20200101T000000Z-other.host.tar.gz.age", strings.NewReader("x"), 1, "")
	b.Put(context.Background(), "uplance-mail/notes.txt", strings.NewReader("x"), 1, "")
	clock := time.Date(2026, 11, 1, 3, 30, 0, 0, time.UTC)
	r := &Runner{Cfg: LoadConfig(envMap(env)), Bucket: b, DataDir: data, Host: "mail.example.test", Now: func() time.Time { return clock }}
	for i := 0; i < 6; i++ {
		if _, err := r.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		clock = clock.AddDate(0, 0, 1)
	}
	got, _ := ListRemote(context.Background(), b, "uplance-mail/")
	var mine int
	for _, g := range got {
		if g.Host == "mail.example.test" {
			mine++
			if !g.HasManifest {
				t.Fatalf("no manifest: %s", g.Key)
			}
		}
	}
	if mine != 3 || len(b.Keys()) != 3*2+2 {
		t.Fatalf("after pruning: %v", b.Keys())
	}
}

// TestModule drives the API and the run records through a real server.
func TestModule(t *testing.T) {
	b := NewMemBucket()
	t.Cleanup(UseBucketForTests(b))
	env, id := readyEnv(t)
	opts := []apptest.Option{}
	for k, v := range env {
		opts = append(opts, apptest.WithEnv(k, v))
	}
	e := apptest.Start(t, opts...)
	e.Domain("example.test")
	admin := e.Admin("admin@example.test", "admin password 123")
	e.User("bob@example.test", "bob password 1234")
	for i := 0; i < 3; i++ {
		msg := fmt.Sprintf("From: a@remote.test\r\nTo: bob@example.test\r\nSubject: hi %d\r\nMessage-ID: <%d@remote.test>\r\n\r\nbody %d\r\n", i, i, i)
		if err := e.SMTPSend("a@remote.test", []string{"bob@example.test"}, msg); err != nil {
			t.Fatal(err)
		}
	}
	sub := e.App.Bus.Subscribe(admin.ID, 16)
	defer sub.Close()

	c := e.Login("admin@example.test", "admin password 123")
	var run Run
	if code := c.Post("/api/admin/backup/run", nil, &run); code != 202 || run.ID == 0 || run.Status != StatusRunning {
		t.Fatalf("run %d %+v", code, run)
	}
	ev := waitEvent(t, sub)
	if ev.Type != EventSucceeded {
		t.Fatalf("event %+v", ev)
	}
	var st statusDTO
	c.Get("/api/admin/backup", &st)
	// The event and the history carry the archive's sha256 (restore -sha256).
	sum, _ := ev.Data.(map[string]any)["archiveSha256"].(string)
	if len(sum) != 64 {
		t.Fatalf("event without archiveSha256: %+v", ev.Data)
	}
	if !st.Configured || st.Running != nil || len(st.Runs) != 1 || st.Runs[0].Status != StatusOK || st.Runs[0].Blobs != 3 ||
		st.Runs[0].ArchiveSHA256 != sum ||
		st.Runs[0].Actor != "admin@example.test" || st.LastSuccess == nil || st.Config.Encryption != "age" ||
		st.Config.Endpoint != "https://vault.example.test" || !st.Config.SecretKeySet || st.Config.Schedule != "off" {
		t.Fatalf("status %+v", st)
	}
	if bytes.Contains(mustJSON(t, c, "/api/admin/backup"), []byte(`"SK"`)) {
		t.Fatal("secret key in the status")
	}
	var remote struct {
		Items []Remote `json:"items"`
	}
	if code := c.Get("/api/admin/backup/remote", &remote); code != 200 || len(remote.Items) != 1 || !remote.Items[0].HasManifest {
		t.Fatalf("remote %d %+v", code, remote)
	}

	// Restore what the server uploaded; the database is the real one.
	rc, _ := b.Get(context.Background(), remote.Items[0].Key)
	out := t.TempDir()
	rep, err := Restore(context.Background(), rc, []age.Identity{id}, out)
	if err != nil || !rep.OK() || rep.Blobs != 3 || rep.MissingBlobs != 0 || rep.ArchiveSHA256 != sum {
		t.Fatalf("restore %v %+v", err, rep)
	}
	rdb, _ := sql.Open("sqlite", sqliteURI(filepath.Join(out, dbName), "mode=ro"))
	defer rdb.Close()
	var users int
	if err := rdb.QueryRow(`SELECT count(*) FROM users`).Scan(&users); err != nil || users != 2 {
		t.Fatalf("users in restored db: %d %v", users, err)
	}

	// A failing upload is recorded and announced.
	b.PutErr = errors.New("bucket on fire")
	c.Post("/api/admin/backup/run", nil, &run)
	if ev := waitEvent(t, sub); ev.Type != EventFailed {
		t.Fatalf("event %+v", ev)
	}
	c.Get("/api/admin/backup", &st)
	if st.Runs[0].Status != StatusFailed || !strings.Contains(st.Runs[0].Error, "bucket on fire") {
		t.Fatalf("failed run %+v", st.Runs[0])
	}
}

func waitEvent(t *testing.T, sub *events.Subscription) events.Event {
	t.Helper()
	for {
		select {
		case ev := <-sub.C:
			if strings.HasPrefix(string(ev.Type), "backup.") {
				return ev
			}
		case <-time.After(20 * time.Second):
			t.Fatal("no backup event")
		}
	}
}

func mustJSON(t *testing.T, c *apptest.Client, path string) []byte {
	var raw map[string]any
	c.Get(path, &raw)
	b, _ := json.Marshal(raw)
	return b
}
