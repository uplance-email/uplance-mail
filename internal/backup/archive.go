package backup

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/klauspost/compress/gzip"

	_ "modernc.org/sqlite" // database/sql driver "sqlite"
)

// Archive layout (a tar stream, gzip-compressed, age-encrypted):
//
//	uplancemail.db        consistent snapshot of the database (VACUUM INTO)
//	blobs/ab/cd/<sha256>  message blobs
//	acme/..., ...         every other file under the data directory
//	MANIFEST.json         Manifest, always the last entry
//
// Excluded from the data directory: the live database and its WAL/SHM
// files, tmp/ (staged blobs), backup/ (our own temp space) and
// webmail/uploads/ (pending attachment uploads, deleted after a few hours).
const (
	dbName       = "uplancemail.db"
	manifestName = "MANIFEST.json"
	formatV1     = 1
	archiveExt   = ".tar.gz.age"
	manifestExt  = ".manifest.json"
)

var excluded = []string{"uplancemail.db", "uplancemail.db-wal", "uplancemail.db-shm", "uplancemail.db-journal",
	"tmp", "backup", "webmail/uploads", "lost+found"}

// Manifest describes one archive. It is stored inside the archive (last
// entry, authenticated by the encryption) and next to it in the bucket
// as <archive>.manifest.json (with ArchiveBytes / ArchiveSHA256 filled in).
type Manifest struct {
	Format     int       `json:"format"`
	App        string    `json:"app"`
	Version    string    `json:"version"`
	Host       string    `json:"host"`
	CreatedAt  time.Time `json:"createdAt"`
	FinishedAt time.Time `json:"finishedAt"`

	DBSize   int64  `json:"dbSize"`
	DBSHA256 string `json:"dbSha256"`

	Blobs     int   `json:"blobs"`
	BlobBytes int64 `json:"blobBytes"`
	Files     int   `json:"files"`    // every file in the archive except the manifest (DB + blobs + others)
	RawBytes  int64 `json:"rawBytes"` // their total size
	Skipped   int   `json:"skipped"`  // files that vanished while the archive was written

	Compression string `json:"compression"` // gzip
	Encryption  string `json:"encryption"`  // age | passphrase

	ArchiveKey    string `json:"archiveKey,omitempty"`
	ArchiveBytes  int64  `json:"archiveBytes,omitempty"`
	ArchiveSHA256 string `json:"archiveSha256,omitempty"`
}

// Runner makes backups. It needs no running server: the CLI uses it
// directly, the module wraps it with run records and events.
type Runner struct {
	Cfg     Config
	Bucket  Bucket
	DataDir string
	Host    string
	Version string
	Log     *slog.Logger
	Now     func() time.Time
}

// Result is what one successful run produced.
type Result struct {
	Key      string
	Manifest Manifest
	Pruned   []string
	Warning  string // e.g. retention pruning failed (the backup itself is fine)
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) log() *slog.Logger {
	if r.Log != nil {
		return r.Log
	}
	return slog.New(slog.DiscardHandler)
}

// ArchiveName is the object key of an archive made at t by host.
func ArchiveName(prefix string, t time.Time, host string) string {
	return prefix + t.UTC().Format("20060102T150405Z") + "-" + safeHost(host) + archiveExt
}

var archiveRE = regexp.MustCompile(`^(\d{8}T\d{6}Z)-([a-z0-9._-]+)\.tar\.gz\.age$`)

// parseArchiveName splits a key (without prefix) into time and host.
func parseArchiveName(name string) (time.Time, string, bool) {
	m := archiveRE.FindStringSubmatch(name)
	if m == nil {
		return time.Time{}, "", false
	}
	t, err := time.Parse("20060102T150405Z", m[1])
	if err != nil {
		return time.Time{}, "", false
	}
	return t, m[2], true
}

func safeHost(h string) string {
	h = strings.ToLower(h)
	var b strings.Builder
	for _, c := range h {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' {
			b.WriteRune(c)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "host"
	}
	return b.String()
}

// Run makes one backup: snapshot the database, stream the archive to the
// bucket, upload the manifest, prune by retention. Only the database
// snapshot touches the disk (under <data>/backup/tmp); the archive is
// produced and uploaded as a stream.
func (r *Runner) Run(ctx context.Context) (*Result, error) {
	if !r.Cfg.Ready() || r.Bucket == nil {
		return nil, ErrNotConfigured
	}
	start := r.now()
	key := ArchiveName(r.Cfg.Prefix, start, r.Host)
	m := Manifest{Format: formatV1, App: "uplancemail", Version: r.Version, Host: r.Host, CreatedAt: start.UTC(),
		Compression: "gzip", Encryption: r.Cfg.Encryption(), ArchiveKey: key}

	tmpDir := filepath.Join(r.DataDir, "backup", "tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return nil, fmt.Errorf("backup: %w", err)
	}
	cleanTemp(tmpDir, time.Now()) // leftovers of a crashed run (file times are real time)
	snap, err := Snapshot(ctx, filepath.Join(r.DataDir, dbName), tmpDir)
	if err != nil {
		return nil, err
	}
	defer os.Remove(snap)
	if m.DBSize, m.DBSHA256, err = hashFile(snap); err != nil {
		return nil, err
	}
	r.log().Info("backup: database snapshot taken", "bytes", m.DBSize, "ms", time.Since(start).Milliseconds())

	// producer: tar -> gzip -> age -> pipe; consumer: pipe -> bucket.
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		// The archive is made on a dedicated thread with lowered CPU and
		// I/O priority; the thread is discarded afterwards (never unlocked).
		runtime.LockOSThread()
		lowerPriority()
		err := writeArchive(ctx, pw, r.Cfg.Recipients, r.DataDir, snap, &m, r.now)
		pw.CloseWithError(err)
		done <- err
	}()
	cr := &countingReader{r: pr, h: sha256.New()}
	putErr := r.Bucket.Put(ctx, key, cr, -1, "application/octet-stream")
	if putErr != nil {
		pr.CloseWithError(putErr) // stops the producer
	}
	if err := <-done; err != nil {
		return nil, fmt.Errorf("backup: write archive: %w", err)
	}
	if putErr != nil {
		return nil, putErr
	}
	m.ArchiveBytes, m.ArchiveSHA256 = cr.n, hex.EncodeToString(cr.h.Sum(nil))

	raw, _ := json.MarshalIndent(m, "", "  ")
	if err := r.Bucket.Put(ctx, strings.TrimSuffix(key, archiveExt)+manifestExt, strings.NewReader(string(raw)), int64(len(raw)), "application/json"); err != nil {
		return nil, err
	}
	res := &Result{Key: key, Manifest: m}
	// The sha256 is logged (and sent with backup.succeeded) because the bucket
	// manifest is no proof of origin: restore -sha256 checks against this.
	r.log().Info("backup: uploaded", "key", key, "bytes", m.ArchiveBytes, "files", m.Files, "blobs", m.Blobs,
		"sha256", m.ArchiveSHA256, "ms", time.Since(start).Milliseconds())

	pruned, err := r.Prune(ctx, key)
	res.Pruned = pruned
	if err != nil {
		res.Warning = "retention: " + err.Error()
		r.log().Warn("backup: retention pruning failed", "err", err)
	}
	return res, nil
}

// staleTemp is how old a snapshot must be before cleanTemp removes it: a
// younger one may belong to a backup running in another process (the CLI
// next to the server).
const staleTemp = 24 * time.Hour

func cleanTemp(dir string, now time.Time) {
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), "snapshot-") {
			continue
		}
		if fi, err := e.Info(); err == nil && now.Sub(fi.ModTime()) > staleTemp {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// Snapshot writes a transactionally consistent copy of the SQLite database
// at dbPath into dir with VACUUM INTO, on its own connection: it holds a
// read transaction only (WAL: writers are not blocked) and never copies the
// live file. It returns the snapshot's path.
func Snapshot(ctx context.Context, dbPath, dir string) (string, error) {
	st, err := os.Stat(dbPath)
	if err != nil {
		return "", fmt.Errorf("backup: database: %w", err)
	}
	// The snapshot is at most the database plus its WAL; refuse before
	// VACUUM INTO fills the volume the live database is on.
	need := st.Size()
	if wal, err := os.Stat(dbPath + "-wal"); err == nil {
		need += wal.Size()
	}
	if free, _, err := diskFree(dir); err == nil && free < need {
		return "", fmt.Errorf("backup: snapshot needs up to %d bytes in %s, only %d free", need, dir, free)
	}
	f, err := os.CreateTemp(dir, "snapshot-*.db")
	if err != nil {
		return "", fmt.Errorf("backup: %w", err)
	}
	out := f.Name()
	f.Close()
	os.Remove(out) // VACUUM INTO wants a new file
	db, err := sql.Open("sqlite", sqliteURI(dbPath, "_pragma=busy_timeout(30000)"))
	if err != nil {
		return "", fmt.Errorf("backup: open database: %w", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, out); err != nil {
		os.Remove(out)
		return "", fmt.Errorf("backup: snapshot: %w", err)
	}
	return out, nil
}

func sqliteURI(p, query string) string {
	p = filepath.ToSlash(p)
	if abs, err := filepath.Abs(p); err == nil {
		p = filepath.ToSlash(abs)
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p // C:/x -> /C:/x
	}
	return (&url.URL{Scheme: "file", Path: p}).String() + "?" + query
}

func hashFile(p string) (int64, string, error) {
	f, err := os.Open(p)
	if err != nil {
		return 0, "", fmt.Errorf("backup: %w", err)
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", fmt.Errorf("backup: %w", err)
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// writeArchive writes the whole encrypted archive to w and fills in m.
func writeArchive(ctx context.Context, w io.Writer, rcpts []age.Recipient, dataDir, snap string, m *Manifest, now func() time.Time) error {
	if len(rcpts) == 0 {
		return ErrNotConfigured // never write an unencrypted archive
	}
	enc, err := age.Encrypt(w, rcpts...)
	if err != nil {
		return err
	}
	gz, err := gzip.NewWriterLevel(enc, 3)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(gz)

	add := func(name, src string, isBlob bool) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		f, err := os.Open(src)
		if errors.Is(err, fs.ErrNotExist) && name != dbName { // an archive without the database is no backup
			m.Skipped++ // e.g. a blob expunged since the snapshot
			return nil
		}
		if err != nil {
			return err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return err
		}
		if !st.Mode().IsRegular() {
			return nil
		}
		hdr := &tar.Header{Typeflag: tar.TypeReg, Name: name, Size: st.Size(), Mode: 0o600, ModTime: st.ModTime(), Format: tar.FormatPAX}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		// A file still growing is cut at its size from Stat; tar needs exact sizes.
		n, err := io.Copy(tw, io.LimitReader(f, st.Size()))
		if err != nil {
			return err
		}
		if n != st.Size() {
			return fmt.Errorf("%s shrank while being archived", name)
		}
		m.Files++
		m.RawBytes += n
		if isBlob {
			m.Blobs++
			m.BlobBytes += n
		}
		return nil
	}

	if err := add(dbName, snap, false); err != nil {
		return err
	}
	// Blobs first (the bulk), then everything else; both in sorted order.
	var others []string
	err = filepath.WalkDir(dataDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		rel, err := filepath.Rel(dataDir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		for _, x := range excluded {
			if rel == x {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		if strings.HasPrefix(rel, "blobs/") {
			return add(rel, p, true)
		}
		others = append(others, rel)
		return nil
	})
	if err != nil {
		return err
	}
	sort.Strings(others)
	for _, rel := range others {
		if err := add(rel, filepath.Join(dataDir, filepath.FromSlash(rel)), false); err != nil {
			return err
		}
	}

	m.FinishedAt = now().UTC()
	inner := *m
	inner.ArchiveBytes, inner.ArchiveSHA256 = 0, ""
	raw, _ := json.MarshalIndent(inner, "", "  ")
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: manifestName, Size: int64(len(raw)), Mode: 0o600,
		ModTime: m.FinishedAt, Format: tar.FormatPAX}); err != nil {
		return err
	}
	if _, err := tw.Write(raw); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	return enc.Close()
}

type countingReader struct {
	r io.Reader
	h hash.Hash
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	c.h.Write(p[:n])
	return n, err
}

// isBlobPath reports whether rel (slash-separated) is blobs/ab/cd/<hash>.
func isBlobPath(rel string) (string, bool) {
	parts := strings.Split(rel, "/")
	if len(parts) != 4 || parts[0] != "blobs" {
		return "", false
	}
	h := parts[3]
	if len(h) != 64 || parts[1] != h[0:2] || parts[2] != h[2:4] {
		return "", false
	}
	if _, err := hex.DecodeString(h); err != nil {
		return "", false
	}
	return h, true
}
