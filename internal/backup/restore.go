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
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"filippo.io/age"
	"github.com/klauspost/compress/gzip"
)

// RestoreReport is the outcome of extracting and verifying an archive.
type RestoreReport struct {
	Dir      string
	Manifest *Manifest
	Files    int
	Blobs    int
	Bytes    int64

	Integrity     string // PRAGMA integrity_check result ("ok")
	DBSHA256      string
	ArchiveSHA256 string   // of the encrypted archive as read
	BadBlobs      []string // blob files whose content does not match their name (the first 100)
	BadBlobCount  int      // all of them
	MissingBlobs  int      // blobs referenced by the database but not in the archive
	Problems      []string // anything that makes the restore unusable
	Warnings      []string
}

// OK reports whether the restored directory can be used.
func (r *RestoreReport) OK() bool { return len(r.Problems) == 0 }

// Identities builds the decryption identities from an age identity file
// (as written by age-keygen) and/or a passphrase.
func Identities(identityFile, passphrase string) ([]age.Identity, error) {
	var ids []age.Identity
	if identityFile != "" {
		f, err := os.Open(identityFile)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		got, err := age.ParseIdentities(f)
		if err != nil {
			return nil, fmt.Errorf("identity file: %w", err)
		}
		ids = append(ids, got...)
	}
	if passphrase != "" {
		id, err := age.NewScryptIdentity(passphrase)
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil, errors.New("backup: need an age identity file or the passphrase to decrypt")
	}
	return ids, nil
}

// RestoreOptions are the checks and bounds of a restore. The zero value
// uses the defaults.
type RestoreOptions struct {
	// SHA256 is the expected sha256 (hex) of the encrypted archive, as
	// recorded by the server that made it (backup.succeeded event, server
	// log, "backup run" output). In public-key mode it is the only proof of
	// origin: the recipient key is public, so anyone who can write to the
	// bucket can make an archive that decrypts. Empty skips the check.
	SHA256 string
	// ManifestSHA256 is the sha256 from the manifest next to the archive in
	// the bucket. It catches a corrupt download, not a planted archive (the
	// manifest is as writable as the archive).
	ManifestSHA256 string
	// MaxBytes bounds the extracted bytes (default: the free space where
	// dir is, else DefaultMaxBytes); MaxFiles the archive entries (default
	// DefaultMaxFiles). A hostile archive cannot fill the disk or the inodes.
	MaxBytes int64
	MaxFiles int
}

// Restore bounds (see RestoreOptions).
const (
	DefaultMaxBytes = 4 << 40 // 4 TiB, when the free space is unknown
	DefaultMaxFiles = 20_000_000
	maxNameLen      = 4096
	maxBadBlobNames = 100
	// IncompleteMarker is created first and removed only once the restore
	// verified, so a half-restored directory is recognisable.
	IncompleteMarker = "RESTORE-INCOMPLETE"
	// scryptWorkFactor is what age.NewScryptRecipient uses when we encrypt;
	// a higher one in the (unauthenticated) header would only burn CPU/RAM.
	scryptWorkFactor = 18
)

// Restore decrypts and extracts an archive into dir (which must be empty
// or not exist yet) and verifies it: manifest present, database checksum,
// PRAGMA integrity_check, blob count and blob content hashes, and every
// blob the database references present.
func Restore(ctx context.Context, src io.Reader, ids []age.Identity, dir string) (*RestoreReport, error) {
	return RestoreWith(ctx, src, ids, dir, RestoreOptions{})
}

// RestoreWith is Restore with explicit checks and bounds. Until it returns
// a report that is OK, dir holds a RESTORE-INCOMPLETE marker file.
func RestoreWith(ctx context.Context, src io.Reader, ids []age.Identity, dir string, opt RestoreOptions) (*RestoreReport, error) {
	if err := emptyDir(dir); err != nil {
		return nil, err
	}
	if opt.MaxBytes <= 0 {
		opt.MaxBytes = DefaultMaxBytes
		if free, _, err := diskFree(dir); err == nil && free > 0 {
			opt.MaxBytes = free
		}
	}
	if opt.MaxFiles <= 0 {
		opt.MaxFiles = DefaultMaxFiles
	}
	for _, id := range ids {
		if s, ok := id.(*age.ScryptIdentity); ok {
			s.SetMaxWorkFactor(scryptWorkFactor)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if err := root.WriteFile(IncompleteMarker, []byte("The restore did not finish or did not verify: do not use this directory.\n"), 0o600); err != nil {
		return nil, err
	}
	srcSum := sha256.New()
	src = io.TeeReader(src, srcSum)
	dec, err := age.Decrypt(src, ids...)
	if err != nil {
		return nil, fmt.Errorf("backup: decrypt: %w", err)
	}
	gz, err := gzip.NewReader(dec)
	if err != nil {
		return nil, fmt.Errorf("backup: decompress: %w", err)
	}
	rep := &RestoreReport{Dir: dir}
	tr := tar.NewReader(gz)
	entries := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("backup: read archive: %w", err)
		}
		if entries++; entries > opt.MaxFiles {
			return nil, fmt.Errorf("backup: archive has more than %d entries", opt.MaxFiles)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue // we only ever write regular files
		}
		name := hdr.Name
		if len(name) > maxNameLen {
			return nil, fmt.Errorf("backup: entry name longer than %d bytes in archive", maxNameLen)
		}
		if !filepath.IsLocal(filepath.FromSlash(name)) || strings.Contains(name, `\`) || name == IncompleteMarker {
			return nil, fmt.Errorf("backup: unsafe path %q in archive", name)
		}
		if name == manifestName {
			var m Manifest
			if err := json.NewDecoder(io.LimitReader(tr, 1<<20)).Decode(&m); err != nil {
				return nil, fmt.Errorf("backup: manifest: %w", err)
			}
			rep.Manifest = &m
			continue
		}
		if hdr.Size < 0 || hdr.Size > opt.MaxBytes-rep.Bytes {
			return nil, fmt.Errorf("backup: archive extracts to more than %d bytes (free space or -max-bytes)", opt.MaxBytes)
		}
		if d := filepath.Dir(filepath.FromSlash(name)); d != "." {
			if err := root.MkdirAll(d, 0o700); err != nil {
				return nil, err
			}
		}
		f, err := root.OpenFile(filepath.FromSlash(name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, fmt.Errorf("backup: extract %q: %w", name, err)
		}
		h := sha256.New()
		n, err := io.Copy(io.MultiWriter(f, h), tr)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return nil, fmt.Errorf("backup: extract %q: %w", name, err)
		}
		_ = os.Chtimes(filepath.Join(dir, filepath.FromSlash(name)), hdr.ModTime, hdr.ModTime)
		rep.Files++
		rep.Bytes += n
		sum := hex.EncodeToString(h.Sum(nil))
		switch {
		case name == dbName:
			rep.DBSHA256 = sum
		case strings.HasPrefix(name, "blobs/"):
			rep.Blobs++
			if want, ok := isBlobPath(name); !ok || want != sum {
				rep.BadBlobCount++
				if len(rep.BadBlobs) < maxBadBlobNames {
					rep.BadBlobs = append(rep.BadBlobs, name)
				}
			}
		}
	}
	// Drain: age authenticates the final chunk only when it is read.
	if _, err := io.Copy(io.Discard, dec); err != nil {
		return nil, fmt.Errorf("backup: decrypt: %w", err)
	}
	if _, err := io.Copy(io.Discard, src); err != nil { // anything after it, for the checksum
		return nil, fmt.Errorf("backup: read archive: %w", err)
	}
	rep.ArchiveSHA256 = hex.EncodeToString(srcSum.Sum(nil))
	if want := strings.ToLower(strings.TrimSpace(opt.SHA256)); want != "" && want != rep.ArchiveSHA256 {
		rep.Problems = append(rep.Problems, fmt.Sprintf("archive sha256 is %s, not the expected %q: not the archive the server made", rep.ArchiveSHA256, want))
	}
	if opt.ManifestSHA256 != "" && opt.ManifestSHA256 != rep.ArchiveSHA256 {
		rep.Problems = append(rep.Problems, "downloaded archive checksum does not match the bucket manifest")
	}
	verify(ctx, rep)
	if rep.OK() {
		if err := root.Remove(IncompleteMarker); err != nil {
			return nil, err
		}
	}
	return rep, nil
}

func verify(ctx context.Context, rep *RestoreReport) {
	m := rep.Manifest
	if m == nil {
		rep.Problems = append(rep.Problems, "the archive has no manifest (truncated?)")
	} else {
		if m.Format != formatV1 {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("unknown archive format %d", m.Format))
		}
		if rep.DBSHA256 != m.DBSHA256 {
			rep.Problems = append(rep.Problems, "database checksum does not match the manifest")
		}
		if rep.Blobs != m.Blobs {
			rep.Problems = append(rep.Problems, fmt.Sprintf("blob count %d, manifest says %d", rep.Blobs, m.Blobs))
		}
		if rep.Files != m.Files {
			rep.Problems = append(rep.Problems, fmt.Sprintf("file count %d, manifest says %d", rep.Files, m.Files))
		}
	}
	if rep.BadBlobCount > 0 {
		rep.Problems = append(rep.Problems, fmt.Sprintf("%d blob files do not match their hash", rep.BadBlobCount))
	}
	if rep.DBSHA256 == "" {
		rep.Problems = append(rep.Problems, "the archive has no database")
		return
	}
	db, err := sql.Open("sqlite", sqliteURI(filepath.Join(rep.Dir, dbName), "mode=ro&_pragma=query_only(1)"))
	if err != nil {
		rep.Problems = append(rep.Problems, "open database: "+err.Error())
		return
	}
	defer db.Close()
	if err := db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&rep.Integrity); err != nil {
		rep.Problems = append(rep.Problems, "integrity check: "+err.Error())
		return
	}
	if rep.Integrity != "ok" {
		rep.Problems = append(rep.Problems, "integrity check: "+strconv.Quote(rep.Integrity)) // archive-supplied text
	}
	rows, err := db.QueryContext(ctx, `SELECT hash FROM blobs WHERE refcount > 0`)
	if err != nil {
		rep.Warnings = append(rep.Warnings, "cannot list blobs: "+err.Error())
		return
	}
	defer rows.Close()
	for rows.Next() {
		var h string
		if rows.Scan(&h) != nil || len(h) < 4 {
			continue
		}
		if _, err := os.Stat(filepath.Join(rep.Dir, "blobs", h[0:2], h[2:4], h)); err != nil {
			rep.MissingBlobs++
		}
	}
	if rep.MissingBlobs > 0 {
		// Blobs deleted between the snapshot and the moment they would have
		// been archived (mail expunged during the backup) end up here.
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("%d blobs referenced by the database are not in the archive (expunged during the backup?)", rep.MissingBlobs))
	}
}

func emptyDir(dir string) error {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return os.MkdirAll(dir, 0o700)
	}
	if err != nil {
		return err
	}
	if len(ents) > 0 {
		return fmt.Errorf("backup: %s is not empty", dir)
	}
	return nil
}
