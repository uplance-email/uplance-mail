// Package blob is the content-addressed file store for raw RFC 5322 messages.
//
// Layout under the root directory:
//
//	blobs/ab/cd/<sha256-hex>   immutable message bytes
//	tmp/<random>               staged uploads, linked into place on Commit
//
// Plaintext that may never be persisted (mail for users whose mail is sealed,
// docs/E2EE.md) is staged in a separate spool directory instead, normally on
// a RAM filesystem. Commit copies across filesystems when it has to.
//
// The package knows nothing about reference counts; internal/store owns the
// blobs table and is the only caller of Commit and Remove (it serializes them
// under its writer lock, which is what makes dedup + deletion race-free).
//
// A Staged keeps its temporary file until Discard, so Commit can be repeated
// at any time: if the blob was removed in between (its last reference was
// expunged, or a rolled-back transaction's file was collected), the next
// Commit simply puts it back.
package blob

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// ErrTooLarge is returned by Stage when the input exceeds the size limit.
var ErrTooLarge = errors.New("blob: message exceeds size limit")

// Store is a directory of content-addressed blobs.
type Store struct {
	root  string
	spool string // staging for plaintext (StageSpool)
}

// Open creates the directory structure if needed. Spooled staging uses the
// data directory's tmp/ (see OpenSpool).
func Open(root string) (*Store, error) { return OpenSpool(root, "") }

// OpenSpool is Open with a separate directory for StageSpool. "" means the
// data directory's tmp/.
func OpenSpool(root, spool string) (*Store, error) {
	tmp := filepath.Join(root, "tmp")
	if spool == "" {
		spool = tmp
	}
	for _, d := range []string{filepath.Join(root, "blobs"), tmp, spool} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, fmt.Errorf("blob: %w", err)
		}
	}
	return &Store{root: root, spool: spool}, nil
}

func validHash(h string) bool {
	if len(h) != sha256.Size*2 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// Path returns the final location of a blob. It panics on a malformed hash,
// which would indicate a programming error (hashes never come from clients).
func (s *Store) Path(hash string) string {
	if !validHash(hash) {
		panic(fmt.Sprintf("blob: invalid hash %q", hash))
	}
	return filepath.Join(s.root, "blobs", hash[0:2], hash[2:4], hash)
}

// Staged is a fully written, fsynced blob that is not yet in its final place.
type Staged struct {
	Hash string
	Size int64

	s   *Store
	tmp string // "" once discarded
}

// Stage copies r to a temporary file in the data directory while hashing it.
// maxSize <= 0 means no limit. The caller must always call Discard when done,
// whether or not the blob was committed.
func (s *Store) Stage(r io.Reader, maxSize int64) (*Staged, error) {
	return s.stage(filepath.Join(s.root, "tmp"), r, maxSize)
}

// StageSpool is Stage into the spool directory: for plaintext that must not
// reach the data volume unless it is committed.
func (s *Store) StageSpool(r io.Reader, maxSize int64) (*Staged, error) {
	return s.stage(s.spool, r, maxSize)
}

func (s *Store) stage(dir string, r io.Reader, maxSize int64) (*Staged, error) {
	var rnd [12]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, err
	}
	tmp := filepath.Join(dir, hex.EncodeToString(rnd[:]))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("blob: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(tmp)
		}
	}()
	h := sha256.New()
	src := r
	if maxSize > 0 {
		src = io.LimitReader(r, maxSize+1)
	}
	n, err := io.Copy(io.MultiWriter(f, h), src)
	if err != nil {
		return nil, fmt.Errorf("blob: write: %w", err)
	}
	if maxSize > 0 && n > maxSize {
		return nil, ErrTooLarge
	}
	if err := f.Sync(); err != nil {
		return nil, fmt.Errorf("blob: sync: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("blob: close: %w", err)
	}
	ok = true
	return &Staged{Hash: hex.EncodeToString(h.Sum(nil)), Size: n, s: s, tmp: tmp}, nil
}

// Open opens the staged content for reading (before or after Commit).
func (st *Staged) Open() (*os.File, error) {
	if st.tmp != "" {
		return os.Open(st.tmp)
	}
	return st.s.Open(st.Hash)
}

// Commit makes the staged content available at its content address. It is
// idempotent, succeeds if an identical blob already exists and restores the
// blob if it was removed since an earlier Commit. After Discard it only
// succeeds while the blob still exists.
func (st *Staged) Commit() error {
	final := st.s.Path(st.Hash)
	if _, err := os.Stat(final); err == nil {
		return nil
	}
	if st.tmp == "" {
		return fmt.Errorf("blob: %s is gone and its staging file was discarded", st.Hash)
	}
	if err := os.MkdirAll(filepath.Dir(final), 0o700); err != nil {
		return fmt.Errorf("blob: %w", err)
	}
	// A hard link keeps the staging file for later Commits and never exposes
	// a partially written blob. Filesystems without links, and a spool on
	// another filesystem (EXDEV; on Windows another volume), get a copy.
	err := os.Link(st.tmp, final)
	if err == nil || errors.Is(err, fs.ErrExist) {
		return nil
	}
	if err := st.copyTo(final); err != nil {
		return fmt.Errorf("blob: commit: %w", err)
	}
	return nil
}

func (st *Staged) copyTo(final string) error {
	src, err := os.Open(st.tmp)
	if err != nil {
		return err
	}
	defer src.Close()
	// The partial copy lives next to the blobs, so the final rename never
	// crosses filesystems.
	part := filepath.Join(st.s.root, "tmp", filepath.Base(st.tmp)+".copy")
	dst, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(dst, src)
	if err == nil {
		err = dst.Sync()
	}
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(part, final)
	}
	if err != nil {
		os.Remove(part)
	}
	return err
}

// Discard releases the staging file. A committed blob is not affected.
func (st *Staged) Discard() {
	if st.tmp != "" {
		os.Remove(st.tmp)
		st.tmp = ""
	}
}

// Open opens a committed blob.
func (s *Store) Open(hash string) (*os.File, error) {
	return os.Open(s.Path(hash))
}

// Exists reports whether a committed blob is present.
func (s *Store) Exists(hash string) bool {
	_, err := os.Stat(s.Path(hash))
	return err == nil
}

// Remove deletes a committed blob. A missing file is not an error.
func (s *Store) Remove(hash string) error {
	err := os.Remove(s.Path(hash))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Walk calls fn for every committed blob.
func (s *Store) Walk(fn func(hash string) error) error {
	root := filepath.Join(s.root, "blobs")
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !validHash(d.Name()) {
			return nil
		}
		return fn(d.Name())
	})
}

// CleanTemp removes staged files older than maxAge (crash leftovers) from the
// data directory's tmp/ and the spool.
func (s *Store) CleanTemp(maxAge time.Duration) (removed int, err error) {
	removed, err = cleanDir(filepath.Join(s.root, "tmp"), maxAge)
	if s.spool != filepath.Join(s.root, "tmp") {
		n, serr := cleanDir(s.spool, maxAge)
		removed += n
		if err == nil {
			err = serr
		}
	}
	return removed, err
}

func cleanDir(dir string, maxAge time.Duration) (removed int, err error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	cutoff := time.Now().Add(-maxAge)
	for _, e := range ents {
		info, err := e.Info()
		if err != nil || info.IsDir() || info.ModTime().After(cutoff) {
			continue
		}
		if os.Remove(filepath.Join(dir, e.Name())) == nil {
			removed++
		}
	}
	return removed, nil
}
