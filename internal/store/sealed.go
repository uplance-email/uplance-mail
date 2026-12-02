package store

// Sealed messages (docs/E2EE.md, stage A): sealing before the write
// transaction, the append guard, decrypting reads and sealing existing mail.

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"uplancemail/internal/blob"
	"uplancemail/internal/crypt"
	"uplancemail/internal/mailmsg"
)

// ErrNotSealed is returned by Tx.AppendMessage for a plaintext message whose
// owner has a key: it must go through SealFor first.
var ErrNotSealed = errors.New("store: message must be sealed for this user")

// SealFor returns p sealed to the user's active key: a new Prepared whose
// staged blob (in the data directory) is the OpenPGP message of p's bytes,
// with the subject and preview sealed into EncMeta. The plaintext Meta stays
// in memory for rules, threading and notifications. If the user has no key,
// p itself is returned.
//
// It encrypts, so call it before Store.Write, never inside it. The result is
// independent of p: the caller Closes both (Close is idempotent, so closing
// p twice when it came back unchanged is fine).
func (s *Store) SealFor(ctx context.Context, p *Prepared, userID int64) (*Prepared, error) {
	if p == nil || p.staged == nil || p.Meta == nil {
		return nil, fmt.Errorf("%w: nil prepared message", ErrInvalid)
	}
	if p.Sealed {
		if p.sealedFor != userID {
			return nil, fmt.Errorf("%w: message is sealed for another user", ErrInvalid)
		}
		return p, nil
	}
	pub, err := s.ActivePublicKey(ctx, userID)
	if errors.Is(err, ErrNotFound) {
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	sp, err := s.seal(pub, func() (io.ReadCloser, error) { return p.Open() },
		crypt.Meta{Subject: p.Meta.Subject, Preview: p.Meta.Preview})
	if err != nil {
		return nil, err
	}
	sp.Meta, sp.Size, sp.sealedFor = p.Meta, p.Size, userID
	return sp, nil
}

// seal stages the OpenPGP message of open's bytes (streamed, never held in
// memory as a whole) and seals meta.
func (s *Store) seal(pub *crypt.PublicKey, open func() (io.ReadCloser, error), meta crypt.Meta) (*Prepared, error) {
	src, err := open()
	if err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	go func() {
		defer src.Close()
		w, err := pub.Seal(pw)
		if err == nil {
			_, err = io.Copy(w, src)
			if cerr := w.Close(); err == nil {
				err = cerr
			}
		}
		pw.CloseWithError(err)
	}()
	st, err := s.blobs.Stage(pr, 0)
	pr.CloseWithError(errors.New("store: seal aborted")) // unblocks the writer if Stage stopped early
	if err != nil {
		return nil, fmt.Errorf("store: seal: %w", err)
	}
	enc, err := pub.SealMeta(meta)
	if err != nil {
		st.Discard()
		return nil, err
	}
	return &Prepared{Hash: st.Hash, Sealed: true, EncMeta: enc, staged: st}, nil
}

// checkSealed is the append guard: a keyed user only gets sealed messages,
// and a sealed message only goes to the user it was sealed for.
func (tx *Tx) checkSealed(ctx context.Context, userID int64, p *Prepared) error {
	if p.Sealed {
		if p.sealedFor != userID {
			return fmt.Errorf("%w: message is sealed for another user", ErrInvalid)
		}
		return nil
	}
	var one int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM user_keys WHERE user_id = ? AND active = 1`, userID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return ErrNotSealed
}

// ---------------------------------------------------------------- reads

type skipMetaKey struct{}

// WithoutMeta marks ctx so read paths leave Subject and Preview of sealed
// messages empty instead of decrypting them, for callers that only need
// flags or UIDs (an IMAP FETCH of FLAGS over a large mailbox).
func WithoutMeta(ctx context.Context) context.Context {
	return context.WithValue(ctx, skipMetaKey{}, true)
}

// fillSealed decrypts Subject and Preview of sealed messages with the
// context's keyring, or marks them Locked.
func fillSealed(ctx context.Context, ms ...*Message) {
	skip, _ := ctx.Value(skipMetaKey{}).(bool)
	for _, m := range ms {
		if !m.Sealed {
			continue
		}
		kr, ok := crypt.KeyringFrom(ctx, m.UserID)
		if !ok {
			m.Locked = true
			continue
		}
		if skip {
			continue
		}
		meta, err := kr.OpenMeta(m.EncMeta)
		if err != nil {
			// A key of an older generation the session has not unlocked.
			m.Locked = true
			continue
		}
		m.Subject, m.Preview = meta.Subject, meta.Preview
	}
}

// RawMessage is an opened message: the RFC 5322 bytes, seekable, with a
// known size. Close it when done.
type RawMessage struct {
	io.ReadSeeker
	io.ReaderAt
	size int64
	c    io.Closer
}

// Size is the length of the raw message.
func (r *RawMessage) Size() int64 { return r.size }

// Close releases the file (a no-op for decrypted messages).
func (r *RawMessage) Close() error {
	if r.c != nil {
		return r.c.Close()
	}
	return nil
}

// OpenMessage opens the raw RFC 5322 bytes of a message. A sealed message is
// decrypted into memory with the context's keyring (crypt.WithKeyring) and
// its integrity checked before anything is returned; without one the result
// is crypt.ErrLocked.
func (s *Store) OpenMessage(ctx context.Context, m *Message) (*RawMessage, error) {
	if m.Sealed {
		kr, ok := crypt.KeyringFrom(ctx, m.UserID)
		if !ok {
			return nil, crypt.ErrLocked
		}
		b, err := s.openSealed(kr, m)
		if err != nil {
			return nil, err
		}
		r := bytes.NewReader(b)
		return &RawMessage{ReadSeeker: r, ReaderAt: r, size: int64(len(b))}, nil
	}
	f, err := s.blobs.Open(m.BlobHash)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	return &RawMessage{ReadSeeker: f, ReaderAt: f, size: fi.Size(), c: f}, nil
}

func (s *Store) openSealed(kr *crypt.Keyring, m *Message) ([]byte, error) {
	f, err := s.blobs.Open(m.BlobHash)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// Bounded by the message size limit (or the recorded size of an older,
	// larger message), so a broken blob cannot exhaust memory.
	limit := max(s.maxMsg, m.Size)
	if limit <= 0 {
		limit = m.Size
	}
	return kr.Open(bufio.NewReaderSize(f, 64<<10), limit)
}

// ---------------------------------------------------------------- sealing existing mail

// UsersToSeal lists users with an active key who still have messages whose
// blob is plaintext.
func (s *Store) UsersToSeal(ctx context.Context) ([]int64, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT k.user_id FROM user_keys k WHERE k.active = 1 AND EXISTS (
		SELECT 1 FROM messages m JOIN blobs b ON b.id = m.blob_id WHERE m.user_id = k.user_id AND b.sealed = 0)
		ORDER BY k.user_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// PlainBlobs returns up to limit ids of plaintext blobs that messages of the
// user reference, newest first (recent mail is the most interesting to
// protect and to read).
func (s *Store) PlainBlobs(ctx context.Context, userID int64, limit int) ([]int64, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT m.blob_id FROM messages m JOIN blobs b ON b.id = m.blob_id
		WHERE m.user_id = ? AND b.sealed = 0 GROUP BY m.blob_id ORDER BY MAX(m.internal_date) DESC LIMIT ?`, userID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// SealExisting seals one plaintext blob of a keyed user: it encrypts the
// blob (only the public key is needed) outside the writer lock, then swaps
// blob_id of every message of the user that references it, moves subject and
// preview into enc_meta and indexes only sender and recipients. UID, flags
// and MODSEQ stay, so mail apps see no change. Other users sharing the
// plaintext blob keep it. It returns the number of messages swapped (0 if
// they changed in between or the user has no key).
func (s *Store) SealExisting(ctx context.Context, userID, blobID int64) (int, error) {
	pub, err := s.ActivePublicKey(ctx, userID)
	if errors.Is(err, ErrNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	m, err := readMessage(ctx, s.r.QueryRowContext(ctx, `SELECT `+msgCols+msgFrom+`WHERE m.user_id = ? AND m.blob_id = ? AND b.sealed = 0
		LIMIT 1`, userID, blobID))
	if errors.Is(err, ErrNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	sp, err := s.seal(pub, func() (io.ReadCloser, error) { return s.blobs.Open(m.BlobHash) },
		crypt.Meta{Subject: m.Subject, Preview: m.Preview})
	if errors.Is(err, os.ErrNotExist) {
		return 0, fmt.Errorf("store: blob %d is missing: %w", blobID, err)
	}
	if err != nil {
		return 0, err
	}
	defer sp.Close()
	env := m.Envelope()
	sp.Meta = &mailmsg.Meta{From: env.From, To: env.To, Cc: env.Cc, Bcc: env.Bcc}
	sp.Size, sp.sealedFor = m.Size, userID

	var n int64
	err = s.Write(ctx, func(tx *Tx) error {
		newID, err := tx.ensureBlob(ctx, sp, true)
		if err != nil {
			return err
		}
		// The triggers move the references (messages_au_blob) and only allow
		// swapping to a sealed blob (messages_seal_only).
		res, err := tx.ExecContext(ctx, `UPDATE messages SET blob_id = ?, enc_meta = ?, subject = '', preview = ''
			WHERE user_id = ? AND blob_id = ?`, newID, sp.EncMeta, userID, blobID)
		if err != nil {
			return fmt.Errorf("store: seal existing: %w", err)
		}
		n, _ = res.RowsAffected()
		tx.sweep = true // the plaintext blob may have lost its last reference
		return nil
	})
	return int(n), err
}

// ErrCheckpointBusy: a reader kept a WAL checkpoint from completing, so pages
// may still be in the WAL. Try again later.
var ErrCheckpointBusy = errors.New("store: WAL checkpoint busy")

// ErrNoSpace: the data volume has too little free space for a VACUUM.
var ErrNoSpace = errors.New("store: not enough free space to rebuild the database")

// Compact merges the full-text index, rebuilds the database file and
// checkpoints the WAL, so pages that held plaintext are gone, free space
// inside pages included (secure_delete alone leaves some of that). (With
// FTS5 secure-delete a deleted row's words already leave the index at
// once.) It holds the writer lock for the whole run: call it rarely.
// ErrCheckpointBusy means a checkpoint did not complete; ErrNoSpace that
// it did not start (see prepareVacuum).
func (s *Store) Compact(ctx context.Context) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if err := s.prepareVacuum(ctx); err != nil {
		return err
	}
	// Back to SQLite's default afterwards: the setting is process-wide, and
	// a directory that goes away later must not break temporary files.
	defer s.w.ExecContext(context.WithoutCancel(ctx), `PRAGMA temp_store_directory = ''`)
	if _, err := s.w.ExecContext(ctx, `INSERT INTO message_fts (message_fts) VALUES ('optimize')`); err != nil {
		return fmt.Errorf("store: compact: optimize: %w", err)
	}
	if err := s.checkpointLocked(ctx); err != nil {
		return err
	}
	if beforeVacuum != nil {
		beforeVacuum()
	}
	if _, err := s.w.ExecContext(ctx, `VACUUM`); err != nil {
		return fmt.Errorf("store: compact: vacuum: %w", err)
	}
	return s.checkpointLocked(ctx)
}

// freeSpace is diskFree, and beforeVacuum runs right before Compact's
// VACUUM (tests replace them).
var (
	freeSpace    = diskFree
	beforeVacuum func()
)

// vacuumTempDir is where SQLite puts its temporary files (VACUUM's copy of
// the database among them): on the data volume, next to the database. The
// default would be the OS temp directory, on the RAM-only host a small
// tmpfs in memory. Under "tmp", so backups leave it out.
func (s *Store) vacuumTempDir() string { return filepath.Join(s.dir, "tmp", "sqlite") }

// prepareVacuum (writer lock held) points SQLite's temporary files at
// vacuumTempDir and checks that the data volume has room for a VACUUM:
// about twice the database and its WAL (the temporary copy, and the WAL
// the rebuilt pages pass through). ErrNoSpace when it has not.
//
// The directory is set with PRAGMA temp_store_directory, which SQLite's
// file layer reads before SQLITE_TMPDIR or TMPDIR (the driver copies the
// environment once, at its first connection, so setting those later would
// not be seen). It is process-wide (SQLite guards it with a mutex), so
// Compact sets it for its run only.
func (s *Store) prepareVacuum(ctx context.Context) error {
	tmp := s.vacuumTempDir()
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return fmt.Errorf("store: vacuum temp dir: %w", err)
	}
	db := filepath.Join(s.dir, "uplancemail.db")
	var need int64
	for _, f := range []string{db, db + "-wal"} {
		if fi, err := os.Stat(f); err == nil {
			need += 2 * fi.Size()
		}
	}
	if free, _, err := freeSpace(s.dir); err == nil && free < need {
		return fmt.Errorf("%w: needs about %d bytes, %d free", ErrNoSpace, need, free)
	}
	if _, err := s.w.ExecContext(ctx, `PRAGMA temp_store_directory = '`+strings.ReplaceAll(tmp, "'", "''")+`'`); err != nil {
		return fmt.Errorf("store: vacuum temp dir: %w", err)
	}
	return nil
}

// Checkpoint runs a truncating WAL checkpoint and nothing else: the page
// images in the WAL, with what an update overwrote or a delete removed, are
// gone from it. secure_delete (on for every connection, see Open) zeroes
// what SQLite frees, but unused space inside a page can still hold pieces
// of old rows; only Compact (VACUUM) removes those. The writer lock is held
// only for the checkpoint. ErrCheckpointBusy means a reader kept it from
// completing.
func (s *Store) Checkpoint(ctx context.Context) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return s.checkpointLocked(ctx)
}

// checkpointLocked runs a truncating WAL checkpoint (writer lock held) and
// checks its result row: busy = 1 means it could not complete.
func (s *Store) checkpointLocked(ctx context.Context) error {
	var busy, logFrames, done int
	if err := s.w.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logFrames, &done); err != nil {
		return fmt.Errorf("store: compact: checkpoint: %w", err)
	}
	if busy != 0 {
		return ErrCheckpointBusy
	}
	return nil
}

// SealedAdded is the Data of a MessageAdded event for a sealed message: the
// subject the delivery path had in memory, for in-process consumers (push
// notifications). It never reaches a client or the database.
type SealedAdded struct{ subject string }

// Subject is the plaintext subject of the new message.
func (a *SealedAdded) Subject() string { return a.subject }

// MarshalJSON keeps the subject out of serialized events.
func (a *SealedAdded) MarshalJSON() ([]byte, error) { return []byte("null"), nil }

// ---------------------------------------------------------------- client-sealed messages

// ErrNotOpenPGP: client-sealed data is not an OpenPGP message encrypted to
// one of the user's keys.
var ErrNotOpenPGP = fmt.Errorf("%w: not an OpenPGP message to your key", ErrInvalid)

// ErrNoKey: the user has no key, so nothing can be sealed for them.
var ErrNoKey = fmt.Errorf("%w: this account has no encryption key", ErrInvalid)

// OpenStored opens a message's blob exactly as stored: the OpenPGP message of
// a sealed one (for the browser to decrypt, docs/E2EE.md stage B), the raw
// bytes otherwise. Nothing is decrypted.
func (s *Store) OpenStored(m *Message) (*os.File, error) {
	return s.blobs.Open(m.BlobHash)
}

// ClientSealed describes a message the browser sealed itself (stage B
// drafts): what the server may know about it in plaintext.
type ClientSealed struct {
	Meta    *mailmsg.Meta // ids, addresses, date, attachment flag; Subject, Preview and Text stay empty
	Size    int64         // RFC822.SIZE of the plaintext
	EncMeta []byte        // sealed crypt.Meta
}

// maxEncMeta bounds a client-sealed meta (subject + preview JSON).
const maxEncMeta = 64 << 10

// PrepareClientSealed stages r, an OpenPGP message the client encrypted to
// one of userID's keys, as a sealed Prepared for that user. It checks that r
// and c.EncMeta are encrypted messages addressed to the user's keys (it
// cannot check the plaintext). maxSize bounds the ciphertext.
func (s *Store) PrepareClientSealed(ctx context.Context, userID int64, r io.Reader, maxSize int64, c ClientSealed) (*Prepared, error) {
	if c.Meta == nil || c.Size <= 0 || len(c.EncMeta) == 0 || len(c.EncMeta) > maxEncMeta {
		return nil, fmt.Errorf("%w: incomplete sealed message", ErrInvalid)
	}
	ids, err := s.userKeyIDs(ctx, userID)
	if err != nil {
		return nil, err
	}
	if err := checkSealedTo(bytes.NewReader(c.EncMeta), ids); err != nil {
		return nil, err
	}
	st, err := s.blobs.Stage(r, maxSize)
	if err != nil {
		if errors.Is(err, blob.ErrTooLarge) {
			return nil, ErrTooLarge
		}
		return nil, err
	}
	f, err := st.Open()
	if err == nil {
		err = checkSealedTo(bufio.NewReaderSize(f, 64<<10), ids)
		f.Close()
	}
	if err != nil {
		st.Discard()
		return nil, err
	}
	meta := *c.Meta
	meta.Subject, meta.Preview, meta.Text, meta.AttachmentNames = "", "", "", nil
	return &Prepared{Meta: &meta, Hash: st.Hash, Size: c.Size, Sealed: true, EncMeta: c.EncMeta,
		sealedFor: userID, staged: st}, nil
}

// CheckSealedTo checks that r is an OpenPGP message whose session key is
// encrypted only to the user's own keys (active or not), and nothing else:
// what a client sealed itself (contacts and calendars, docs/E2EE.md stage D).
// It cannot check the plaintext. ErrNotOpenPGP when it is not; ErrNoKey when
// the user has none.
func (s *Store) CheckSealedTo(ctx context.Context, userID int64, r io.Reader) error {
	ids, err := s.userKeyIDs(ctx, userID)
	if err != nil {
		return err
	}
	return checkSealed(r, ids, true)
}

// userKeyIDs lists the key ids (primary and subkeys) of every key of the
// user, active or not.
func (s *Store) userKeyIDs(ctx context.Context, userID int64) (map[uint64]bool, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT public_key FROM user_keys WHERE user_id = ?`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := map[uint64]bool{}
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		el, err := openpgp.ReadKeyRing(bytes.NewReader(raw))
		if err != nil {
			continue
		}
		for _, e := range el {
			ids[e.PrimaryKey.KeyId] = true
			for _, sk := range e.Subkeys {
				ids[sk.PublicKey.KeyId] = true
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, ErrNoKey
	}
	return ids, nil
}

// checkSealedTo checks the packet structure of an OpenPGP message: one or
// more public-key encrypted session keys, at least one to a key in ids, then
// exactly one integrity-protected encrypted data packet, and nothing else.
// The encrypted data is read through (not decrypted) so a truncated message
// is refused too.
func checkSealedTo(r io.Reader, ids map[uint64]bool) error { return checkSealed(r, ids, false) }

// checkSealed is checkSealedTo; with only, every session key must be
// encrypted to a key in ids (nobody else can open the message).
func checkSealed(r io.Reader, ids map[uint64]bool, only bool) error {
	mine, data := false, false
	for {
		p, err := packet.Read(r)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || data {
			return ErrNotOpenPGP
		}
		switch p := p.(type) {
		case *packet.EncryptedKey:
			if only && !ids[p.KeyId] {
				return ErrNotOpenPGP
			}
			mine = mine || ids[p.KeyId]
		case *packet.SymmetricallyEncrypted:
			if !p.IntegrityProtected {
				return ErrNotOpenPGP
			}
			if _, err := io.Copy(io.Discard, p.Contents); err != nil {
				return ErrNotOpenPGP
			}
			data = true
		case *packet.AEADEncrypted:
			if _, err := io.Copy(io.Discard, p.Contents); err != nil {
				return ErrNotOpenPGP
			}
			data = true
		default:
			return ErrNotOpenPGP
		}
	}
	if !mine || !data {
		return ErrNotOpenPGP
	}
	return nil
}
