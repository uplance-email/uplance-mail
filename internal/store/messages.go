package store

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/blob"
	"uplancemail/internal/crypt"
	"uplancemail/internal/events"
	"uplancemail/internal/mailmsg"
)

// ErrTooLarge is returned by PrepareMessage when the message exceeds
// Options.MaxMessageBytes.
var ErrTooLarge = errors.New("store: message too large")

// Flags is the bitmask of IMAP system flags (messages.flags). Everything
// else ($Forwarded, $Junk, user labels) is a keyword.
type Flags uint32

const (
	FlagSeen Flags = 1 << iota
	FlagAnswered
	FlagFlagged
	FlagDeleted
	FlagDraft

	flagsAll = FlagSeen | FlagAnswered | FlagFlagged | FlagDeleted | FlagDraft
)

func (f Flags) Has(x Flags) bool { return f&x == x }

// Envelope is the JSON stored in messages.envelope.
type Envelope struct {
	From       []mailmsg.Address `json:"from,omitempty"`
	Sender     []mailmsg.Address `json:"sender,omitempty"`
	ReplyTo    []mailmsg.Address `json:"replyTo,omitempty"`
	To         []mailmsg.Address `json:"to,omitempty"`
	Cc         []mailmsg.Address `json:"cc,omitempty"`
	Bcc        []mailmsg.Address `json:"bcc,omitempty"`
	References []string          `json:"references,omitempty"`
}

// Message is one row of the messages table: a message in a mailbox.
type Message struct {
	ID           int64
	UserID       int64
	MailboxID    int64
	UID          uint32
	ModSeq       uint64
	BlobID       int64
	BlobHash     string
	ThreadID     int64
	Size         int64
	InternalDate time.Time
	Flags        Flags
	Keywords     []string

	MessageID      string
	InReplyTo      string
	Subject        string
	FromName       string
	FromAddr       string
	SentAt         time.Time // Date header; zero if absent
	EnvelopeJSON   string    // decode with Envelope()
	Preview        string
	HasAttachments bool

	// Sealed: the blob is an OpenPGP message to the user's key, and Subject
	// and Preview come from EncMeta, decrypted with the context's keyring
	// (crypt.WithKeyring). Locked: they could not be decrypted (no keyring).
	Sealed  bool
	EncMeta []byte
	Locked  bool

	// DeliveredTo is the envelope recipient that delivered the message to
	// this user: their address, alias or catch-all match, lower case and
	// without a "+tag". "" when there was no envelope (IMAP APPEND, Sent
	// copies, drafts) or the message predates the column.
	DeliveredTo string
}

// Envelope decodes the cached address lists.
func (m *Message) Envelope() Envelope {
	var e Envelope
	_ = json.Unmarshal([]byte(m.EnvelopeJSON), &e)
	return e
}

const msgCols = `m.id, m.user_id, m.mailbox_id, m.uid, m.modseq, m.blob_id, b.hash, m.thread_id, m.size,
	m.internal_date, m.flags, m.keywords, m.message_id, m.in_reply_to, m.subject, m.from_name, m.from_addr,
	m.sent_at, m.envelope, m.preview, m.has_attachments, b.sealed, m.enc_meta, m.delivered_to`

const msgFrom = ` FROM messages m JOIN blobs b ON b.id = m.blob_id `

func scanMessage(row interface{ Scan(...any) error }) (*Message, error) {
	var m Message
	var date, sent int64
	var kw string
	err := row.Scan(&m.ID, &m.UserID, &m.MailboxID, &m.UID, &m.ModSeq, &m.BlobID, &m.BlobHash, &m.ThreadID, &m.Size,
		&date, &m.Flags, &kw, &m.MessageID, &m.InReplyTo, &m.Subject, &m.FromName, &m.FromAddr,
		&sent, &m.EnvelopeJSON, &m.Preview, &m.HasAttachments, &m.Sealed, &m.EncMeta, &m.DeliveredTo)
	if err != nil {
		return nil, notFound(err)
	}
	m.InternalDate, m.SentAt = msTime(date), msTime(sent)
	m.Keywords = splitKeywords(kw)
	return &m, nil
}

func queryMessages(ctx context.Context, q queryer, query string, args ...any) ([]*Message, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Message
	for rows.Next() {
		m, err := scanMessage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	fillSealed(ctx, out...)
	return out, nil
}

// readMessage is scanMessage + fillSealed for single-row reads.
func readMessage(ctx context.Context, row *sql.Row) (*Message, error) {
	m, err := scanMessage(row)
	if err == nil {
		fillSealed(ctx, m)
	}
	return m, err
}

// ---------------------------------------------------------------- keywords

func splitKeywords(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, " ")
}

// MaxKeywords caps the keywords of one message: they are stored in its row
// and sent with every FLAGS response, so a client must not grow them freely.
const MaxKeywords = 50

// NormalizeKeywords validates IMAP keywords (atoms), removes duplicates
// case-insensitively and sorts them. More than MaxKeywords is ErrInvalid.
func NormalizeKeywords(in []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, k := range in {
		if k == "" || len(k) > 64 || k[0] == '\\' {
			return nil, fmt.Errorf("%w: keyword %q", ErrInvalid, k)
		}
		for i := 0; i < len(k); i++ {
			if c := k[i]; c <= ' ' || c >= 0x7f || strings.IndexByte(`(){%*"\]`, c) >= 0 {
				return nil, fmt.Errorf("%w: keyword %q", ErrInvalid, k)
			}
		}
		if l := strings.ToLower(k); !seen[l] {
			seen[l] = true
			out = append(out, k)
		}
	}
	if len(out) > MaxKeywords {
		return nil, fmt.Errorf("%w: more than %d keywords", ErrInvalid, MaxKeywords)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i]) < strings.ToLower(out[j]) })
	return out, nil
}

func mergeKeywords(cur, delta []string, op FlagOp) ([]string, error) {
	switch op {
	case FlagsReplace:
		return delta, nil
	case FlagsAdd:
		return NormalizeKeywords(append(append([]string{}, cur...), delta...))
	default: // remove
		drop := map[string]bool{}
		for _, k := range delta {
			drop[strings.ToLower(k)] = true
		}
		var out []string
		for _, k := range cur {
			if !drop[strings.ToLower(k)] {
				out = append(out, k)
			}
		}
		return out, nil
	}
}

// ---------------------------------------------------------------- prepare / blobs

// Prepared is a message whose bytes are staged on disk and whose headers are
// parsed. It can be appended to any number of mailboxes (one blob, N rows).
//
// A sealed Prepared (SealFor) stages the OpenPGP message instead and can only
// be appended to mailboxes of the user it was sealed for. Its Meta is still
// the plaintext one, in memory only, for rules, threading and notifications.
type Prepared struct {
	Meta *mailmsg.Meta
	Hash string // of the staged bytes (the ciphertext when Sealed)
	Size int64  // RFC822.SIZE of the plaintext message

	Sealed  bool
	EncMeta []byte // sealed crypt.Meta; set when Sealed

	sealedFor int64
	staged    *blob.Staged
}

// PrepareMessage streams r to the spool (never the data volume: it may be
// mail that must only be stored sealed) and parses it. The caller must Close
// the result (after the appends) to release staging space. Until then the
// Prepared can be used in any number of transactions.
func (s *Store) PrepareMessage(ctx context.Context, r io.Reader) (*Prepared, error) {
	return s.PrepareReceived(ctx, r, 0)
}

// PrepareReceived is PrepareMessage for a message whose size was checked
// against the limit as received, with trace bytes added on top since
// (Return-Path, Received, the checks' fields): those do not count, so a
// message of exactly the limit is still stored.
func (s *Store) PrepareReceived(ctx context.Context, r io.Reader, trace int64) (*Prepared, error) {
	limit := s.maxMsg
	if limit > 0 && trace > 0 {
		limit += trace
	}
	st, err := s.blobs.StageSpool(r, limit)
	if err != nil {
		if errors.Is(err, blob.ErrTooLarge) {
			return nil, ErrTooLarge
		}
		return nil, err
	}
	f, err := st.Open()
	if err != nil {
		st.Discard()
		return nil, err
	}
	meta := mailmsg.ParseMeta(bufio.NewReaderSize(f, 64<<10))
	f.Close()
	return &Prepared{Meta: meta, Hash: st.Hash, Size: st.Size, staged: st}, nil
}

// Open returns the staged bytes: the raw message, or the OpenPGP message
// when Sealed.
func (p *Prepared) Open() (*os.File, error) { return p.staged.Open() }

// Close discards the staged file if it was never committed. Idempotent.
func (p *Prepared) Close() { p.staged.Discard() }

// ensureBlob makes the prepared message's blob durable (file + row, and with
// index its FTS row) and returns its id. It does not add a reference. Blobs
// that only a feature table holds (RetainBlob) are not indexed: for a keyed
// sender that would put the plaintext of outgoing mail into the database. A
// later mailbox append that reuses such a blob indexes it then.
func (tx *Tx) ensureBlob(ctx context.Context, p *Prepared, index bool) (int64, error) {
	if p == nil || p.staged == nil {
		return 0, fmt.Errorf("%w: nil prepared message", ErrInvalid)
	}
	var id int64
	var indexed bool
	err := tx.QueryRowContext(ctx, `SELECT id, fts FROM blobs WHERE hash = ?`, p.Hash).Scan(&id, &indexed)
	if err != nil && err != sql.ErrNoRows {
		return 0, err
	}
	exists := err == nil
	// Runs under the store's writer lock, like every blob removal, so the
	// file cannot disappear between this call and our commit. Commit also
	// restores a file that was removed since an earlier use of p.
	if err := p.staged.Commit(); err != nil {
		return 0, err
	}
	if exists {
		if index && !indexed {
			if err := tx.indexBlob(ctx, id, p); err != nil {
				return 0, err
			}
		}
		return id, nil
	}
	// blobs.size is what is on disk (the ciphertext of a sealed message).
	res, err := tx.ExecContext(ctx, `INSERT INTO blobs (hash, size, refcount, created_at, sealed, fts) VALUES (?, ?, 0, ?, ?, 0)`,
		p.Hash, p.staged.Size, tx.Now(), b2i(p.Sealed))
	if err != nil {
		return 0, err
	}
	id, _ = res.LastInsertId()
	if index {
		if err := tx.indexBlob(ctx, id, p); err != nil {
			return 0, err
		}
	}
	// If nothing ends up referencing the new row (caller error/rollback is
	// the normal case, which undoes it anyway), the sweep removes it.
	tx.sweep = true
	return id, nil
}

// indexBlob writes the blob's FTS row and marks the blob indexed.
func (tx *Tx) indexBlob(ctx context.Context, id int64, p *Prepared) error {
	m := p.Meta
	if m == nil {
		return fmt.Errorf("%w: prepared message without meta", ErrInvalid)
	}
	var rcpt strings.Builder
	for _, l := range [][]mailmsg.Address{m.To, m.Cc, m.Bcc} {
		for _, a := range l {
			rcpt.WriteString(a.Name + " " + a.Email + " ")
		}
	}
	var from strings.Builder
	for _, a := range m.From {
		from.WriteString(a.Name + " " + a.Email + " ")
	}
	subject, body, atts := m.Subject, m.Text, strings.Join(m.AttachmentNames, " ")
	if p.Sealed {
		// The server may only know who wrote to whom (docs/E2EE.md).
		subject, body, atts = "", "", ""
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO message_fts (rowid, subject, sender, recipients, body, attachments)
		VALUES (?, ?, ?, ?, ?, ?)`, id, subject, from.String(), rcpt.String(), body, atts); err != nil {
		return fmt.Errorf("store: fts insert: %w", err)
	}
	_, err := tx.ExecContext(ctx, `UPDATE blobs SET fts = 1 WHERE id = ?`, id)
	return err
}

// RetainBlob stores the prepared message's blob (if new) and adds one
// reference to it on behalf of a feature table (e.g. the outbound queue).
// Pair every RetainBlob/RetainBlobID with exactly one ReleaseBlob. A new
// blob is not full-text indexed (see ensureBlob).
func (tx *Tx) RetainBlob(ctx context.Context, p *Prepared) (blobID int64, err error) {
	if blobID, err = tx.ensureBlob(ctx, p, false); err != nil {
		return 0, err
	}
	return blobID, tx.RetainBlobID(ctx, blobID)
}

// RetainBlobID adds one reference to an existing blob.
func (tx *Tx) RetainBlobID(ctx context.Context, blobID int64) error {
	res, err := tx.ExecContext(ctx, `UPDATE blobs SET refcount = refcount + 1 WHERE id = ?`, blobID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: blob %d", ErrNotFound, blobID)
	}
	return nil
}

// ReleaseBlob drops one reference; the blob is deleted at commit if it was
// the last one.
func (tx *Tx) ReleaseBlob(ctx context.Context, blobID int64) error {
	tx.sweep = true
	_, err := tx.ExecContext(ctx, `UPDATE blobs SET refcount = refcount - 1 WHERE id = ?`, blobID)
	return err
}

// OpenBlob opens a plaintext blob by id (for feature tables that hold blob
// references, like the outbound queue). Sealed blobs are refused: they are
// only readable through OpenMessage with a keyring.
func (s *Store) OpenBlob(ctx context.Context, blobID int64) (*os.File, error) {
	var hash string
	var sealed bool
	if err := s.r.QueryRowContext(ctx, `SELECT hash, sealed FROM blobs WHERE id = ?`, blobID).Scan(&hash, &sealed); err != nil {
		return nil, notFound(err)
	}
	if sealed {
		return nil, fmt.Errorf("%w: blob %d is sealed", ErrInvalid, blobID)
	}
	return s.blobs.Open(hash)
}

// ---------------------------------------------------------------- append

type AppendParams struct {
	MailboxID    int64
	Message      *Prepared
	Flags        Flags
	Keywords     []string
	InternalDate time.Time // zero = now
	IgnoreQuota  bool      // e.g. system-generated bounces
	// DeliveredTo: the envelope recipient that led to this user (delivery
	// only; normalized with BaseAddress). "" for IMAP APPEND, Sent copies
	// and drafts, which have no envelope.
	DeliveredTo string
}

// AppendMessage adds a prepared message to a mailbox: stores the blob once,
// indexes it, assigns thread, UID and MODSEQ, updates counters/quota (via
// triggers) and emits MessageAdded. A plaintext message for a user with a
// key is sealed first, outside the write transaction.
func (s *Store) AppendMessage(ctx context.Context, p AppendParams) (*Message, error) {
	if p.Message == nil || p.Message.Meta == nil {
		return nil, fmt.Errorf("%w: AppendParams.Message is required", ErrInvalid)
	}
	if !p.Message.Sealed {
		var userID int64
		if err := s.r.QueryRowContext(ctx, `SELECT user_id FROM mailboxes WHERE id = ?`, p.MailboxID).Scan(&userID); err != nil {
			return nil, notFound(err)
		}
		sp, err := s.SealFor(ctx, p.Message, userID)
		if err != nil {
			return nil, err
		}
		if sp != p.Message {
			defer sp.Close()
			p.Message = sp
		}
	}
	var m *Message
	err := s.Write(ctx, func(tx *Tx) error {
		var err error
		m, err = tx.AppendMessage(ctx, p)
		return err
	})
	return m, err
}

// AppendRaw is PrepareMessage + AppendMessage for a single destination.
func (s *Store) AppendRaw(ctx context.Context, p AppendParams, r io.Reader) (*Message, error) {
	prep, err := s.PrepareMessage(ctx, r)
	if err != nil {
		return nil, err
	}
	defer prep.Close()
	p.Message = prep
	return s.AppendMessage(ctx, p)
}

func (tx *Tx) checkQuota(ctx context.Context, userID, add int64) error {
	var quota, used int64
	if err := tx.QueryRowContext(ctx, `SELECT quota_bytes, used_bytes FROM users WHERE id = ?`, userID).Scan(&quota, &used); err != nil {
		return notFound(err)
	}
	if quota > 0 && used+add > quota {
		return ErrQuotaExceeded
	}
	return nil
}

// allocUIDs reserves n UIDs and one new MODSEQ in a mailbox.
func (tx *Tx) allocUIDs(ctx context.Context, mailboxID int64, n int) (firstUID uint32, modseq uint64, err error) {
	var next int64
	err = tx.QueryRowContext(ctx, `UPDATE mailboxes SET uidnext = uidnext + ?, highest_modseq = highest_modseq + 1
		WHERE id = ? RETURNING uidnext, highest_modseq`, n, mailboxID).Scan(&next, &modseq)
	if err != nil {
		return 0, 0, notFound(err)
	}
	if next > 0xffffffff {
		return 0, 0, fmt.Errorf("store: mailbox %d ran out of UIDs", mailboxID)
	}
	return uint32(next - int64(n)), modseq, nil
}

func (tx *Tx) bumpModSeq(ctx context.Context, mailboxID int64) (modseq uint64, err error) {
	err = tx.QueryRowContext(ctx, `UPDATE mailboxes SET highest_modseq = highest_modseq + 1 WHERE id = ?
		RETURNING highest_modseq`, mailboxID).Scan(&modseq)
	return modseq, notFound(err)
}

func (tx *Tx) AppendMessage(ctx context.Context, p AppendParams) (*Message, error) {
	if p.Message == nil || p.Message.Meta == nil {
		return nil, fmt.Errorf("%w: AppendParams.Message is required", ErrInvalid)
	}
	if p.Flags&^flagsAll != 0 {
		return nil, fmt.Errorf("%w: unknown flag bits", ErrInvalid)
	}
	kws, err := NormalizeKeywords(p.Keywords)
	if err != nil {
		return nil, err
	}
	mb, err := tx.mailbox(ctx, p.MailboxID)
	if err != nil {
		return nil, err
	}
	if err := tx.checkSealed(ctx, mb.UserID, p.Message); err != nil {
		return nil, err
	}
	if !p.IgnoreQuota {
		if err := tx.checkQuota(ctx, mb.UserID, p.Message.Size); err != nil {
			return nil, err
		}
	}
	blobID, err := tx.ensureBlob(ctx, p.Message, true)
	if err != nil {
		return nil, err
	}
	meta := p.Message.Meta
	threadID, err := tx.assignThread(ctx, mb.UserID, meta)
	if err != nil {
		return nil, err
	}
	uid, modseq, err := tx.allocUIDs(ctx, mb.ID, 1)
	if err != nil {
		return nil, err
	}
	date := p.InternalDate
	if date.IsZero() {
		date = tx.s.now()
	}
	env, err := json.Marshal(Envelope{From: meta.From, Sender: meta.Sender, ReplyTo: meta.ReplyTo,
		To: meta.To, Cc: meta.Cc, Bcc: meta.Bcc, References: meta.References})
	if err != nil {
		return nil, err
	}
	var fromName, fromAddr string
	if len(meta.From) > 0 {
		fromName, fromAddr = meta.From[0].Name, strings.ToLower(meta.From[0].Email)
	}
	subject, preview := meta.Subject, meta.Preview
	var deliveredTo string
	if p.DeliveredTo != "" {
		// Not an address (a bounce's UserRoute to a bare name): no value
		// rather than a failed delivery.
		deliveredTo, _ = BaseAddress(p.DeliveredTo)
	}
	var encMeta []byte
	if p.Message.Sealed {
		subject, preview, encMeta = "", "", p.Message.EncMeta
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO messages (user_id, mailbox_id, uid, modseq, blob_id, thread_id, size,
			internal_date, flags, keywords, message_id, in_reply_to, subject, from_name, from_addr, sent_at,
			envelope, preview, has_attachments, enc_meta, delivered_to)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		mb.UserID, mb.ID, uid, modseq, blobID, threadID, p.Message.Size,
		date.UnixMilli(), p.Flags, strings.Join(kws, " "), meta.MessageID, meta.InReplyTo, subject,
		fromName, fromAddr, timeMS(meta.Date), string(env), preview, b2i(meta.HasAttachments), encMeta, deliveredTo)
	if err != nil {
		return nil, fmt.Errorf("store: insert message: %w", err)
	}
	id, _ := res.LastInsertId()
	ev := events.Event{Type: events.MessageAdded, UserID: mb.UserID, MailboxID: mb.ID, MessageID: id,
		UID: uid, ModSeq: modseq, ThreadID: threadID}
	if p.Message.Sealed {
		ev.Data = &SealedAdded{subject: meta.Subject}
	}
	tx.Emit(ev)
	m, err := scanMessage(tx.QueryRowContext(ctx, `SELECT `+msgCols+msgFrom+`WHERE m.id = ?`, id))
	if err == nil && m.Sealed {
		// The caller has the plaintext anyway (rules, notifications); it is
		// only returned in memory, never stored.
		m.Subject, m.Preview = meta.Subject, meta.Preview
	}
	return m, err
}

// assignThread finds the thread a message belongs to via Message-ID,
// References and In-Reply-To, merging threads that turn out to be connected.
func (tx *Tx) assignThread(ctx context.Context, userID int64, meta *mailmsg.Meta) (int64, error) {
	refs := make([]string, 0, len(meta.References)+1)
	seen := map[string]bool{}
	add := func(r string) {
		if r != "" && len(r) <= 500 && !seen[r] {
			seen[r] = true
			refs = append(refs, r)
		}
	}
	add(meta.MessageID)
	// Long chains: the most recent ancestors are the ones that matter.
	rs := meta.References
	if len(rs) > 50 {
		rs = rs[len(rs)-50:]
	}
	for _, r := range rs {
		add(r)
	}

	var threads []int64
	if len(refs) > 0 {
		args := make([]any, 0, len(refs)+1)
		args = append(args, userID)
		for _, r := range refs {
			args = append(args, r)
		}
		rows, err := tx.QueryContext(ctx, `SELECT DISTINCT thread_id FROM thread_refs WHERE user_id = ? AND ref IN (?`+
			strings.Repeat(", ?", len(refs)-1)+`) ORDER BY thread_id`, args...)
		if err != nil {
			return 0, err
		}
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return 0, err
			}
			threads = append(threads, id)
		}
		if err := rows.Close(); err != nil {
			return 0, err
		}
	}

	var target int64
	if len(threads) == 0 {
		res, err := tx.ExecContext(ctx, `INSERT INTO threads (user_id) VALUES (?)`, userID)
		if err != nil {
			return 0, err
		}
		target, _ = res.LastInsertId()
	} else {
		target = threads[0]
		for _, other := range threads[1:] {
			for _, q := range []string{
				`UPDATE messages SET thread_id = ? WHERE thread_id = ?`,
				`UPDATE thread_refs SET thread_id = ? WHERE thread_id = ?`,
			} {
				if _, err := tx.ExecContext(ctx, q, target, other); err != nil {
					return 0, fmt.Errorf("store: merge threads: %w", err)
				}
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM threads WHERE id = ?`, other); err != nil {
				return 0, fmt.Errorf("store: merge threads: %w", err)
			}
		}
	}
	for _, r := range refs {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO thread_refs (user_id, ref, thread_id) VALUES (?, ?, ?)`,
			userID, r, target); err != nil {
			return 0, err
		}
	}
	return target, nil
}

// ---------------------------------------------------------------- selection helper

// UIDSel selects messages of one mailbox for a bulk operation. The zero value
// selects nothing; All must be set explicitly to address the whole mailbox.
type UIDSel struct {
	All  bool
	UIDs []uint32
}

type msgRef struct {
	id       int64
	uid      uint32
	flags    Flags
	keywords string
	modseq   uint64
	size     int64
	threadID int64
}

// selectRefs returns the selected rows ordered by UID. Unknown UIDs are
// silently skipped (IMAP semantics).
func (tx *Tx) selectRefs(ctx context.Context, mailboxID int64, sel UIDSel) ([]msgRef, error) {
	const cols = `SELECT id, uid, flags, keywords, modseq, size, thread_id FROM messages WHERE mailbox_id = ?`
	var out []msgRef
	run := func(query string, args ...any) error {
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r msgRef
			if err := rows.Scan(&r.id, &r.uid, &r.flags, &r.keywords, &r.modseq, &r.size, &r.threadID); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	}
	if sel.All {
		return out, run(cols+` ORDER BY uid`, mailboxID)
	}
	uids := append([]uint32(nil), sel.UIDs...)
	sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })
	const chunk = 400
	for start := 0; start < len(uids); start += chunk {
		part := uids[start:min(start+chunk, len(uids))]
		args := make([]any, 0, len(part)+1)
		args = append(args, mailboxID)
		var prev uint32
		for i, u := range part {
			if i > 0 && u == prev {
				continue
			}
			prev = u
			args = append(args, u)
		}
		if err := run(cols+` AND uid IN (?`+strings.Repeat(", ?", len(args)-2)+`) ORDER BY uid`, args...); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ---------------------------------------------------------------- flags

type FlagOp int

const (
	FlagsAdd FlagOp = iota
	FlagsRemove
	FlagsReplace
)

type StoreFlagsParams struct {
	MailboxID      int64
	Sel            UIDSel
	Op             FlagOp
	Flags          Flags
	Keywords       []string
	UnchangedSince uint64 // CONDSTORE: skip messages with modseq > this; 0 = unconditional
}

// FlagChange is the new state of a message whose flags changed.
type FlagChange struct {
	ID       int64
	UID      uint32
	Flags    Flags
	Keywords []string
	ModSeq   uint64
}

type StoreFlagsResult struct {
	Changed []FlagChange // messages whose flags/keywords actually changed
	Failed  []uint32     // UIDs rejected by UnchangedSince
	ModSeq  uint64       // mailbox HIGHESTMODSEQ after the operation
}

// StoreFlags changes flags/keywords. All messages changed by one call get the
// same new MODSEQ; messages whose flags would not change are left untouched.
func (s *Store) StoreFlags(ctx context.Context, p StoreFlagsParams) (*StoreFlagsResult, error) {
	var res *StoreFlagsResult
	err := s.Write(ctx, func(tx *Tx) error {
		var err error
		res, err = tx.StoreFlags(ctx, p)
		return err
	})
	return res, err
}

func (tx *Tx) StoreFlags(ctx context.Context, p StoreFlagsParams) (*StoreFlagsResult, error) {
	if p.Flags&^flagsAll != 0 {
		return nil, fmt.Errorf("%w: unknown flag bits", ErrInvalid)
	}
	kws, err := NormalizeKeywords(p.Keywords)
	if err != nil {
		return nil, err
	}
	mb, err := tx.mailbox(ctx, p.MailboxID)
	if err != nil {
		return nil, err
	}
	refs, err := tx.selectRefs(ctx, mb.ID, p.Sel)
	if err != nil {
		return nil, err
	}
	res := &StoreFlagsResult{ModSeq: mb.HighestModSeq}
	type change struct {
		ref   msgRef
		flags Flags
		kw    []string
	}
	var changes []change
	for _, r := range refs {
		if p.UnchangedSince > 0 && r.modseq > p.UnchangedSince {
			res.Failed = append(res.Failed, r.uid)
			continue
		}
		nf := r.flags
		switch p.Op {
		case FlagsAdd:
			nf |= p.Flags
		case FlagsRemove:
			nf &^= p.Flags
		case FlagsReplace:
			nf = p.Flags
		default:
			return nil, fmt.Errorf("%w: flag op", ErrInvalid)
		}
		nk, err := mergeKeywords(splitKeywords(r.keywords), kws, p.Op)
		if err != nil {
			return nil, err
		}
		if nf == r.flags && strings.Join(nk, " ") == r.keywords {
			continue
		}
		changes = append(changes, change{r, nf, nk})
	}
	if len(changes) == 0 {
		return res, nil
	}
	if res.ModSeq, err = tx.bumpModSeq(ctx, mb.ID); err != nil {
		return nil, err
	}
	stmt, err := tx.PrepareContext(ctx, `UPDATE messages SET flags = ?, keywords = ?, modseq = ? WHERE id = ?`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	for _, c := range changes {
		if _, err := stmt.ExecContext(ctx, c.flags, strings.Join(c.kw, " "), res.ModSeq, c.ref.id); err != nil {
			return nil, err
		}
		res.Changed = append(res.Changed, FlagChange{ID: c.ref.id, UID: c.ref.uid, Flags: c.flags, Keywords: c.kw, ModSeq: res.ModSeq})
		tx.Emit(events.Event{Type: events.MessageUpdated, UserID: mb.UserID, MailboxID: mb.ID, MessageID: c.ref.id,
			UID: c.ref.uid, ModSeq: res.ModSeq, ThreadID: c.ref.threadID})
	}
	return res, nil
}

// ---------------------------------------------------------------- copy / move / expunge

// CopyResult maps a source message to its copy.
type CopyResult struct {
	SrcUID uint32
	DstUID uint32
	DstID  int64
}

// CopyMessages copies messages into another mailbox of the same user. The
// copies share the blob, keep flags and INTERNALDATE, and get fresh
// consecutive UIDs in source-UID order.
func (s *Store) CopyMessages(ctx context.Context, srcMailboxID int64, sel UIDSel, dstMailboxID int64) ([]CopyResult, error) {
	var res []CopyResult
	err := s.Write(ctx, func(tx *Tx) error {
		var err error
		res, err = tx.CopyMessages(ctx, srcMailboxID, sel, dstMailboxID)
		return err
	})
	return res, err
}

func (tx *Tx) CopyMessages(ctx context.Context, srcMailboxID int64, sel UIDSel, dstMailboxID int64) ([]CopyResult, error) {
	res, _, err := tx.copyMessages(ctx, srcMailboxID, sel, dstMailboxID, false)
	if err == nil && len(res) > 0 {
		tx.emitTransfer(ctx, EventMessagesCopied, srcMailboxID, dstMailboxID, res)
	}
	return res, err
}

// Events published (in addition to the per-message message.added /
// message.expunged) once per CopyMessages / MoveMessages call, for consumers
// that care where messages came from (e.g. spam training on moves into or
// out of Junk). Delivery never emits them: it appends.
const (
	EventMessagesMoved  events.Type = "message.moved"
	EventMessagesCopied events.Type = "message.copied"
)

// TransferEvent is the Data of EventMessagesMoved / EventMessagesCopied.
// MailboxID of the event is the destination.
type TransferEvent struct {
	FromMailboxID  int64        `json:"fromMailboxId"`
	ToMailboxID    int64        `json:"toMailboxId"`
	FromSpecialUse string       `json:"fromSpecialUse,omitempty"`
	ToSpecialUse   string       `json:"toSpecialUse,omitempty"`
	Messages       []CopyResult `json:"-"` // in-process consumers only

	// The keyring of the session that moved the messages (spam training of
	// sealed mail needs it). In memory only, never stored.
	keyring *crypt.Keyring
}

// EventKeyring returns the keyring of the session that made the transfer,
// or nil.
func (t *TransferEvent) EventKeyring() *crypt.Keyring { return t.keyring }

func (tx *Tx) emitTransfer(ctx context.Context, typ events.Type, srcID, dstID int64, res []CopyResult) {
	src, err := tx.mailbox(ctx, srcID)
	if err != nil {
		return
	}
	dst, err := tx.mailbox(ctx, dstID)
	if err != nil {
		return
	}
	kr, _ := crypt.KeyringFrom(ctx, dst.UserID)
	tx.Emit(events.Event{Type: typ, UserID: dst.UserID, MailboxID: dst.ID, Data: &TransferEvent{
		FromMailboxID: src.ID, ToMailboxID: dst.ID, FromSpecialUse: src.SpecialUse, ToSpecialUse: dst.SpecialUse, Messages: res,
		keyring: kr,
	}})
}

func (tx *Tx) copyMessages(ctx context.Context, srcID int64, sel UIDSel, dstID int64, skipQuota bool) ([]CopyResult, []msgRef, error) {
	src, err := tx.mailbox(ctx, srcID)
	if err != nil {
		return nil, nil, err
	}
	dst, err := tx.mailbox(ctx, dstID)
	if err != nil {
		return nil, nil, err
	}
	if src.UserID != dst.UserID {
		return nil, nil, fmt.Errorf("%w: mailboxes belong to different users", ErrInvalid)
	}
	refs, err := tx.selectRefs(ctx, src.ID, sel)
	if err != nil || len(refs) == 0 {
		return nil, nil, err
	}
	if !skipQuota {
		var total int64
		for _, r := range refs {
			total += r.size
		}
		if err := tx.checkQuota(ctx, dst.UserID, total); err != nil {
			return nil, nil, err
		}
	}
	first, modseq, err := tx.allocUIDs(ctx, dst.ID, len(refs))
	if err != nil {
		return nil, nil, err
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO messages (user_id, mailbox_id, uid, modseq, blob_id, thread_id, size,
			internal_date, flags, keywords, message_id, in_reply_to, subject, from_name, from_addr, sent_at,
			envelope, preview, has_attachments, enc_meta, delivered_to)
		SELECT user_id, ?, ?, ?, blob_id, thread_id, size, internal_date, flags, keywords, message_id, in_reply_to,
			subject, from_name, from_addr, sent_at, envelope, preview, has_attachments, enc_meta, delivered_to
		FROM messages WHERE id = ?`)
	if err != nil {
		return nil, nil, err
	}
	defer stmt.Close()
	out := make([]CopyResult, 0, len(refs))
	for i, r := range refs {
		uid := first + uint32(i)
		res, err := stmt.ExecContext(ctx, dst.ID, uid, modseq, r.id)
		if err != nil {
			return nil, nil, fmt.Errorf("store: copy: %w", err)
		}
		id, _ := res.LastInsertId()
		out = append(out, CopyResult{SrcUID: r.uid, DstUID: uid, DstID: id})
		tx.Emit(events.Event{Type: events.MessageAdded, UserID: dst.UserID, MailboxID: dst.ID, MessageID: id,
			UID: uid, ModSeq: modseq, ThreadID: r.threadID})
	}
	return out, refs, nil
}

// MoveMessages atomically copies messages to dst and expunges them from src
// (IMAP MOVE). The message ids change: use CopyResult.DstID.
func (s *Store) MoveMessages(ctx context.Context, srcMailboxID int64, sel UIDSel, dstMailboxID int64) ([]CopyResult, error) {
	var res []CopyResult
	err := s.Write(ctx, func(tx *Tx) error {
		var err error
		res, err = tx.MoveMessages(ctx, srcMailboxID, sel, dstMailboxID)
		return err
	})
	return res, err
}

func (tx *Tx) MoveMessages(ctx context.Context, srcMailboxID int64, sel UIDSel, dstMailboxID int64) ([]CopyResult, error) {
	if srcMailboxID == dstMailboxID {
		return nil, fmt.Errorf("%w: cannot move within the same mailbox", ErrInvalid)
	}
	src, err := tx.mailbox(ctx, srcMailboxID)
	if err != nil {
		return nil, err
	}
	// A move never grows usage, so it must work for an account at quota.
	res, refs, err := tx.copyMessages(ctx, srcMailboxID, sel, dstMailboxID, true)
	if err != nil || len(refs) == 0 {
		return nil, err
	}
	if _, _, err := tx.expungeRefs(ctx, src, refs); err != nil {
		return nil, err
	}
	tx.emitTransfer(ctx, EventMessagesMoved, srcMailboxID, dstMailboxID, res)
	return res, nil
}

type ExpungeParams struct {
	MailboxID   int64
	Sel         UIDSel
	OnlyDeleted bool // true = IMAP (UID) EXPUNGE: only messages flagged \Deleted
}

// Expunge permanently removes messages and records tombstones. It returns
// the removed UIDs (ascending) and the mailbox HIGHESTMODSEQ afterwards.
func (s *Store) Expunge(ctx context.Context, p ExpungeParams) (uids []uint32, modseq uint64, err error) {
	err = s.Write(ctx, func(tx *Tx) error {
		uids, modseq, err = tx.Expunge(ctx, p)
		return err
	})
	return uids, modseq, err
}

func (tx *Tx) Expunge(ctx context.Context, p ExpungeParams) ([]uint32, uint64, error) {
	mb, err := tx.mailbox(ctx, p.MailboxID)
	if err != nil {
		return nil, 0, err
	}
	refs, err := tx.selectRefs(ctx, mb.ID, p.Sel)
	if err != nil {
		return nil, 0, err
	}
	if p.OnlyDeleted {
		kept := refs[:0]
		for _, r := range refs {
			if r.flags.Has(FlagDeleted) {
				kept = append(kept, r)
			}
		}
		refs = kept
	}
	return tx.expungeRefs(ctx, mb, refs)
}

func (tx *Tx) expungeRefs(ctx context.Context, mb *Mailbox, refs []msgRef) ([]uint32, uint64, error) {
	if len(refs) == 0 {
		return nil, mb.HighestModSeq, nil
	}
	modseq, err := tx.bumpModSeq(ctx, mb.ID)
	if err != nil {
		return nil, 0, err
	}
	del, err := tx.PrepareContext(ctx, `DELETE FROM messages WHERE id = ?`)
	if err != nil {
		return nil, 0, err
	}
	defer del.Close()
	tomb, err := tx.PrepareContext(ctx, `INSERT OR REPLACE INTO expunged (mailbox_id, uid, modseq, expunged_at) VALUES (?, ?, ?, ?)`)
	if err != nil {
		return nil, 0, err
	}
	defer tomb.Close()
	now := tx.Now()
	uids := make([]uint32, 0, len(refs))
	for _, r := range refs {
		if _, err := del.ExecContext(ctx, r.id); err != nil {
			return nil, 0, fmt.Errorf("store: expunge: %w", err)
		}
		if _, err := tomb.ExecContext(ctx, mb.ID, r.uid, modseq, now); err != nil {
			return nil, 0, err
		}
		uids = append(uids, r.uid)
		tx.Emit(events.Event{Type: events.MessageExpunged, UserID: mb.UserID, MailboxID: mb.ID, MessageID: r.id,
			UID: r.uid, ModSeq: modseq, ThreadID: r.threadID})
	}
	tx.sweep = true
	return uids, modseq, nil
}

// ---------------------------------------------------------------- reads

// MessageByID returns a message only if it belongs to userID.
func (s *Store) MessageByID(ctx context.Context, userID, id int64) (*Message, error) {
	return readMessage(ctx, s.r.QueryRowContext(ctx, `SELECT `+msgCols+msgFrom+`WHERE m.id = ? AND m.user_id = ?`, id, userID))
}

func (s *Store) MessageByUID(ctx context.Context, mailboxID int64, uid uint32) (*Message, error) {
	return readMessage(ctx, s.r.QueryRowContext(ctx, `SELECT `+msgCols+msgFrom+`WHERE m.mailbox_id = ? AND m.uid = ?`, mailboxID, uid))
}

// Cursor is a position in the newest-first list order (internal_date, id).
type Cursor struct {
	Date int64 // unix ms
	ID   int64
}

// String encodes the cursor as an opaque URL-safe token.
func (c Cursor) String() string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(c.Date, 36) + "." + strconv.FormatInt(c.ID, 36)))
}

// ParseCursor decodes a token produced by Cursor.String.
func ParseCursor(s string) (Cursor, error) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err == nil {
		if d, i, ok := strings.Cut(string(raw), "."); ok {
			date, err1 := strconv.ParseInt(d, 36, 64)
			id, err2 := strconv.ParseInt(i, 36, 64)
			if err1 == nil && err2 == nil {
				return Cursor{Date: date, ID: id}, nil
			}
		}
	}
	return Cursor{}, fmt.Errorf("%w: cursor", ErrInvalid)
}

// CursorOf returns the cursor that continues a listing after m.
func CursorOf(m *Message) Cursor { return Cursor{Date: m.InternalDate.UnixMilli(), ID: m.ID} }

type ListParams struct {
	MailboxID int64
	Limit     int     // default 50, max 500
	After     *Cursor // exclusive; nil = start at the newest message
}

func clampLimit(n int) int {
	if n <= 0 {
		return 50
	}
	return min(n, 500)
}

// ListMessages pages through a mailbox newest first (web list view).
func (s *Store) ListMessages(ctx context.Context, p ListParams) ([]*Message, error) {
	q := `SELECT ` + msgCols + msgFrom + `WHERE m.mailbox_id = ?`
	args := []any{p.MailboxID}
	if p.After != nil {
		q += ` AND (m.internal_date, m.id) < (?, ?)`
		args = append(args, p.After.Date, p.After.ID)
	}
	return queryMessages(ctx, s.r, q+` ORDER BY m.internal_date DESC, m.id DESC LIMIT ?`, append(args, clampLimit(p.Limit))...)
}

// MessagesByUID returns messages with lo <= uid <= hi in UID order
// (hi = 0 means no upper bound; limit <= 0 means no limit).
func (s *Store) MessagesByUID(ctx context.Context, mailboxID int64, lo, hi uint32, limit int) ([]*Message, error) {
	if hi == 0 {
		hi = 0xffffffff
	}
	if limit <= 0 {
		limit = -1
	}
	return queryMessages(ctx, s.r, `SELECT `+msgCols+msgFrom+`WHERE m.mailbox_id = ? AND m.uid BETWEEN ? AND ?
		ORDER BY m.uid LIMIT ?`, mailboxID, lo, hi, limit)
}

// ListUIDs returns all UIDs of a mailbox in ascending order (the IMAP
// sequence-number mapping: index + 1 = sequence number).
func (s *Store) ListUIDs(ctx context.Context, mailboxID int64) ([]uint32, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT uid FROM messages WHERE mailbox_id = ? ORDER BY uid`, mailboxID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []uint32
	for rows.Next() {
		var u uint32
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// ChangedSince returns messages with modseq > since, in UID order (CONDSTORE
// CHANGEDSINCE and incremental web sync).
func (s *Store) ChangedSince(ctx context.Context, mailboxID int64, since uint64) ([]*Message, error) {
	return queryMessages(ctx, s.r, `SELECT `+msgCols+msgFrom+`WHERE m.mailbox_id = ? AND m.modseq > ? ORDER BY m.uid`, mailboxID, since)
}

// ChangedSincePage is ChangedSince in pages: up to limit messages with a UID
// above afterUID, so a large mailbox is never loaded at once.
func (s *Store) ChangedSincePage(ctx context.Context, mailboxID int64, since uint64, afterUID uint32, limit int) ([]*Message, error) {
	return queryMessages(ctx, s.r, `SELECT `+msgCols+msgFrom+`WHERE m.mailbox_id = ? AND m.modseq > ? AND m.uid > ?
		ORDER BY m.uid LIMIT ?`, mailboxID, since, afterUID, limit)
}

// ExpungedSince returns UIDs expunged with modseq > since (QRESYNC VANISHED).
// Tombstones are pruned after 30 days.
func (s *Store) ExpungedSince(ctx context.Context, mailboxID int64, since uint64) ([]uint32, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT uid FROM expunged WHERE mailbox_id = ? AND modseq > ? ORDER BY uid`, mailboxID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []uint32
	for rows.Next() {
		var u uint32
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// ThreadMessages returns every message of a thread across the user's
// mailboxes, oldest first.
func (s *Store) ThreadMessages(ctx context.Context, userID, threadID int64) ([]*Message, error) {
	return queryMessages(ctx, s.r, `SELECT `+msgCols+msgFrom+`WHERE m.thread_id = ? AND m.user_id = ?
		ORDER BY m.internal_date, m.id`, threadID, userID)
}

type SearchParams struct {
	UserID    int64
	Query     string // free text; every term must match (prefix match)
	MailboxID int64  // 0 = all mailboxes
	Limit     int
	After     *Cursor
}

// ftsQuery turns free text into a safe FTS5 expression: each whitespace-
// separated term becomes a quoted prefix query, implicitly ANDed.
func ftsQuery(text string) string {
	var b strings.Builder
	for _, term := range strings.Fields(text) {
		term = strings.ReplaceAll(term, `"`, `""`)
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(`"` + term + `"*`)
	}
	return b.String()
}

// SearchMessages runs a full-text search over the user's mail, newest first.
// Plaintext messages use the index; sealed ones are matched in the session
// (SealedSearch) and merged in.
func (s *Store) SearchMessages(ctx context.Context, p SearchParams) ([]*Message, error) {
	match := ftsQuery(p.Query)
	if match == "" {
		return nil, nil
	}
	limit := clampLimit(p.Limit)
	q := `SELECT ` + msgCols + ` FROM message_fts JOIN messages m ON m.blob_id = message_fts.rowid
		JOIN blobs b ON b.id = m.blob_id WHERE message_fts MATCH ? AND m.user_id = ? AND b.sealed = 0`
	args := []any{match, p.UserID}
	var filter string
	var fargs []any
	if p.MailboxID != 0 {
		filter += ` AND m.mailbox_id = ?`
		fargs = append(fargs, p.MailboxID)
	}
	if p.After != nil {
		filter += ` AND (m.internal_date, m.id) < (?, ?)`
		fargs = append(fargs, p.After.Date, p.After.ID)
	}
	plain, err := queryMessages(ctx, s.r, q+filter+` ORDER BY m.internal_date DESC, m.id DESC LIMIT ?`, append(append(args, fargs...), limit)...)
	if err != nil {
		return nil, err
	}
	sealed, err := s.searchSealed(ctx, p.UserID, filter, fargs, p.Query, limit)
	if err != nil {
		return nil, err
	}
	return MergeNewest(plain, sealed, limit), nil
}

// searchSealed scans the user's sealed messages newest first (at most
// SealedSearchScan) for up to limit matches of text.
func (s *Store) searchSealed(ctx context.Context, userID int64, filter string, fargs []any, text string, limit int) ([]*Message, error) {
	ss := s.NewSealedSearch(ctx)
	var out []*Message
	var after *Cursor
	for scanned := 0; scanned < SealedSearchScan && len(out) < limit; {
		q := `SELECT ` + msgCols + msgFrom + `WHERE m.user_id = ? AND b.sealed = 1` + filter
		args := append([]any{userID}, fargs...)
		if after != nil {
			q += ` AND (m.internal_date, m.id) < (?, ?)`
			args = append(args, after.Date, after.ID)
		}
		page, err := queryMessages(ctx, s.r, q+` ORDER BY m.internal_date DESC, m.id DESC LIMIT 200`, args...)
		if err != nil {
			return nil, err
		}
		for _, m := range page {
			if ss.Match(m, text, SearchAll) {
				if out = append(out, m); len(out) == limit {
					break
				}
			}
		}
		if len(page) < 200 {
			break
		}
		scanned += len(page)
		c := CursorOf(page[len(page)-1])
		after = &c
	}
	return out, nil
}

// MergeNewest merges two newest-first lists and keeps the first limit.
func MergeNewest(a, b []*Message, limit int) []*Message {
	out := make([]*Message, 0, min(limit, len(a)+len(b)))
	newer := func(x, y *Message) bool {
		dx, dy := x.InternalDate.UnixMilli(), y.InternalDate.UnixMilli()
		return dx > dy || dx == dy && x.ID > y.ID
	}
	for len(out) < limit && (len(a) > 0 || len(b) > 0) {
		if len(b) == 0 || len(a) > 0 && newer(a[0], b[0]) {
			out, a = append(out, a[0]), a[1:]
		} else {
			out, b = append(out, b[0]), b[1:]
		}
	}
	return out
}
