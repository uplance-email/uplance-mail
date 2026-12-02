package store

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode"

	"uplancemail/internal/events"
)

// Special-use roles (mailboxes.special_use). IMAP maps them to RFC 6154
// attributes (\Sent, \Drafts, \Junk, \Trash, \Archive).
const (
	SpecialInbox   = "inbox"
	SpecialSent    = "sent"
	SpecialDrafts  = "drafts"
	SpecialJunk    = "junk"
	SpecialTrash   = "trash"
	SpecialArchive = "archive"
)

// Delimiter is the mailbox hierarchy separator.
const Delimiter = "/"

// DefaultMailboxes are created for every new user.
var DefaultMailboxes = []struct{ Name, SpecialUse string }{
	{"INBOX", SpecialInbox},
	{"Sent", SpecialSent},
	{"Drafts", SpecialDrafts},
	{"Junk", SpecialJunk},
	{"Trash", SpecialTrash},
	{"Archive", SpecialArchive},
}

type Mailbox struct {
	ID            int64
	UserID        int64
	Name          string // full path, e.g. "Archive/2026"
	SpecialUse    string // "" or one of the Special* constants
	UIDValidity   uint32
	UIDNext       uint32
	HighestModSeq uint64
	Subscribed    bool
	Total         int
	Unseen        int
	CreatedAt     time.Time
}

const mailboxCols = `id, user_id, name, special_use, uidvalidity, uidnext, highest_modseq, subscribed, total, unseen, created_at`

func scanMailbox(row interface{ Scan(...any) error }) (*Mailbox, error) {
	var m Mailbox
	var created int64
	err := row.Scan(&m.ID, &m.UserID, &m.Name, &m.SpecialUse, &m.UIDValidity, &m.UIDNext, &m.HighestModSeq,
		&m.Subscribed, &m.Total, &m.Unseen, &created)
	if err != nil {
		return nil, notFound(err)
	}
	m.CreatedAt = msTime(created)
	return &m, nil
}

// CanonicalMailboxName validates a mailbox path and normalizes the
// case-insensitive INBOX prefix.
func CanonicalMailboxName(name string) (string, error) {
	if name == "" || len(name) > 255 || strings.HasPrefix(name, Delimiter) || strings.HasSuffix(name, Delimiter) ||
		strings.Contains(name, Delimiter+Delimiter) {
		return "", fmt.Errorf("%w: mailbox name %q", ErrInvalid, name)
	}
	for _, r := range name {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return "", fmt.Errorf("%w: mailbox name contains control characters", ErrInvalid)
		}
	}
	first, rest, _ := strings.Cut(name, Delimiter)
	if strings.EqualFold(first, "INBOX") {
		name = "INBOX"
		if rest != "" {
			name += Delimiter + rest
		}
	}
	return name, nil
}

func (tx *Tx) nextUIDValidity(ctx context.Context) (uint32, error) {
	var v int64
	err := tx.QueryRowContext(ctx, `INSERT INTO counters (name, value) VALUES ('uidvalidity', ?)
		ON CONFLICT (name) DO UPDATE SET value = max(value + 1, excluded.value) RETURNING value`,
		tx.s.now().Unix()).Scan(&v)
	return uint32(v), err
}

// CreateMailbox creates a mailbox with a fresh UIDVALIDITY.
func (s *Store) CreateMailbox(ctx context.Context, userID int64, name, specialUse string) (*Mailbox, error) {
	var mb *Mailbox
	err := s.Write(ctx, func(tx *Tx) error {
		var err error
		mb, err = tx.CreateMailbox(ctx, userID, name, specialUse)
		return err
	})
	return mb, err
}

// MaxMailboxes caps the mailboxes of one user: LIST, STATUS and the web
// folder list read them all.
const MaxMailboxes = 2000

// ErrMailboxLimit is returned by CreateMailbox for a user who has
// MaxMailboxes already. It is an ErrInvalid.
var ErrMailboxLimit = fmt.Errorf("%w: more than %d mailboxes", ErrInvalid, MaxMailboxes)

func (tx *Tx) CreateMailbox(ctx context.Context, userID int64, name, specialUse string) (*Mailbox, error) {
	name, err := CanonicalMailboxName(name)
	if err != nil {
		return nil, err
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM mailboxes WHERE user_id = ?`, userID).Scan(&n); err != nil {
		return nil, err
	}
	if n >= MaxMailboxes {
		return nil, ErrMailboxLimit
	}
	uv, err := tx.nextUIDValidity(ctx)
	if err != nil {
		return nil, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO mailboxes (user_id, name, special_use, uidvalidity, created_at)
		VALUES (?, ?, ?, ?, ?)`, userID, name, specialUse, uv, tx.Now())
	if err != nil {
		switch {
		case isUniqueViolation(err):
			return nil, fmt.Errorf("%w: mailbox %s", ErrExists, name)
		case strings.Contains(err.Error(), "CHECK constraint"):
			return nil, fmt.Errorf("%w: special use %q", ErrInvalid, specialUse)
		case strings.Contains(err.Error(), "FOREIGN KEY"):
			return nil, fmt.Errorf("%w: user", ErrNotFound)
		}
		return nil, err
	}
	id, _ := res.LastInsertId()
	tx.Emit(events.Event{Type: events.MailboxCreated, UserID: userID, MailboxID: id})
	return scanMailbox(tx.QueryRowContext(ctx, `SELECT `+mailboxCols+` FROM mailboxes WHERE id = ?`, id))
}

// ListMailboxes returns a user's mailboxes: INBOX first, then special-use
// mailboxes, then the rest by name.
func (s *Store) ListMailboxes(ctx context.Context, userID int64) ([]*Mailbox, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+mailboxCols+` FROM mailboxes WHERE user_id = ?
		ORDER BY CASE special_use WHEN 'inbox' THEN 0 WHEN 'drafts' THEN 1 WHEN 'sent' THEN 2 WHEN 'archive' THEN 3
			WHEN 'junk' THEN 4 WHEN 'trash' THEN 5 ELSE 6 END, name COLLATE NOCASE`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Mailbox
	for rows.Next() {
		m, err := scanMailbox(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// MailboxByID returns a mailbox only if it belongs to userID. Always resolve
// client-supplied mailbox ids through this (or MailboxByName) before using
// the id with the mutation methods.
func (s *Store) MailboxByID(ctx context.Context, userID, id int64) (*Mailbox, error) {
	return scanMailbox(s.r.QueryRowContext(ctx, `SELECT `+mailboxCols+` FROM mailboxes WHERE id = ? AND user_id = ?`, id, userID))
}

func (s *Store) MailboxByName(ctx context.Context, userID int64, name string) (*Mailbox, error) {
	name, err := CanonicalMailboxName(name)
	if err != nil {
		return nil, ErrNotFound
	}
	return scanMailbox(s.r.QueryRowContext(ctx, `SELECT `+mailboxCols+` FROM mailboxes WHERE user_id = ? AND name = ?`, userID, name))
}

// MailboxBySpecialUse returns e.g. the user's Junk or Sent mailbox.
func (s *Store) MailboxBySpecialUse(ctx context.Context, userID int64, role string) (*Mailbox, error) {
	return scanMailbox(s.r.QueryRowContext(ctx, `SELECT `+mailboxCols+` FROM mailboxes WHERE user_id = ? AND special_use = ?`, userID, role))
}

func (tx *Tx) mailbox(ctx context.Context, id int64) (*Mailbox, error) {
	mb, err := scanMailbox(tx.QueryRowContext(ctx, `SELECT `+mailboxCols+` FROM mailboxes WHERE id = ?`, id))
	if err == ErrNotFound {
		return nil, fmt.Errorf("%w: mailbox %d", ErrNotFound, id)
	}
	return mb, err
}

// RenameMailbox renames a mailbox and its children. INBOX cannot be renamed.
func (s *Store) RenameMailbox(ctx context.Context, userID, id int64, newName string) error {
	newName, err := CanonicalMailboxName(newName)
	if err != nil {
		return err
	}
	return s.Write(ctx, func(tx *Tx) error {
		mb, err := tx.mailbox(ctx, id)
		if err != nil {
			return err
		}
		if mb.UserID != userID {
			return ErrNotFound
		}
		if mb.SpecialUse == SpecialInbox || newName == "INBOX" {
			return fmt.Errorf("%w: INBOX cannot be renamed", ErrInvalid)
		}
		if strings.HasPrefix(newName+Delimiter, mb.Name+Delimiter) && newName != mb.Name {
			return fmt.Errorf("%w: cannot move a mailbox into itself", ErrInvalid)
		}
		rows, err := tx.QueryContext(ctx, `SELECT id, name FROM mailboxes WHERE user_id = ?`, userID)
		if err != nil {
			return err
		}
		type ren struct {
			id   int64
			name string
		}
		var list []ren
		for rows.Next() {
			var r ren
			if err := rows.Scan(&r.id, &r.name); err != nil {
				rows.Close()
				return err
			}
			if r.id == id || strings.HasPrefix(r.name, mb.Name+Delimiter) {
				list = append(list, r)
			}
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, r := range list {
			if _, err := tx.ExecContext(ctx, `UPDATE mailboxes SET name = ? WHERE id = ?`, newName+r.name[len(mb.Name):], r.id); err != nil {
				if isUniqueViolation(err) {
					return fmt.Errorf("%w: mailbox %s", ErrExists, newName+r.name[len(mb.Name):])
				}
				return err
			}
			tx.Emit(events.Event{Type: events.MailboxRenamed, UserID: userID, MailboxID: r.id})
		}
		return nil
	})
}

// DeleteMailbox deletes a mailbox and all messages in it (children are kept,
// as in IMAP). Special-use mailboxes cannot be deleted.
func (s *Store) DeleteMailbox(ctx context.Context, userID, id int64) error {
	return s.Write(ctx, func(tx *Tx) error {
		mb, err := tx.mailbox(ctx, id)
		if err != nil {
			return err
		}
		if mb.UserID != userID {
			return ErrNotFound
		}
		if mb.SpecialUse != "" {
			return fmt.Errorf("%w: special-use mailbox %s cannot be deleted", ErrInvalid, mb.Name)
		}
		tx.sweep = true
		if _, err := tx.ExecContext(ctx, `DELETE FROM mailboxes WHERE id = ?`, id); err != nil {
			return err
		}
		tx.Emit(events.Event{Type: events.MailboxDeleted, UserID: userID, MailboxID: id})
		return nil
	})
}

func (s *Store) SetMailboxSubscribed(ctx context.Context, userID, id int64, subscribed bool) error {
	return s.execOne(ctx, `UPDATE mailboxes SET subscribed = ? WHERE id = ? AND user_id = ?`, b2i(subscribed), id, userID)
}
