package dav

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/emersion/go-vcard"

	"uplancemail/internal/dav/davcore"
	"uplancemail/internal/events"
	"uplancemail/internal/store"
)

const (
	kindAddressBook = "addressbook"
	kindCalendar    = "calendar"

	defaultBookName = "contacts"
	defaultCalName  = "calendar"
)

var (
	errLimit        = errors.New("dav: storage limit reached")
	errTooLarge     = errors.New("dav: object too large")
	errPrecondition = errors.New("dav: precondition failed")
	errUIDConflict  = errors.New("dav: another object has this UID")
	errInvalidData  = davcore.ErrInvalidData
	errComponent    = davcore.ErrComponent
)

// uidConflictError names the member that already uses the UID.
type uidConflictError struct{ name string }

func (e *uidConflictError) Error() string { return errUIDConflict.Error() }
func (e *uidConflictError) Unwrap() error { return errUIDConflict }

type collection struct {
	ID          int64
	UserID      int64
	Kind        string
	Name        string
	DisplayName string
	Description string
	Color       string
	Order       int64
	Components  []string // calendars only
	SyncSeq     int64
	TombFloor   int64
	EncProps    []byte // sealed {displayName, description}; nil for a plaintext collection
	CreatedAt   time.Time
	UpdatedAt   time.Time

	locked               bool   // EncProps did not open in this session: DisplayName and Description are unknown
	plainName, plainDesc string // what EncProps held when opened (a write re-seals only a change)
	clientSealed         bool   // EncProps was sealed by the browser: stored as it is
}

type object struct {
	ID           int64
	CollectionID int64
	UserID       int64
	Name         string
	UID          string
	Component    string
	ETag         string
	Data         []byte // the stored bytes: an OpenPGP message when Sealed
	Size         int64  // plaintext size
	StoredSize   int64  // bytes stored, which the limits count
	ModSeq       int64
	FullName     string
	Search       string
	Emails       []davcore.Email
	Sealed       bool
	EncSummary   []byte // sealed davcore.Summary of a card
	CreatedAt    time.Time
	UpdatedAt    time.Time

	head []byte     // the first bytes of a sealed object read without its data (whom it is sealed to)
	card vcard.Card // the parsed card of a write, in RAM only (its summary is sealed with it)
}

func ms(v int64) time.Time { return time.UnixMilli(v).UTC() }

func etagOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:12])
}

const collCols = `id, user_id, kind, name, display_name, description, color, sort_order, components, sync_seq, tomb_floor, enc_props, created_at, updated_at`

func scanCollection(row interface{ Scan(...any) error }) (*collection, error) {
	var c collection
	var comps string
	var created, updated int64
	err := row.Scan(&c.ID, &c.UserID, &c.Kind, &c.Name, &c.DisplayName, &c.Description, &c.Color, &c.Order, &comps,
		&c.SyncSeq, &c.TombFloor, &c.EncProps, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if comps != "" {
		c.Components = strings.Split(comps, ",")
	}
	c.CreatedAt, c.UpdatedAt = ms(created), ms(updated)
	return &c, nil
}

// objCols are the columns every object read gets; cols adds the data, or
// without it the head of a sealed object (enough to see whom it is sealed
// to: listings leave out what the session cannot open). Only the sealed web
// API reads enc_summary (sealedCols): DAV never needs it.
const objCols = `id, collection_id, user_id, name, uid, component, etag, size, modseq, full_name, created_at, updated_at,
	sealed, COALESCE(stored_size, size)`

// sealedHead is how much of a sealed object listings read: its session key
// packets, about 100 bytes per recipient key.
const sealedHead = 1024

func scanObject(row interface{ Scan(...any) error }, withData bool) (*object, error) {
	return scanObj(row, withData, false)
}

// scanSealedObject reads a row of sealedCols.
func scanSealedObject(row interface{ Scan(...any) error }, withData bool) (*object, error) {
	return scanObj(row, withData, true)
}

func scanObj(row interface{ Scan(...any) error }, withData, withSummary bool) (*object, error) {
	var o object
	var created, updated int64
	dest := []any{&o.ID, &o.CollectionID, &o.UserID, &o.Name, &o.UID, &o.Component, &o.ETag, &o.Size, &o.ModSeq,
		&o.FullName, &created, &updated, &o.Sealed, &o.StoredSize}
	if withData {
		dest = append(dest, &o.Data)
	} else {
		dest = append(dest, &o.head)
	}
	if withSummary {
		dest = append(dest, &o.EncSummary)
	}
	err := row.Scan(dest...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	o.CreatedAt, o.UpdatedAt = ms(created), ms(updated)
	return &o, nil
}

func cols(withData bool) string {
	if withData {
		return objCols + ", data"
	}
	return objCols + ", CASE WHEN sealed = 1 THEN substr(data, 1, " + itoa(sealedHead) + ") END"
}

// sealedCols are cols with the sealed summary, for the sealed web API.
func sealedCols(withData bool) string { return cols(withData) + ", enc_summary" }

// ---------------------------------------------------------------- collections

// ensureDefaults creates the default collection of kind when the user has
// none.
func (m *module) ensureDefaults(ctx context.Context, userID int64, kind string) error {
	var n int
	if err := m.st.Reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM dav_collections WHERE user_id = ? AND kind = ?`,
		userID, kind).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	c := &collection{UserID: userID, Kind: kind}
	if kind == kindAddressBook {
		c.Name, c.DisplayName = defaultBookName, "Contacts"
	} else {
		c.Name, c.DisplayName, c.Color = defaultCalName, "Calendar", "#3B82F6FF"
		c.Components = []string{"VEVENT", "VTODO"}
	}
	if err := m.sealProps(ctx, c); err != nil {
		return err
	}
	return m.st.Write(ctx, func(tx *store.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM dav_collections WHERE user_id = ? AND kind = ?`, userID, kind).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return nil
		}
		_, err := m.insertCollection(ctx, tx, c)
		return err
	})
}

func (m *module) insertCollection(ctx context.Context, tx *store.Tx, c *collection) (int64, error) {
	now := tx.Now()
	display, desc := c.DisplayName, c.Description
	if c.EncProps != nil {
		display, desc = "", ""
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO dav_collections (user_id, kind, name, display_name, description, color, sort_order,
		components, sync_seq, enc_props, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
		ON CONFLICT (user_id, kind, name) DO NOTHING`,
		c.UserID, c.Kind, c.Name, display, desc, c.Color, c.Order, strings.Join(c.Components, ","), c.EncProps, now, now)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, fmt.Errorf("%w: collection %q", store.ErrExists, c.Name)
	}
	c.ID, _ = res.LastInsertId()
	c.SyncSeq, c.CreatedAt, c.UpdatedAt = 1, ms(now), ms(now)
	return c.ID, nil
}

func (m *module) listCollections(ctx context.Context, userID int64, kind string) ([]*collection, error) {
	if err := m.ensureDefaults(ctx, userID, kind); err != nil {
		return nil, err
	}
	rows, err := m.st.Reader().QueryContext(ctx, `SELECT `+collCols+` FROM dav_collections WHERE user_id = ? AND kind = ?
		ORDER BY sort_order, id`, userID, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*collection{}
	for rows.Next() {
		c, err := scanCollection(rows)
		if err != nil {
			return nil, err
		}
		m.openProps(ctx, c)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (m *module) collectionByName(ctx context.Context, userID int64, kind, name string) (*collection, error) {
	if name == defaultBookName || name == defaultCalName {
		if err := m.ensureDefaults(ctx, userID, kind); err != nil {
			return nil, err
		}
	}
	return m.openedColl(ctx, m.st.Reader().QueryRowContext(ctx, `SELECT `+collCols+` FROM dav_collections
		WHERE user_id = ? AND kind = ? AND name = ?`, userID, kind, name))
}

func (m *module) collectionByID(ctx context.Context, userID int64, kind string, id int64) (*collection, error) {
	return m.openedColl(ctx, m.st.Reader().QueryRowContext(ctx, `SELECT `+collCols+` FROM dav_collections
		WHERE user_id = ? AND kind = ? AND id = ?`, userID, kind, id))
}

// openedColl reads one collection and opens its sealed properties.
func (m *module) openedColl(ctx context.Context, row *sql.Row) (*collection, error) {
	c, err := scanCollection(row)
	if err != nil {
		return nil, err
	}
	m.openProps(ctx, c)
	return c, nil
}

func (m *module) createCollection(ctx context.Context, c *collection) error {
	if err := m.sealProps(ctx, c); err != nil {
		return err
	}
	return m.st.Write(ctx, func(tx *store.Tx) error {
		var n int64
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM dav_collections WHERE user_id = ? AND kind = ?`,
			c.UserID, c.Kind).Scan(&n); err != nil {
			return err
		}
		if n >= m.lim.maxCollections {
			return errLimit
		}
		if _, err := m.insertCollection(ctx, tx, c); err != nil {
			return err
		}
		emit(tx, c)
		return nil
	})
}

// saveCollectionProps stores the mutable properties and moves the CTag.
func (m *module) saveCollectionProps(ctx context.Context, c *collection) error {
	if err := m.sealProps(ctx, c); err != nil {
		return err
	}
	display, desc := c.DisplayName, c.Description
	if c.EncProps != nil {
		display, desc = "", ""
	}
	return m.st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE dav_collections SET display_name = ?, description = ?, color = ?, sort_order = ?,
			enc_props = ?, sync_seq = sync_seq + 1, updated_at = ? WHERE id = ? AND user_id = ?`,
			display, desc, c.Color, c.Order, c.EncProps, tx.Now(), c.ID, c.UserID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return store.ErrNotFound
		}
		emit(tx, c)
		return nil
	})
}

func (m *module) deleteCollection(ctx context.Context, c *collection) error {
	return m.st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM dav_collections WHERE id = ? AND user_id = ?`, c.ID, c.UserID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return store.ErrNotFound
		}
		emit(tx, c)
		return nil
	})
}

func emit(tx *store.Tx, c *collection) {
	tx.Emit(events.Event{Type: EventChanged, UserID: c.UserID, Data: map[string]any{"kind": c.Kind, "collectionId": c.ID}})
}

// ---------------------------------------------------------------- objects

// listObjects lists the members of a collection the session can see: a
// sealed member only when the context's keyring opens it.
func (m *module) listObjects(ctx context.Context, collID int64, withData bool) ([]*object, error) {
	rows, err := m.st.Reader().QueryContext(ctx, `SELECT `+cols(withData)+` FROM dav_objects WHERE collection_id = ? ORDER BY id`, collID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*object{}
	for rows.Next() {
		o, err := scanObject(rows, withData)
		if err != nil {
			return nil, err
		}
		if m.visible(ctx, o) {
			o.head = nil // seen; a listing keeps nothing of the data
			out = append(out, o)
		}
	}
	return out, rows.Err()
}

func (m *module) objectByName(ctx context.Context, collID int64, name string, withData bool) (*object, error) {
	return scanObject(m.st.Reader().QueryRowContext(ctx, `SELECT `+cols(withData)+` FROM dav_objects
		WHERE collection_id = ? AND name = ?`, collID, name), withData)
}

// objectByID resolves an object of the user's address books (web API).
func (m *module) contactByID(ctx context.Context, userID, id int64) (*object, *collection, error) {
	o, err := scanObject(m.st.Reader().QueryRowContext(ctx, `SELECT `+cols(true)+` FROM dav_objects o
		WHERE o.id = ? AND o.user_id = ? AND o.component = 'VCARD'`, id, userID), true)
	if err != nil {
		return nil, nil, err
	}
	c, err := m.collectionByID(ctx, userID, kindAddressBook, o.CollectionID)
	if err != nil {
		return nil, nil, err
	}
	return o, c, nil
}

// putCond carries the HTTP preconditions of a write.
type putCond struct {
	IfMatch     string // etag (unquoted) or "*"
	IfNoneMatch string // "*" or an etag
}

func (p putCond) check(existing *object) error {
	switch {
	case p.IfNoneMatch == "*" && existing != nil:
		return errPrecondition
	case p.IfNoneMatch != "" && p.IfNoneMatch != "*" && existing != nil && existing.ETag == p.IfNoneMatch:
		return errPrecondition
	case p.IfMatch == "*" && existing == nil:
		return errPrecondition
	case p.IfMatch != "" && p.IfMatch != "*" && (existing == nil || existing.ETag != p.IfMatch):
		return errPrecondition
	}
	return nil
}

// putObject creates or replaces the member o.Name of c. o carries the parsed
// fields (UID, Component, Data, FullName, Search, Emails), or is sealed
// (Data and EncSummary are OpenPGP messages, Size the plaintext size, ETag
// random). A plaintext o is refused with errMustSeal where only sealed data
// may go (plainAllowed).
func (m *module) putObject(ctx context.Context, c *collection, o *object, cond putCond) (created bool, err error) {
	if o.Sealed {
		if o.Size > m.lim.maxObject || int64(len(o.Data)) > m.lim.maxObject+sealOverhead || len(o.EncSummary) > maxEncSummary {
			return false, errTooLarge
		}
		if o.ETag == "" {
			o.ETag = randomETag()
		}
		o.FullName, o.Search, o.Emails = "", "", nil
	} else {
		if int64(len(o.Data)) > m.lim.maxObject {
			return false, errTooLarge
		}
		o.Size, o.ETag, o.EncSummary = int64(len(o.Data)), etagOf(o.Data), nil
	}
	// The limits count everything stored for the object, its summary too.
	o.StoredSize = int64(len(o.Data) + len(o.EncSummary))
	o.CollectionID, o.UserID = c.ID, c.UserID
	err = m.st.Write(ctx, func(tx *store.Tx) error {
		created = false
		existing, err := scanObject(tx.QueryRowContext(ctx, `SELECT `+cols(false)+` FROM dav_objects WHERE collection_id = ? AND name = ?`,
			c.ID, o.Name), false)
		if errors.Is(err, store.ErrNotFound) {
			existing = nil
		} else if err != nil {
			return err
		}
		if err := cond.check(existing); err != nil {
			return err
		}
		if !o.Sealed {
			if err := plainAllowed(ctx, tx, c.UserID, existing); err != nil {
				return err
			}
		}
		var other string
		err = tx.QueryRowContext(ctx, `SELECT name FROM dav_objects WHERE collection_id = ? AND uid = ? AND name <> ?`,
			c.ID, o.UID, o.Name).Scan(&other)
		if err == nil {
			return &uidConflictError{name: other}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err := m.checkUsage(ctx, tx, c.UserID, existing, o.StoredSize); err != nil {
			return err
		}
		seq, err := bumpSeq(ctx, tx, c.ID)
		if err != nil {
			return err
		}
		o.ModSeq = seq
		now := tx.Now()
		o.UpdatedAt = ms(now)
		if existing == nil {
			created = true
			res, err := tx.ExecContext(ctx, `INSERT INTO dav_objects (collection_id, user_id, name, uid, component, etag, data, size,
				modseq, full_name, search, sealed, enc_summary, stored_size, created_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				c.ID, c.UserID, o.Name, o.UID, o.Component, o.ETag, o.Data, o.Size, seq, o.FullName, o.Search, o.Sealed,
				o.EncSummary, o.StoredSize, now, now)
			if err != nil {
				return err
			}
			o.ID, _ = res.LastInsertId()
			o.CreatedAt = ms(now)
		} else {
			o.ID, o.CreatedAt = existing.ID, existing.CreatedAt
			if _, err := tx.ExecContext(ctx, `UPDATE dav_objects SET uid = ?, component = ?, etag = ?, data = ?, size = ?, modseq = ?,
				full_name = ?, search = ?, sealed = ?, enc_summary = ?, stored_size = ?, updated_at = ? WHERE id = ?`,
				o.UID, o.Component, o.ETag, o.Data, o.Size, seq, o.FullName, o.Search, o.Sealed, o.EncSummary, o.StoredSize,
				now, o.ID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM dav_emails WHERE object_id = ?`, o.ID); err != nil {
				return err
			}
		}
		for _, e := range o.Emails {
			if _, err := tx.ExecContext(ctx, `INSERT INTO dav_emails (object_id, user_id, email, name, updated_at) VALUES (?, ?, ?, ?, ?)`,
				o.ID, c.UserID, e.Email, e.Name, now); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM dav_tombstones WHERE collection_id = ? AND name = ?`, c.ID, o.Name); err != nil {
			return err
		}
		emit(tx, c)
		return nil
	})
	return created, err
}

// checkUsage enforces the per-user object count and byte limits for a write
// of size stored bytes that replaces existing (nil for a new object). A
// replacement that needs no more room than the object it replaces passes
// the byte limit even when the user is over it (sealing can take a user
// there, sealjob.go): editing keeps working, only writes that need more
// room are refused.
func (m *module) checkUsage(ctx context.Context, tx *store.Tx, userID int64, existing *object, size int64) error {
	var count, bytes int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(COALESCE(stored_size, size)), 0) FROM dav_objects WHERE user_id = ?`, userID).
		Scan(&count, &bytes); err != nil {
		return err
	}
	grows := existing == nil || size > existing.StoredSize
	if existing != nil {
		count--
		bytes -= existing.StoredSize
	}
	if count+1 > m.lim.maxObjects || (grows && bytes+size > m.lim.maxUserBytes) {
		return errLimit
	}
	return nil
}

func bumpSeq(ctx context.Context, tx *store.Tx, collID int64) (int64, error) {
	var seq int64
	err := tx.QueryRowContext(ctx, `UPDATE dav_collections SET sync_seq = sync_seq + 1, updated_at = ? WHERE id = ? RETURNING sync_seq`,
		tx.Now(), collID).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, store.ErrNotFound
	}
	return seq, err
}

// deleteObject removes a member and leaves a tombstone for sync clients.
func (m *module) deleteObject(ctx context.Context, c *collection, name string, cond putCond) error {
	return m.st.Write(ctx, func(tx *store.Tx) error {
		return m.deleteObjectTx(ctx, tx, c, name, cond)
	})
}

func (m *module) deleteObjectTx(ctx context.Context, tx *store.Tx, c *collection, name string, cond putCond) error {
	existing, err := scanObject(tx.QueryRowContext(ctx, `SELECT `+cols(false)+` FROM dav_objects WHERE collection_id = ? AND name = ?`,
		c.ID, name), false)
	if err != nil {
		return err
	}
	if cond.IfMatch != "" && cond.IfMatch != "*" && existing.ETag != cond.IfMatch {
		return errPrecondition
	}
	seq, err := bumpSeq(ctx, tx, c.ID)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM dav_objects WHERE id = ?`, existing.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO dav_tombstones (collection_id, name, modseq, deleted_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (collection_id, name) DO UPDATE SET modseq = excluded.modseq, deleted_at = excluded.deleted_at`,
		c.ID, name, seq, tx.Now()); err != nil {
		return err
	}
	emit(tx, c)
	return nil
}

// moveObject moves a member to another collection of the same user and
// kind (MOVE). The UID must be free in the destination. A sealed member
// moves as it is: nothing is decrypted.
func (m *module) moveObject(ctx context.Context, src *collection, name string, dst *collection, dstName string, overwrite bool) (created bool, err error) {
	err = m.st.Write(ctx, func(tx *store.Tx) error {
		created = false
		o, err := scanObject(tx.QueryRowContext(ctx, `SELECT `+cols(false)+` FROM dav_objects WHERE collection_id = ? AND name = ?`,
			src.ID, name), false)
		if err != nil {
			return err
		}
		if src.ID == dst.ID && name == dstName {
			return nil
		}
		var target int64
		err = tx.QueryRowContext(ctx, `SELECT id FROM dav_objects WHERE collection_id = ? AND name = ?`, dst.ID, dstName).Scan(&target)
		switch {
		case err == nil && !overwrite:
			return errPrecondition
		case err == nil:
			if err := m.deleteObjectTx(ctx, tx, dst, dstName, putCond{}); err != nil {
				return err
			}
		case errors.Is(err, sql.ErrNoRows):
			created = true
		default:
			return err
		}
		var other string
		err = tx.QueryRowContext(ctx, `SELECT name FROM dav_objects WHERE collection_id = ? AND uid = ? AND id <> ?`,
			dst.ID, o.UID, o.ID).Scan(&other)
		if err == nil {
			return &uidConflictError{name: other}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err := m.deleteTombstoneAndMove(ctx, tx, src, o, dst, dstName); err != nil {
			return err
		}
		emit(tx, src)
		if dst.ID != src.ID {
			emit(tx, dst)
		}
		return nil
	})
	return created, err
}

func (m *module) deleteTombstoneAndMove(ctx context.Context, tx *store.Tx, src *collection, o *object, dst *collection, dstName string) error {
	srcSeq, err := bumpSeq(ctx, tx, src.ID)
	if err != nil {
		return err
	}
	dstSeq := srcSeq
	if dst.ID != src.ID {
		if dstSeq, err = bumpSeq(ctx, tx, dst.ID); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE dav_objects SET collection_id = ?, name = ?, modseq = ?, updated_at = ? WHERE id = ?`,
		dst.ID, dstName, dstSeq, tx.Now(), o.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO dav_tombstones (collection_id, name, modseq, deleted_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (collection_id, name) DO UPDATE SET modseq = excluded.modseq, deleted_at = excluded.deleted_at`,
		src.ID, o.Name, srcSeq, tx.Now()); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM dav_tombstones WHERE collection_id = ? AND name = ?`, dst.ID, dstName)
	return err
}

// change is one entry of a sync-collection answer.
type change struct {
	obj     *object // nil for a deletion
	name    string
	modseq  int64
	deleted bool
}

// changesSince lists members changed or deleted after seq, oldest first. A
// sealed member the session cannot open is left out (never reported as
// deleted).
func (m *module) changesSince(ctx context.Context, c *collection, seq int64, withData bool) ([]change, error) {
	rows, err := m.st.Reader().QueryContext(ctx, `SELECT `+cols(withData)+` FROM dav_objects WHERE collection_id = ? AND modseq > ?`,
		c.ID, seq)
	if err != nil {
		return nil, err
	}
	var out []change
	for rows.Next() {
		o, err := scanObject(rows, withData)
		if err != nil {
			rows.Close()
			return nil, err
		}
		if m.visible(ctx, o) {
			o.head = nil
			out = append(out, change{obj: o, name: o.Name, modseq: o.ModSeq})
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if seq > 0 {
		rows, err = m.st.Reader().QueryContext(ctx, `SELECT name, modseq FROM dav_tombstones WHERE collection_id = ? AND modseq > ?`, c.ID, seq)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var ch change
			if err := rows.Scan(&ch.name, &ch.modseq); err != nil {
				return nil, err
			}
			ch.deleted = true
			out = append(out, ch)
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	sortChanges(out)
	return out, nil
}

func sortChanges(cs []change) {
	sort.Slice(cs, func(i, j int) bool { return cs[i].modseq < cs[j].modseq })
}

// usage reports the user's DAV storage (bytes as stored).
func (m *module) usage(ctx context.Context, userID int64) (count, bytes int64, err error) {
	err = m.st.Reader().QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(COALESCE(stored_size, size)), 0) FROM dav_objects WHERE user_id = ?`, userID).
		Scan(&count, &bytes)
	return count, bytes, err
}

// pruneTombstones forgets old deletions and raises the collections' floor so
// that tokens which would need them are refused.
func (m *module) pruneTombstones(ctx context.Context) error {
	cutoff := m.now().Add(-tombstoneTTL).UnixMilli()
	return m.st.Write(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE dav_collections SET tomb_floor = MAX(tomb_floor, (
				SELECT MAX(modseq) FROM dav_tombstones t WHERE t.collection_id = dav_collections.id AND t.deleted_at < ?))
			WHERE id IN (SELECT collection_id FROM dav_tombstones WHERE deleted_at < ?)`, cutoff, cutoff); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM dav_tombstones WHERE deleted_at < ?`, cutoff)
		return err
	})
}
