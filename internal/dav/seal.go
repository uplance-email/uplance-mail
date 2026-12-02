package dav

// Sealed contacts and calendars (docs/E2EE.md, stage D). A sealed object's
// data is an OpenPGP message of the vCard or iCalendar text, encrypted to the
// owner's key; a card also gets its summary sealed (enc_summary) and keeps
// no plaintext name, search text or addresses. A sealed collection keeps its
// display name and description in enc_props.
//
// The server seals with the public key alone (before the write transaction,
// like Store.SealFor for mail). It opens sealed data only with the keyring
// of the request's context: a DAV login with an app password unlocks it
// (auth.go), the web app decrypts in the browser (sealed_api.go). An object
// the session cannot open is left out of listings and answers 423 Locked.
//
// Sealing of new writes is switched by the instance setting "dav.seal"
// ("1" = on; off by default until the web app reads sealed data). Once an
// object is sealed it stays sealed (the trigger dav_objects_seal_only and
// plainAllowed), whatever the setting says.

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"uplancemail/internal/crypt"
	"uplancemail/internal/dav/davcore"
	"uplancemail/internal/store"
)

// settingSeal switches sealing of new writes on ("1").
const settingSeal = "dav.seal"

// sealOverhead is how much larger than the plaintext limit a sealed object
// may be: the OpenPGP packets around the data (a session key per recipient
// key, the integrity check). Sealed data is never compressed.
const sealOverhead = 16 << 10

// maxEncProps bounds a collection's sealed properties.
const maxEncProps = 16 << 10

var (
	// errMustSeal: a plaintext write where only sealed data may go.
	errMustSeal = errors.New("dav: this object must be stored sealed")
	// errLocked: sealed to a key this session has not unlocked (an older
	// generation), or no key is unlocked at all.
	errLocked = errors.New("dav: sealed with a key this session has not unlocked")
)

// sealOn reports whether new writes are sealed for users with a key.
func (m *module) sealOn(ctx context.Context) bool {
	v, ok, err := m.st.GetSetting(ctx, settingSeal)
	return err == nil && ok && strings.TrimSpace(v) == "1"
}

// plainAllowed is the write guard, inside the write transaction: plaintext
// never replaces a sealed object, and while sealing is on a user with a key
// only gets sealed objects (as Tx.AppendMessage refuses plaintext mail).
func plainAllowed(ctx context.Context, tx *store.Tx, userID int64, existing *object) error {
	if existing != nil && existing.Sealed {
		return errMustSeal
	}
	var v string
	err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, settingSeal).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) || err == nil && strings.TrimSpace(v) != "1" {
		return nil
	} else if err != nil {
		return err
	}
	var one int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM user_keys WHERE user_id = ? AND active = 1`, userID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	return errMustSeal
}

// randomETag is the ETag of a sealed write: a hash of the plaintext would
// let anyone with the database confirm a guessed card or event.
func randomETag() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// seal encrypts a parsed plaintext object to the user's active key: its
// data and, for a card, its summary. Without a key o stays as it is. Call it
// before the write transaction: it encrypts.
func (m *module) seal(ctx context.Context, userID int64, o *object) error {
	pub, err := m.st.ActivePublicKey(ctx, userID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	ct, err := pub.SealBytes(o.Data)
	if err != nil {
		return err
	}
	var sum []byte
	if o.card != nil {
		b, err := davcore.MarshalSummary(davcore.SealedSummaryOf(o.card))
		if err != nil {
			return err
		}
		if sum, err = pub.SealBytes(b); err != nil {
			return err
		}
	}
	o.Size = int64(len(o.Data))
	o.Data, o.EncSummary, o.Sealed, o.ETag = ct, sum, true, randomETag()
	o.FullName, o.Search, o.Emails = "", "", nil
	return nil
}

// storePlain stores an object parsed from plaintext (a DAV PUT, the web
// app's old JSON API): sealed first when sealing is on, or when putObject
// asks for it because the object it replaces is sealed.
func (m *module) storePlain(ctx context.Context, c *collection, o *object, cond putCond) (bool, error) {
	sealIt := m.sealOn(ctx)
	for try := 0; ; try++ {
		if sealIt && !o.Sealed {
			if err := m.seal(ctx, c.UserID, o); err != nil {
				return false, err
			}
		}
		created, err := m.putObject(ctx, c, o, cond)
		if errors.Is(err, errMustSeal) && !o.Sealed && try == 0 {
			sealIt = true
			continue
		}
		return created, err
	}
}

// open returns the plaintext of o: its data, decrypted with the context's
// keyring when it is sealed. errLocked when the session cannot open it.
func (m *module) open(ctx context.Context, o *object) ([]byte, error) {
	if !o.Sealed {
		return o.Data, nil
	}
	kr, ok := crypt.KeyringFrom(ctx, o.UserID)
	if !ok {
		return nil, errLocked
	}
	plain, err := kr.Open(bytes.NewReader(o.Data), max(m.lim.maxObject, o.Size))
	if errors.Is(err, crypt.ErrLocked) {
		return nil, errLocked
	}
	if err != nil {
		// Damaged or not ours: shown like a locked object (never as
		// deleted), and logged by id only.
		m.log.Warn("dav: sealed object does not open", "object", o.ID, "err", err)
		return nil, errLocked
	}
	return plain, nil
}

// opened is o with its data in plaintext (a copy when it was sealed).
func (m *module) opened(ctx context.Context, o *object) (*object, error) {
	if !o.Sealed {
		return o, nil
	}
	plain, err := m.open(ctx, o)
	if err != nil {
		return nil, err
	}
	cp := *o
	cp.Data = plain
	return &cp, nil
}

// visible reports whether listings show o: a sealed object only when the
// context's keyring has a key it is sealed to. Nothing is decrypted.
func (m *module) visible(ctx context.Context, o *object) bool {
	if !o.Sealed {
		return true
	}
	kr, ok := crypt.KeyringFrom(ctx, o.UserID)
	if !ok {
		return false
	}
	head := o.head
	if o.Data != nil {
		head = o.Data
	}
	return kr.CanOpen(head)
}

// collProps are a collection's sealed properties (enc_props).
type collProps struct {
	DisplayName string `json:"displayName"`
	Description string `json:"description"`
}

// openProps fills the display name and description of a sealed collection
// from enc_props when the context's keyring opens them; otherwise the
// collection is marked locked.
func (m *module) openProps(ctx context.Context, c *collection) {
	if c.EncProps == nil {
		return
	}
	kr, ok := crypt.KeyringFrom(ctx, c.UserID)
	if !ok {
		c.locked = true
		return
	}
	plain, err := kr.Open(bytes.NewReader(c.EncProps), maxEncProps)
	var p collProps
	if err != nil || json.Unmarshal(plain, &p) != nil {
		c.locked = true
		return
	}
	c.DisplayName, c.Description = p.DisplayName, p.Description
	c.plainName, c.plainDesc = p.DisplayName, p.Description
}

// sealProps seals the display name and description of a collection before
// it is written: always for a sealed collection, and for every collection
// of a user with a key while sealing is on. Props the browser sealed
// (clientSealed) are stored as they are.
func (m *module) sealProps(ctx context.Context, c *collection) error {
	if c.clientSealed || c.EncProps == nil && !m.sealOn(ctx) {
		return nil
	}
	if c.EncProps != nil && c.DisplayName == c.plainName && c.Description == c.plainDesc {
		return nil // unchanged (also when locked: nothing to re-seal)
	}
	if c.locked {
		return errLocked // the other property is unknown here and would be lost
	}
	pub, err := m.st.ActivePublicKey(ctx, c.UserID)
	if errors.Is(err, store.ErrNotFound) {
		if c.EncProps != nil {
			return errMustSeal
		}
		return nil
	}
	if err != nil {
		return err
	}
	b, err := json.Marshal(collProps{DisplayName: c.DisplayName, Description: c.Description})
	if err != nil {
		return err
	}
	if c.EncProps, err = pub.SealBytes(b); err != nil {
		return err
	}
	c.plainName, c.plainDesc = c.DisplayName, c.Description
	return nil
}
