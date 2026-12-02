// Package keylookup finds the OpenPGP public key of a recipient for the
// web client's end-to-end encryption (docs/E2EE.md, stage C), on the
// server, so the user's IP address never reaches the recipient's domain.
//
// Routes:
//
//	GET    /api/keys/lookup?email=      {found, usable, source, fingerprint, publicKey, expired, revoked, userIds, pinned}
//	GET    /api/keys/contacts           the user's imported and pinned keys
//	POST   /api/keys/contacts           {publicKey, email?, source?}: import (or pin) a key
//	PUT    /api/keys/contacts/{id}/pin  {pinSig}: the browser's tag over the pin (pins it)
//	DELETE /api/keys/contacts/{id}
//
// Everything here is server trust for the browser: it checks the user IDs
// of every key itself and trusts a pin only when it verifies the tag over
// it (pinSig: an HMAC with a key the browser derives from the account
// password and never sends; the server stores it as given and cannot make
// one). See docs/E2EE.md, "Contact key pins".
//
// Lookup order: (0) a key the user pinned for the address (contact_keys
// source "pinned") wins; the other sources are still asked, and the answer
// names a different key they offer (mismatch), so compose can warn;
// (1) our own users' active key, if they publish it (the
// WKD opt-out "wkd.publish" applies here too), reduced to the asked user
// ID; (2) the Web Key Directory of the recipient's domain, advanced method
// then direct, over HTTPS to public addresses only (internal/imgproxy's
// address checks), at most 64 KiB, 6 s; (3) the keys the user imported or
// pinned (table contact_keys). The first usable key wins; a key that is
// found but expired or revoked is answered only when no source has a
// usable one. Keys are validated with go-crypto: a user ID with the
// address, not revoked, not expired, an encryption subkey valid now.
//
// WKD answers are cached in RAM (30 min found, 10 min not found, 2 min
// failed), per requesting user: a shared cache would let one user tell
// from the answer time which addresses others looked up. Lookups are
// rate-limited per user (in RAM).
package keylookup

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"uplancemail/internal/app"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
	"uplancemail/internal/wkd"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

func init() {
	app.Register(app.Module{
		Name:       "keylookup",
		Migrations: app.SubFS(migrationsFS, "migrations"),
		Init: func(a *app.App) error {
			s := newService(a)
			services.Store(a, s)
			a.API.User("GET /api/keys/lookup", s.lookupHandler)
			a.API.User("GET /api/keys/contacts", s.listContacts)
			a.API.User("POST /api/keys/contacts", s.addContact)
			a.API.User("PUT /api/keys/contacts/{id}/pin", s.pinContact)
			a.API.User("DELETE /api/keys/contacts/{id}", s.deleteContact)
			return nil
		},
	})
}

var services sync.Map // *app.App -> *Service

// For returns the module's service of a (nil before Init).
func For(a *app.App) *Service {
	v, _ := services.Load(a)
	s, _ := v.(*Service)
	return s
}

// Sources of a lookup result.
const (
	SourceUser    = "user"    // one of our users
	SourceWKD     = "wkd"     // the recipient domain's Web Key Directory
	SourceContact = "contact" // imported or pinned by this user
)

// Limits.
const (
	lookupsPerUser   = 300 // per user and window
	wkdFetchesPerUse = 60  // WKD requests (cache misses) per user and window
	rateWindowLen    = 10 * time.Minute
	wkdConcurrent    = 16 // WKD fetches in flight, whole server
	cacheMax         = 5000
	contactsMax      = 500 // contact keys per user
)

// Service looks keys up.
type Service struct {
	a   *app.App
	st  *store.Store
	wkd *wkdClient
	now func() time.Time

	lookups *rateWindow
	fetches *rateWindow
	slots   chan struct{}

	mu    sync.Mutex
	cache map[string]cacheEntry
}

type cacheEntry struct {
	key   []byte // nil: nothing found
	until time.Time
}

func newService(a *app.App) *Service {
	return &Service{a: a, st: a.Store, wkd: newWKDClient(), now: time.Now,
		lookups: newRateWindow(lookupsPerUser, rateWindowLen),
		fetches: newRateWindow(wkdFetchesPerUse, rateWindowLen),
		slots:   make(chan struct{}, wkdConcurrent),
		cache:   map[string]cacheEntry{}}
}

// Result is the answer of a lookup.
type Result struct {
	Found       bool     `json:"found"`
	Usable      bool     `json:"usable"`
	Source      string   `json:"source,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	PublicKey   string   `json:"publicKey,omitempty"` // armored
	Expired     bool     `json:"expired"`
	Revoked     bool     `json:"revoked"`
	UserIDs     []string `json:"userIds,omitempty"`
	// Pinned: the user has this very key in contact_keys.
	Pinned bool `json:"pinned"`
	// Mismatch: the user pinned a key for this address and another source
	// offers a different one. With a usable pinned key that key is answered
	// and Mismatch names the other (source user or wkd); when the pinned key
	// is not usable the other is answered and Mismatch names the pinned one
	// (source contact).
	Mismatch *KeyRef `json:"mismatch,omitempty"`
}

// KeyRef names a key of a source.
type KeyRef struct {
	Source      string `json:"source"`
	Fingerprint string `json:"fingerprint"`
}

// Sources of contact_keys rows.
const (
	contactImported = "imported"
	contactPinned   = "pinned"
)

func resultOf(k *KeyInfo, source string) *Result {
	return &Result{Found: true, Usable: k.Usable(), Source: source, Fingerprint: k.Fingerprint,
		PublicKey: k.Armored(), Expired: k.Expired, Revoked: k.Revoked, UserIDs: k.UserIDs}
}

// Lookup finds the key for email on behalf of userID (see the package doc
// for the order). An answer with Found false is not an error.
func (s *Service) Lookup(ctx context.Context, userID int64, email string) (*Result, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if !validEmail(email) {
		return &Result{}, nil
	}
	now := s.now()
	contacts, err := s.contactKeys(ctx, userID, email)
	if err != nil {
		return nil, err
	}
	// (0) A key the user pinned for this address wins. The other sources
	// are still asked, only to warn when they offer a different key.
	var pinned *Result
	var pinnedFP []string
	for _, c := range contacts {
		if c.Source != contactPinned {
			continue
		}
		pinnedFP = append(pinnedFP, c.Fingerprint)
		if pinned != nil {
			continue
		}
		if k, err := Inspect([]byte(c.PublicKey), email, now); err == nil && k.Usable() {
			pinned = resultOf(k, SourceContact)
		}
	}

	var fallback *Result
	consider := func(r *Result) *Result {
		if r == nil {
			return nil
		}
		if r.Usable {
			return r
		}
		if fallback == nil {
			fallback = r
		}
		return nil
	}
	own, local, err := s.ownUserKey(ctx, email, now)
	if err != nil {
		return nil, err
	}
	res := consider(own)
	if res == nil && !local {
		k, err := s.wkdKey(ctx, userID, email, now)
		if err != nil && pinned == nil {
			return nil, err
		}
		res = consider(k)
	}
	if pinned != nil {
		if res != nil && !strings.EqualFold(res.Fingerprint, pinned.Fingerprint) {
			pinned.Mismatch = &KeyRef{Source: res.Source, Fingerprint: res.Fingerprint}
		}
		pinned.Pinned = true
		return pinned, nil
	}
	if res == nil {
		for _, c := range contacts {
			k, err := Inspect([]byte(c.PublicKey), email, now)
			if err != nil {
				continue
			}
			if res = consider(resultOf(k, SourceContact)); res != nil {
				break
			}
		}
	}
	if res == nil {
		res = fallback
	}
	if res == nil {
		return &Result{}, nil
	}
	for _, c := range contacts {
		if strings.EqualFold(c.Fingerprint, res.Fingerprint) {
			res.Pinned = true
		}
	}
	// The pinned key is not usable (expired, revoked) and another one is
	// answered: say so.
	if len(pinnedFP) > 0 && !res.Pinned {
		res.Mismatch = &KeyRef{Source: SourceContact, Fingerprint: pinnedFP[0]}
	}
	return res, nil
}

// ownUserKey answers our user's published key for email; local reports
// whether the domain is one of ours (then WKD is not asked: that would be
// this server).
func (s *Service) ownUserKey(ctx context.Context, email string, now time.Time) (res *Result, local bool, err error) {
	addr, local, err := s.st.LookupAddress(ctx, email)
	if errors.Is(err, store.ErrNotFound) {
		return nil, local, nil
	}
	if err != nil {
		return nil, local, err
	}
	// LookupAddress falls back to +tag bases and catch-alls; only the exact
	// address has a key, as in the WKD.
	if !strings.EqualFold(addr.Email(), email) || !addr.Enabled || addr.UserID == 0 {
		return nil, true, nil
	}
	u, err := s.st.UserByID(ctx, addr.UserID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, true, nil
	} else if err != nil {
		return nil, true, err
	}
	if u.Status != store.UserActive {
		return nil, true, nil
	}
	p, err := wkd.LoadPrefs(ctx, s.st, u.ID)
	if err != nil {
		return nil, true, err
	}
	if !p.WKD {
		return nil, true, nil
	}
	pk, err := s.st.ActivePublicKey(ctx, u.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, true, nil
	} else if err != nil {
		return nil, true, err
	}
	min, err := wkd.MinimalKey(pk.Binary(), email)
	if err != nil {
		return nil, true, nil // not usable now: same as no key
	}
	k, err := Inspect(min, email, now)
	if err != nil {
		return nil, true, nil
	}
	return resultOf(k, SourceUser), true, nil
}

var errRateLimited = &httpapi.Error{Status: http.StatusTooManyRequests, Code: "rate_limited",
	Message: "Too many key lookups, try again in a few minutes", RetryAfter: time.Minute}

// wkdKey asks the WKD (through the cache). A network failure is "not found".
func (s *Service) wkdKey(ctx context.Context, userID int64, email string, now time.Time) (*Result, error) {
	ck := cacheKey(userID, email)
	raw, cached := s.cached(ck, now)
	if !cached {
		if s.fetches.allow(userKey(userID), now) > 0 {
			return nil, errRateLimited
		}
		select {
		case s.slots <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
			return nil, nil // busy: answer "not found" rather than wait
		}
		b, err := s.wkd.fetch(ctx, email)
		<-s.slots
		ttl := 30 * time.Minute
		switch {
		case errors.Is(err, errWKDNotFound):
			ttl, b = 10*time.Minute, nil
		case err != nil:
			ttl, b = 2*time.Minute, nil
		}
		if b != nil {
			if _, ierr := Inspect(b, email, now); ierr != nil {
				b = nil // a key without this address is no answer
			}
		}
		s.remember(ck, b, now.Add(ttl))
		raw = b
	}
	if raw == nil {
		return nil, nil
	}
	k, err := Inspect(raw, email, now)
	if err != nil {
		return nil, nil
	}
	return resultOf(k, SourceWKD), nil
}

// cacheKey: the cache is per requesting user, so how fast an answer comes
// never tells one user what another looked up.
func cacheKey(userID int64, email string) string { return userKey(userID) + "/" + email }

func (s *Service) cached(key string, now time.Time) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.cache[key]
	if !ok || !now.Before(e.until) {
		return nil, false
	}
	return e.key, true
}

func (s *Service) remember(ck string, key []byte, until time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cache) >= cacheMax {
		now := s.now()
		for k, e := range s.cache {
			if !now.Before(e.until) {
				delete(s.cache, k)
			}
		}
		if len(s.cache) >= cacheMax {
			s.cache = map[string]cacheEntry{}
		}
	}
	s.cache[ck] = cacheEntry{key: key, until: until}
}

func userKey(id int64) string { return strconv.FormatInt(id, 10) }

// ---------------------------------------------------------------- HTTP

// GET /api/keys/lookup?email=
func (s *Service) lookupHandler(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	if retry := s.lookups.allow(userKey(u.ID), s.now()); retry > 0 {
		e := *errRateLimited
		e.RetryAfter = retry
		return &e
	}
	email := r.URL.Query().Get("email")
	if !validEmail(strings.ToLower(strings.TrimSpace(email))) {
		return httpapi.Invalid(map[string]string{"email": "Not a valid address."})
	}
	res, err := s.Lookup(ctx, u.ID, email)
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "private, no-store")
	httpapi.JSON(w, http.StatusOK, res)
	return nil
}

// ContactKey is one row of contact_keys, with what the key says now.
type ContactKey struct {
	ID          int64     `json:"id"`
	Email       string    `json:"email"`
	Fingerprint string    `json:"fingerprint"`
	Source      string    `json:"source"` // imported | pinned
	CreatedAt   time.Time `json:"createdAt"`
	PublicKey   string    `json:"publicKey"`
	UserIDs     []string  `json:"userIds"`
	Expired     bool      `json:"expired"`
	Revoked     bool      `json:"revoked"`
	Usable      bool      `json:"usable"`
	// PinSig is the user's signature over the pin, as the browser made it
	// (empty: not confirmed). Only the browser checks it.
	PinSig string `json:"pinSig"`
}

func (s *Service) contactKeys(ctx context.Context, userID int64, email string) ([]*ContactKey, error) {
	q := `SELECT id, email, fingerprint, source, created_at, public_key, pin_sig FROM contact_keys WHERE user_id = ?`
	args := []any{userID}
	if email != "" {
		q += ` AND email = ?`
		args = append(args, email)
	}
	rows, err := s.st.Reader().QueryContext(ctx, q+` ORDER BY created_at DESC, id DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*ContactKey
	for rows.Next() {
		var c ContactKey
		var at int64
		if err := rows.Scan(&c.ID, &c.Email, &c.Fingerprint, &c.Source, &at, &c.PublicKey, &c.PinSig); err != nil {
			return nil, err
		}
		c.CreatedAt = time.UnixMilli(at).UTC()
		out = append(out, &c)
	}
	return out, rows.Err()
}

// GET /api/keys/contacts
func (s *Service) listContacts(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	list, err := s.contactKeys(ctx, u.ID, "")
	if err != nil {
		return err
	}
	now := s.now()
	for _, c := range list {
		if k, err := Inspect([]byte(c.PublicKey), strings.ToLower(c.Email), now); err == nil {
			c.UserIDs, c.Expired, c.Revoked, c.Usable = k.UserIDs, k.Expired, k.Revoked, k.Usable()
		}
	}
	if list == nil {
		list = []*ContactKey{}
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": list})
	return nil
}

type addBody struct {
	PublicKey string `json:"publicKey"` // armored (or base64 binary is not accepted: paste the block)
	Email     string `json:"email"`     // optional: only this address of the key
	Source    string `json:"source"`    // "imported" (default) or "pinned"
	Replace   bool   `json:"replace"`   // replace another key stored for the same address
}

// errKeyExists: the import names an address that already has a different
// contact key. Fields maps each such address to the stored fingerprint; the
// client asks the user and sends the import again with replace.
func errKeyExists(fields map[string]string) error {
	return &httpapi.Error{Status: http.StatusConflict, Code: "key_exists",
		Message: "Another key is already stored for this address. Replace it?", Fields: fields}
}

// POST /api/keys/contacts — stores the key once per address in its user
// IDs (or only for email). Answers the stored rows. One key per address: a
// different key already stored for an address is refused (409 key_exists)
// unless replace is set, which removes it; the new key is then pinned when
// the old one was (the user confirmed it for that address). Re-importing a
// key that is pinned keeps the pin.
func (s *Service) addContact(w http.ResponseWriter, r *http.Request) error {
	var b addBody
	if err := httpapi.Decode(w, r, &b); err != nil {
		return err
	}
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	source := b.Source
	if source == "" {
		source = contactImported
	}
	if source != contactImported && source != contactPinned {
		return httpapi.Invalid(map[string]string{"source": "Must be imported or pinned."})
	}
	email := strings.ToLower(strings.TrimSpace(b.Email))
	if email != "" && !validEmail(email) {
		return httpapi.Invalid(map[string]string{"email": "Not a valid address."})
	}
	if len(b.PublicKey) > maxKeyBytes*4/3+4096 {
		return httpapi.Invalid(map[string]string{"publicKey": "This key is too large."})
	}
	now := s.now()
	keys, err := InspectAll([]byte(b.PublicKey), now)
	switch {
	case errors.Is(err, ErrSecret):
		return httpapi.Invalid(map[string]string{"publicKey": "This is a private key. Paste the public key only."})
	case errors.Is(err, ErrNoUID):
		return httpapi.Invalid(map[string]string{"publicKey": "The key has no user ID with an email address."})
	case err != nil:
		return httpapi.Invalid(map[string]string{"publicKey": "Not an OpenPGP public key."})
	}
	type row struct {
		email string
		k     *KeyInfo
	}
	var rows []row
	for _, k := range keys {
		for _, e := range k.Emails {
			if email == "" || e == email {
				rows = append(rows, row{e, k})
			}
		}
	}
	if len(rows) == 0 {
		return httpapi.Invalid(map[string]string{"publicKey": "The key has no user ID for " + email + "."})
	}
	var ids []int64
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM contact_keys WHERE user_id = ?`, u.ID).Scan(&n); err != nil {
			return err
		}
		if n+len(rows) > contactsMax {
			return httpapi.Conflict("too_many_keys", "You have too many contact keys. Remove some first.")
		}
		conflicts := map[string]string{}
		for _, x := range rows {
			var fp string
			err := tx.QueryRowContext(ctx, `SELECT fingerprint FROM contact_keys WHERE user_id = ? AND email = ? AND fingerprint <> ?
				ORDER BY created_at DESC, id DESC LIMIT 1`, u.ID, x.email, x.k.Fingerprint).Scan(&fp)
			if err == nil {
				conflicts[x.email] = fp
			} else if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		if len(conflicts) > 0 && !b.Replace {
			return errKeyExists(conflicts)
		}
		for _, x := range rows {
			// Only the entity that carries this address, armored.
			k, err := Inspect(x.k.Binary, x.email, now)
			if err != nil {
				continue
			}
			src := source
			if _, ok := conflicts[x.email]; ok {
				var pinned int
				if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM contact_keys WHERE user_id = ? AND email = ? AND fingerprint <> ? AND source = ?`,
					u.ID, x.email, k.Fingerprint, contactPinned).Scan(&pinned); err != nil {
					return err
				}
				if pinned > 0 {
					src = contactPinned
				}
				if _, err := tx.ExecContext(ctx, `DELETE FROM contact_keys WHERE user_id = ? AND email = ? AND fingerprint <> ?`,
					u.ID, x.email, k.Fingerprint); err != nil {
					return err
				}
			}
			var id int64
			err = tx.QueryRowContext(ctx, `INSERT INTO contact_keys (user_id, email, public_key, fingerprint, source, created_at)
				VALUES (?, ?, ?, ?, ?, ?)
				ON CONFLICT (user_id, email, fingerprint) DO UPDATE SET public_key = excluded.public_key,
					source = CASE WHEN contact_keys.source = 'pinned' THEN 'pinned' ELSE excluded.source END
				RETURNING id`, u.ID, x.email, k.Armored(), k.Fingerprint, src, now.UnixMilli()).Scan(&id)
			if err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return nil
	})
	if err != nil {
		return err
	}
	all, err := s.contactKeys(ctx, u.ID, "")
	if err != nil {
		return err
	}
	var out []*ContactKey
	for _, c := range all {
		for _, id := range ids {
			if c.ID == id {
				if k, err := Inspect([]byte(c.PublicKey), strings.ToLower(c.Email), now); err == nil {
					c.UserIDs, c.Expired, c.Revoked, c.Usable = k.UserIDs, k.Expired, k.Revoked, k.Usable()
				}
				out = append(out, c)
			}
		}
	}
	httpapi.JSON(w, http.StatusCreated, map[string]any{"items": out})
	return nil
}

// pinTagRe is the shape of a pin tag (web/src/crypto/pins.ts):
// "upin2:" + the pin key's 16-hex id + ":" + a base64 HMAC-SHA256.
var pinTagRe = regexp.MustCompile(`^upin2:[0-9a-f]{16}:[A-Za-z0-9+/]{43}=$`)

// PUT /api/keys/contacts/{id}/pin {pinSig} — stores the browser's tag over
// the pin of this row and pins it. The server cannot check what it says
// (only the browser has the key); it only keeps it in shape.
func (s *Service) pinContact(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var b struct {
		PinSig string `json:"pinSig"`
	}
	if err := httpapi.Decode(w, r, &b); err != nil {
		return err
	}
	sig := strings.TrimSpace(b.PinSig)
	if !pinTagRe.MatchString(sig) {
		return httpapi.Invalid(map[string]string{"pinSig": "Not a pin tag."})
	}
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	var n int64
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE contact_keys SET pin_sig = ?, source = ? WHERE id = ? AND user_id = ?`, sig, contactPinned, id, u.ID)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	if err != nil {
		return err
	}
	if n == 0 {
		return httpapi.ErrNotFound
	}
	httpapi.NoContent(w)
	return nil
}

// DELETE /api/keys/contacts/{id}
func (s *Service) deleteContact(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	var n int64
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM contact_keys WHERE id = ? AND user_id = ?`, id, u.ID)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	if err != nil {
		return err
	}
	if n == 0 {
		return httpapi.ErrNotFound
	}
	httpapi.NoContent(w)
	return nil
}
