package dav

// The web app's API for sealed contacts and calendars (docs/E2EE.md, stage
// D). The browser decrypts and encrypts; the server stores what it gets and
// checks only what it can: that every blob is an OpenPGP message encrypted to
// the user's own keys and nothing else (store.CheckSealedTo), sizes, the
// storage limits, UID conflicts, preconditions and the component type. Only
// for accounts with a key (else 404 no_key). Plaintext objects of the same
// collections are listed too (sealed false), so a collection that is sealed
// only in part reads the same way.
//
//	GET    /api/dav/collections               ?kind=addressbook|calendar → {items, sealed}
//	POST   /api/dav/collections               {kind, encProps, color?, order?, components?}
//	PATCH  /api/dav/collections/{id}          {encProps?, color?, order?}
//	GET    /api/dav/objects                   ?collectionId=&since=<modseq>&data=0|1&limit=
//	                                          → {collectionId, syncSeq, items, deleted: [names], next}
//	GET    /api/dav/objects/{id}/data         the stored bytes (an OpenPGP message when sealed)
//	PUT    /api/dav/objects                   {collectionId, id?, uid, component, data, summary?, size, ifMatch?}
//	POST   /api/dav/objects/batch             {collectionId, items: [PUT bodies], deletes: [{id, ifMatch?}]}
//	DELETE /api/dav/objects/{id}              ?ifMatch=
//	POST   /api/dav/objects/{id}/move         {collectionId, ifMatch?}
//
// data, summary and encProps are OpenPGP messages, ASCII-armored or base64
// of the binary form; in answers they are base64 (binary). size is the
// plaintext's length, which DAV clients see as getcontentlength. A PUT with
// id (or a UID the collection holds) replaces that object and needs ifMatch
// (its etag, or "*"); without, it creates one, and a UID already in the
// collection is a conflict. Listing pages run by modseq: ask again with
// since=next until next is null, then keep syncSeq for the next sync.
// deleted are the member names removed since (tombstones, 90 days; an older
// since answers 410 sync_expired).

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"uplancemail/internal/dav/davcore"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

const (
	maxEncSummary  = 8 << 10  // a card's sealed summary (davcore.MaxSummaryBytes of JSON, sealed)
	maxBatchItems  = 200      // writes in one batch
	maxBatchBody   = 32 << 20 // bytes of a batch request
	maxPageItems   = 500      // objects in one listing page
	maxPageBytes   = 8 << 20  // data and summaries in one listing page
	defaultPageLen = 200
)

func (m *module) sealedRoutes() {
	api := m.a.API
	api.User("GET /api/dav/collections", m.sealedCollections)
	api.User("POST /api/dav/collections", m.sealedCreateCollection)
	api.User("PATCH /api/dav/collections/{id}", m.sealedPatchCollection)
	api.User("GET /api/dav/objects", m.sealedObjects)
	api.User("GET /api/dav/objects/{id}/data", m.sealedData)
	api.User("PUT /api/dav/objects", m.sealedPut)
	api.User("POST /api/dav/objects/batch", m.sealedBatch)
	api.User("DELETE /api/dav/objects/{id}", m.sealedDelete)
	api.User("POST /api/dav/objects/{id}/move", m.sealedMove)
}

// needKey answers 404 no_key for an account without a key: there is nothing
// to seal to, and its contacts and calendars stay on the plaintext API.
func (m *module) needKey(r *http.Request) (*store.User, error) {
	u := httpapi.UserFrom(r.Context())
	has, err := m.st.HasKey(r.Context(), u.ID)
	if err != nil {
		return nil, err
	}
	if !has {
		return nil, &httpapi.Error{Status: http.StatusNotFound, Code: "no_key", Message: "This account has no encryption key"}
	}
	return u, nil
}

// sealedErr turns storage and check errors into API errors.
func sealedErr(err error) error {
	switch {
	case errors.Is(err, store.ErrNotOpenPGP):
		return httpapi.BadRequest("not_sealed", "The data must be an OpenPGP message encrypted only to your own key")
	case errors.Is(err, store.ErrNoKey):
		return &httpapi.Error{Status: http.StatusNotFound, Code: "no_key", Message: "This account has no encryption key"}
	case errors.Is(err, errTooLarge):
		return &httpapi.Error{Status: http.StatusRequestEntityTooLarge, Code: "too_large", Message: "This entry is too large"}
	case errors.Is(err, errUIDConflict):
		return httpapi.Conflict("uid_conflict", "An entry with this UID already exists in the collection")
	case errors.Is(err, errPrecondition):
		return httpapi.Conflict("changed", "The entry was changed elsewhere; reload and try again")
	case errors.Is(err, errComponent):
		return httpapi.BadRequest("unsupported_component", "This collection does not accept this kind of entry")
	case errors.Is(err, errLimit):
		return &httpapi.Error{Status: http.StatusInsufficientStorage, Code: "contacts_limit", Message: "Your contacts and calendars storage is full"}
	}
	return err
}

// decodeBody reads a JSON body of at most limit bytes (httpapi.Decode stops
// at 1 MiB, less than one object may take).
func decodeBody(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		return &httpapi.Error{Status: http.StatusUnsupportedMediaType, Code: "unsupported_media_type", Message: "Content-Type must be application/json"}
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	if err := dec.Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return &httpapi.Error{Status: http.StatusRequestEntityTooLarge, Code: "too_large", Message: "The request is too large"}
		}
		return httpapi.BadRequest("bad_json", "Malformed JSON body")
	}
	if _, err := dec.Token(); err != io.EOF {
		return httpapi.BadRequest("bad_json", "Unexpected data after JSON body")
	}
	return nil
}

// sealedBlob reads an OpenPGP message the browser sent (armored or base64)
// and checks that it is encrypted only to the user's keys. field names it
// in errors.
func (m *module) sealedBlob(r *http.Request, userID int64, field, s string, limit int64) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, httpapi.Invalid(map[string]string{field: "Missing."})
	}
	var b []byte
	if strings.HasPrefix(s, "-----BEGIN PGP MESSAGE-----") {
		blk, err := armor.Decode(strings.NewReader(s))
		if err != nil {
			return nil, httpapi.Invalid(map[string]string{field: "Not an armored OpenPGP message."})
		}
		if b, err = io.ReadAll(io.LimitReader(blk.Body, limit+1)); err != nil {
			return nil, httpapi.Invalid(map[string]string{field: "Not an armored OpenPGP message."})
		}
	} else {
		var err error
		if b, err = base64.StdEncoding.DecodeString(s); err != nil {
			return nil, httpapi.Invalid(map[string]string{field: "Not base64."})
		}
	}
	if int64(len(b)) > limit {
		return nil, errTooLarge
	}
	if err := m.st.CheckSealedTo(r.Context(), userID, bytes.NewReader(b)); err != nil {
		return nil, err
	}
	return b, nil
}

// collectionAnyKind resolves a collection of the user by id, of either kind.
func (m *module) collectionAnyKind(r *http.Request, userID, id int64) (*collection, error) {
	return m.openedColl(r.Context(), m.st.Reader().QueryRowContext(r.Context(), `SELECT `+collCols+` FROM dav_collections
		WHERE user_id = ? AND id = ?`, userID, id))
}

// ---------------------------------------------------------------- collections

type sealedCollDTO struct {
	ID          int64    `json:"id"`
	Kind        string   `json:"kind"`
	Name        string   `json:"name"`
	DisplayName string   `json:"displayName"` // plaintext collections only
	Description string   `json:"description"`
	EncProps    []byte   `json:"encProps"` // sealed {displayName, description}; null when plaintext
	Color       string   `json:"color"`
	Order       int64    `json:"order"`
	Components  []string `json:"components"`
	SyncSeq     int64    `json:"syncSeq"`
	Count       int64    `json:"count"`
	URL         string   `json:"url"`
}

func (m *module) sealedCollDTO(r *http.Request, c *collection, count int64) sealedCollDTO {
	d := sealedCollDTO{ID: c.ID, Kind: c.Kind, Name: c.Name, EncProps: c.EncProps, Color: c.Color, Order: c.Order,
		Components: c.Components, SyncSeq: c.SyncSeq, Count: count, URL: m.davURL(r, collHref(c))}
	if d.Components == nil {
		d.Components = []string{}
	}
	if c.EncProps == nil {
		d.DisplayName, d.Description = c.DisplayName, c.Description
	}
	return d
}

func kindParam(s string) (string, error) {
	switch s {
	case kindAddressBook, kindCalendar:
		return s, nil
	}
	return "", httpapi.BadRequest("invalid_kind", `kind is "addressbook" or "calendar"`)
}

func (m *module) sealedCollections(w http.ResponseWriter, r *http.Request) error {
	u, err := m.needKey(r)
	if err != nil {
		return err
	}
	kind, err := kindParam(r.URL.Query().Get("kind"))
	if err != nil {
		return err
	}
	colls, err := m.listCollections(r.Context(), u.ID, kind)
	if err != nil {
		return err
	}
	counts := map[int64]int64{}
	rows, err := m.st.Reader().QueryContext(r.Context(), `SELECT collection_id, COUNT(*) FROM dav_objects WHERE user_id = ? GROUP BY collection_id`, u.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, n int64
		if err := rows.Scan(&id, &n); err != nil {
			return err
		}
		counts[id] = n
	}
	if err := rows.Err(); err != nil {
		return err
	}
	out := make([]sealedCollDTO, 0, len(colls))
	for _, c := range colls {
		out = append(out, m.sealedCollDTO(r, c, counts[c.ID]))
	}
	sealed, err := m.userSealed(r.Context(), u.ID)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": out, "sealed": sealed})
	return nil
}

// userSealed tells the web app to use the sealed path for this account: new
// writes are sealed (dav.seal), or something of it already is. Then the old
// plaintext API would show nothing of the sealed rows and write what the
// server seals with the public key anyway.
func (m *module) userSealed(ctx context.Context, userID int64) (bool, error) {
	if m.sealOn(ctx) {
		return true, nil
	}
	var found int
	err := m.st.Reader().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM dav_objects WHERE user_id = ? AND sealed = 1)
		OR EXISTS (SELECT 1 FROM dav_collections WHERE user_id = ? AND enc_props IS NOT NULL)`, userID, userID).Scan(&found)
	return found == 1, err
}

type sealedCollInput struct {
	Kind       string   `json:"kind"`
	EncProps   *string  `json:"encProps"`
	Color      *string  `json:"color"`
	Order      *int64   `json:"order"`
	Components []string `json:"components"`
}

// applyCollInput checks and sets the properties of a create or patch.
func (m *module) applyCollInput(r *http.Request, c *collection, in *sealedCollInput, create bool) error {
	if in.EncProps != nil || create {
		s := ""
		if in.EncProps != nil {
			s = *in.EncProps
		}
		props, err := m.sealedBlob(r, c.UserID, "encProps", s, maxEncProps)
		if err != nil {
			return sealedErr(err)
		}
		c.EncProps, c.clientSealed = props, true
		c.DisplayName, c.Description = "", ""
	}
	if in.Color != nil {
		col := strings.ToUpper(strings.TrimSpace(*in.Color))
		if col != "" && !colorRe.MatchString(col) {
			return httpapi.Invalid(map[string]string{"color": "Use a colour like #3B82F6."})
		}
		if len(col) == 7 {
			col += "FF"
		}
		if c.Kind == kindCalendar {
			c.Color = col
		}
	}
	if in.Order != nil {
		c.Order = *in.Order
	}
	return nil
}

func (m *module) sealedCreateCollection(w http.ResponseWriter, r *http.Request) error {
	u, err := m.needKey(r)
	if err != nil {
		return err
	}
	var in sealedCollInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	kind, err := kindParam(in.Kind)
	if err != nil {
		return err
	}
	c := &collection{UserID: u.ID, Kind: kind, Name: davcore.NewUID()}
	if kind == kindCalendar {
		c.Color, c.Components = "#3B82F6FF", []string{"VEVENT", "VTODO"}
		if len(in.Components) > 0 {
			var comps []string
			for _, cp := range in.Components {
				cp = strings.ToUpper(strings.TrimSpace(cp))
				if !containsStr(supportedComps, cp) {
					return httpapi.Invalid(map[string]string{"components": "Calendars hold VEVENT, VTODO and VJOURNAL."})
				}
				if !containsStr(comps, cp) {
					comps = append(comps, cp)
				}
			}
			c.Components = comps
		}
	}
	if err := m.applyCollInput(r, c, &in, true); err != nil {
		return err
	}
	if err := m.ensureDefaults(r.Context(), u.ID, kind); err != nil {
		return err
	}
	if err := m.createCollection(r.Context(), c); err != nil {
		if errors.Is(err, errLimit) {
			return httpapi.Conflict("collection_limit", "You have reached the maximum number of address books or calendars")
		}
		return err
	}
	httpapi.JSON(w, http.StatusCreated, m.sealedCollDTO(r, c, 0))
	return nil
}

func (m *module) sealedPatchCollection(w http.ResponseWriter, r *http.Request) error {
	u, err := m.needKey(r)
	if err != nil {
		return err
	}
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var in sealedCollInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	c, err := m.collectionAnyKind(r, u.ID, id)
	if err != nil {
		return err
	}
	if err := m.applyCollInput(r, c, &in, false); err != nil {
		return err
	}
	if err := m.saveCollectionProps(r.Context(), c); err != nil {
		return sealedErr(err)
	}
	c.SyncSeq++
	httpapi.JSON(w, http.StatusOK, m.sealedCollDTO(r, c, 0))
	return nil
}

// ---------------------------------------------------------------- objects

type sealedObjDTO struct {
	ID         int64     `json:"id"`
	Name       string    `json:"name"`
	UID        string    `json:"uid"`
	Component  string    `json:"component"`
	ETag       string    `json:"etag"`
	Size       int64     `json:"size"`
	StoredSize int64     `json:"storedSize"`
	ModSeq     int64     `json:"modseq"`
	Sealed     bool      `json:"sealed"`
	EncSummary []byte    `json:"encSummary"`     // sealed davcore.Summary (cards)
	Data       []byte    `json:"data,omitempty"` // with data=1: the stored bytes
	CreatedAt  time.Time `json:"createdAt"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

func sealedObj(o *object) sealedObjDTO {
	return sealedObjDTO{ID: o.ID, Name: o.Name, UID: o.UID, Component: o.Component, ETag: o.ETag, Size: o.Size,
		StoredSize: o.StoredSize, ModSeq: o.ModSeq, Sealed: o.Sealed, EncSummary: o.EncSummary, Data: o.Data,
		CreatedAt: o.CreatedAt, UpdatedAt: o.UpdatedAt}
}

func (m *module) sealedObjects(w http.ResponseWriter, r *http.Request) error {
	u, err := m.needKey(r)
	if err != nil {
		return err
	}
	qv := r.URL.Query()
	collID, err := strconv.ParseInt(qv.Get("collectionId"), 10, 64)
	if err != nil {
		return httpapi.BadRequest("invalid_collection", "collectionId must be a number")
	}
	c, err := m.collectionAnyKind(r, u.ID, collID)
	if err != nil {
		return err
	}
	var since int64
	if s := qv.Get("since"); s != "" {
		if since, err = strconv.ParseInt(s, 10, 64); err != nil || since < 0 || since > c.SyncSeq {
			return httpapi.BadRequest("invalid_since", "since must be a modseq this collection issued")
		}
	}
	if since > 0 && since < c.TombFloor {
		return &httpapi.Error{Status: http.StatusGone, Code: "sync_expired", Message: "Too old to sync from: load the collection again"}
	}
	withData := qv.Get("data") == "1"
	limit := defaultPageLen
	if s := qv.Get("limit"); s != "" {
		if limit, err = strconv.Atoi(s); err != nil || limit < 1 || limit > maxPageItems {
			return httpapi.BadRequest("invalid_limit", "limit is 1 to "+strconv.Itoa(maxPageItems))
		}
	}
	rows, err := m.st.Reader().QueryContext(r.Context(), `SELECT `+sealedCols(withData)+` FROM dav_objects
		WHERE collection_id = ? AND modseq > ? ORDER BY modseq LIMIT ?`, c.ID, since, limit+1)
	if err != nil {
		return err
	}
	defer rows.Close()
	items := []sealedObjDTO{}
	var bytesOut int64
	more := false
	for rows.Next() {
		o, err := scanSealedObject(rows, withData)
		if err != nil {
			return err
		}
		n := int64(len(o.Data) + len(o.EncSummary)) // what this page answers of it
		if len(items) == limit || len(items) > 0 && bytesOut+n > maxPageBytes {
			more = true
			break
		}
		bytesOut += n
		items = append(items, sealedObj(o))
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	// Deletions in the range this page covers: up to its last change, or
	// everything on the last page.
	end := int64(1<<63 - 1)
	var next any
	if more {
		end = items[len(items)-1].ModSeq
		next = end
	}
	deleted := []string{}
	if since > 0 {
		trows, err := m.st.Reader().QueryContext(r.Context(), `SELECT name FROM dav_tombstones WHERE collection_id = ? AND modseq > ? AND modseq <= ?
			ORDER BY modseq`, c.ID, since, end)
		if err != nil {
			return err
		}
		defer trows.Close()
		for trows.Next() {
			var name string
			if err := trows.Scan(&name); err != nil {
				return err
			}
			deleted = append(deleted, name)
		}
		if err := trows.Err(); err != nil {
			return err
		}
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"collectionId": c.ID, "syncSeq": c.SyncSeq, "items": items, "deleted": deleted, "next": next})
	return nil
}

// objectOf resolves an object of the user by id, with its collection.
func (m *module) objectOf(r *http.Request, userID, id int64, withData bool) (*object, *collection, error) {
	o, err := scanObject(m.st.Reader().QueryRowContext(r.Context(), `SELECT `+cols(withData)+` FROM dav_objects
		WHERE id = ? AND user_id = ?`, id, userID), withData)
	if err != nil {
		return nil, nil, err
	}
	c, err := m.collectionAnyKind(r, userID, o.CollectionID)
	if err != nil {
		return nil, nil, err
	}
	return o, c, nil
}

func (m *module) sealedData(w http.ResponseWriter, r *http.Request) error {
	u, err := m.needKey(r)
	if err != nil {
		return err
	}
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	o, c, err := m.objectOf(r, u.ID, id, true)
	if err != nil {
		return err
	}
	h := w.Header()
	if o.Sealed {
		h.Set("Content-Type", "application/octet-stream")
	} else {
		h.Set("Content-Type", contentType(c.Kind, o.Component))
	}
	h.Set("ETag", `"`+o.ETag+`"`)
	h.Set("X-Sealed", strconv.FormatBool(o.Sealed))
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Length", strconv.Itoa(len(o.Data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(o.Data)
	return nil
}

// sealedPutInput is one sealed write.
type sealedPutInput struct {
	CollectionID int64  `json:"collectionId"`
	ID           int64  `json:"id"`
	UID          string `json:"uid"`
	Component    string `json:"component"`
	Data         string `json:"data"`
	Summary      string `json:"summary"`
	Size         int64  `json:"size"`
	IfMatch      string `json:"ifMatch"`
}

type sealedPutResult struct {
	ID           int64  `json:"id"`
	CollectionID int64  `json:"collectionId"`
	Name         string `json:"name"`
	UID          string `json:"uid"`
	ETag         string `json:"etag"`
	ModSeq       int64  `json:"modseq"`
	Created      bool   `json:"created"`
}

func validUID(s string) bool {
	if s == "" || len(s) > 255 || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// putSealed checks and stores one sealed object of c.
func (m *module) putSealed(r *http.Request, c *collection, in *sealedPutInput) (*sealedPutResult, error) {
	ctx := r.Context()
	uid := strings.TrimSpace(in.UID)
	if !validUID(uid) {
		return nil, httpapi.Invalid(map[string]string{"uid": "A UID of 1 to 255 characters without control characters."})
	}
	comp := strings.ToUpper(strings.TrimSpace(in.Component))
	switch {
	case c.Kind == kindAddressBook && comp != "VCARD",
		c.Kind == kindCalendar && !containsStr(supportedComps, comp),
		c.Kind == kindCalendar && len(c.Components) > 0 && !containsStr(c.Components, comp):
		return nil, sealedErr(errComponent)
	}
	if in.Size < 1 {
		return nil, httpapi.Invalid(map[string]string{"size": "The size of the plaintext, in bytes."})
	}
	if in.Size > m.lim.maxObject {
		return nil, sealedErr(errTooLarge)
	}
	data, err := m.sealedBlob(r, c.UserID, "data", in.Data, m.lim.maxObject+sealOverhead)
	if err != nil {
		return nil, sealedErr(err)
	}
	var sum []byte
	switch {
	case c.Kind == kindAddressBook:
		if sum, err = m.sealedBlob(r, c.UserID, "summary", in.Summary, maxEncSummary); err != nil {
			return nil, sealedErr(err)
		}
	case strings.TrimSpace(in.Summary) != "":
		return nil, httpapi.Invalid(map[string]string{"summary": "Only contacts have a summary."})
	}
	ext := ".ics"
	if c.Kind == kindAddressBook {
		ext = ".vcf"
	}
	var name string
	var cond putCond
	if in.ID != 0 {
		existing, ec, err := m.objectOf(r, c.UserID, in.ID, false)
		if err != nil {
			return nil, err
		}
		if ec.ID != c.ID {
			return nil, httpapi.BadRequest("wrong_collection", "The entry is in another collection; move it first")
		}
		name = existing.Name
	} else {
		err := m.st.Reader().QueryRowContext(ctx, `SELECT name FROM dav_objects WHERE collection_id = ? AND uid = ?`, c.ID, uid).Scan(&name)
		switch {
		case err == nil:
			if in.IfMatch == "" {
				return nil, sealedErr(errUIDConflict)
			}
		case errors.Is(err, sql.ErrNoRows):
			name = strings.TrimSuffix(davcore.ObjectName(uid), ".vcf") + ext
			if _, err := m.objectByName(ctx, c.ID, name, false); err == nil {
				name = davcore.NewUID() + ext // another UID has this name
			}
		default:
			return nil, err
		}
	}
	switch {
	case name != "" && in.IfMatch != "":
		cond = putCond{IfMatch: in.IfMatch}
	case in.ID != 0:
		return nil, httpapi.BadRequest("if_match_required", "Replacing an entry needs ifMatch: its etag, or \"*\"")
	default:
		cond = putCond{IfNoneMatch: "*"}
	}
	o := &object{Name: name, UID: uid, Component: comp, Data: data, EncSummary: sum, Size: in.Size, Sealed: true, ETag: randomETag()}
	created, err := m.putObject(ctx, c, o, cond)
	if err != nil {
		return nil, sealedErr(err)
	}
	return &sealedPutResult{ID: o.ID, CollectionID: c.ID, Name: o.Name, UID: o.UID, ETag: o.ETag, ModSeq: o.ModSeq, Created: created}, nil
}

func (m *module) sealedPut(w http.ResponseWriter, r *http.Request) error {
	u, err := m.needKey(r)
	if err != nil {
		return err
	}
	var in sealedPutInput
	limit := 2*(m.lim.maxObject+sealOverhead) + 2*maxEncSummary + 64<<10 // base64 or armor of both, and the rest
	if err := decodeBody(w, r, limit, &in); err != nil {
		return err
	}
	c, err := m.collectionAnyKind(r, u.ID, in.CollectionID)
	if err != nil {
		return err
	}
	res, err := m.putSealed(r, c, &in)
	if err != nil {
		return err
	}
	status := http.StatusOK
	if res.Created {
		status = http.StatusCreated
	}
	httpapi.JSON(w, status, res)
	return nil
}

type batchDelete struct {
	ID      int64  `json:"id"`
	IfMatch string `json:"ifMatch"`
}

type batchResult struct {
	*sealedPutResult
	Error *httpapi.Error `json:"error,omitempty"`
}

type batchDeleted struct {
	ID    int64          `json:"id"`
	Error *httpapi.Error `json:"error,omitempty"`
}

// asAPIError is err as the API answers it (an internal error is not
// described).
func asAPIError(err error) *httpapi.Error {
	var e *httpapi.Error
	if errors.As(sealedErr(err), &e) {
		return e
	}
	if errors.Is(err, store.ErrNotFound) {
		return &httpapi.Error{Status: http.StatusNotFound, Code: "not_found", Message: "Not found"}
	}
	return nil
}

// sealedBatch stores and deletes many objects of one collection (an import,
// a merge). Each write stands alone: the answer says what happened to each,
// and a full storage stops the rest.
func (m *module) sealedBatch(w http.ResponseWriter, r *http.Request) error {
	u, err := m.needKey(r)
	if err != nil {
		return err
	}
	var in struct {
		CollectionID int64            `json:"collectionId"`
		Items        []sealedPutInput `json:"items"`
		Deletes      []batchDelete    `json:"deletes"`
	}
	if err := decodeBody(w, r, maxBatchBody, &in); err != nil {
		return err
	}
	if len(in.Items) > maxBatchItems || len(in.Deletes) > maxBatchItems {
		return httpapi.BadRequest("batch_too_large", "At most "+strconv.Itoa(maxBatchItems)+" writes and deletes per batch")
	}
	c, err := m.collectionAnyKind(r, u.ID, in.CollectionID)
	if err != nil {
		return err
	}
	results := make([]batchResult, 0, len(in.Items))
	full := false
	for i := range in.Items {
		if full {
			results = append(results, batchResult{Error: asAPIError(errLimit)})
			continue
		}
		in.Items[i].CollectionID = c.ID
		res, err := m.putSealed(r, c, &in.Items[i])
		if err != nil {
			e := asAPIError(err)
			if e == nil {
				return err
			}
			full = errors.Is(err, errLimit) || e.Code == "contacts_limit"
			results = append(results, batchResult{Error: e})
			continue
		}
		results = append(results, batchResult{sealedPutResult: res})
	}
	deleted := make([]batchDeleted, 0, len(in.Deletes))
	for _, d := range in.Deletes {
		o, oc, err := m.objectOf(r, u.ID, d.ID, false)
		if err == nil && oc.ID != c.ID {
			err = store.ErrNotFound
		}
		if err == nil {
			err = m.deleteObject(r.Context(), oc, o.Name, putCond{IfMatch: d.IfMatch})
		}
		if err != nil {
			e := asAPIError(err)
			if e == nil {
				return err
			}
			deleted = append(deleted, batchDeleted{ID: d.ID, Error: e})
			continue
		}
		deleted = append(deleted, batchDeleted{ID: d.ID})
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"results": results, "deleted": deleted})
	return nil
}

func (m *module) sealedDelete(w http.ResponseWriter, r *http.Request) error {
	u, err := m.needKey(r)
	if err != nil {
		return err
	}
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	o, c, err := m.objectOf(r, u.ID, id, false)
	if err != nil {
		return err
	}
	if err := m.deleteObject(r.Context(), c, o.Name, putCond{IfMatch: r.URL.Query().Get("ifMatch")}); err != nil {
		return sealedErr(err)
	}
	httpapi.NoContent(w)
	return nil
}

// sealedMove moves an object to another collection of the same kind, as it
// is (sealed data is never opened). Its name stays unless the destination
// has one like it.
func (m *module) sealedMove(w http.ResponseWriter, r *http.Request) error {
	u, err := m.needKey(r)
	if err != nil {
		return err
	}
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		CollectionID int64  `json:"collectionId"`
		IfMatch      string `json:"ifMatch"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	o, src, err := m.objectOf(r, u.ID, id, false)
	if err != nil {
		return err
	}
	if in.IfMatch != "" && in.IfMatch != "*" && in.IfMatch != o.ETag {
		return sealedErr(errPrecondition)
	}
	dst, err := m.collectionAnyKind(r, u.ID, in.CollectionID)
	if err != nil {
		return err
	}
	if dst.Kind != src.Kind || dst.Kind == kindCalendar && len(dst.Components) > 0 && !containsStr(dst.Components, o.Component) {
		return sealedErr(errComponent)
	}
	name := o.Name
	if dst.ID != src.ID {
		if _, err := m.objectByName(r.Context(), dst.ID, name, false); err == nil {
			name = davcore.NewUID() + path.Ext(name)
		}
	}
	if _, err := m.moveObject(r.Context(), src, o.Name, dst, name, false); err != nil {
		return sealedErr(err)
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"id": o.ID, "collectionId": dst.ID, "name": name, "etag": o.ETag})
	return nil
}
