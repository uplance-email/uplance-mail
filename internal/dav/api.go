package dav

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-vcard"

	"uplancemail/internal/app"
	"uplancemail/internal/dav/davcore"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// ---------------------------------------------------------------- DTOs

// The contact fields and their parsing live in davcore, which the browser
// runs too.
type (
	typedValue    = davcore.TypedValue
	addressDTO    = davcore.Address
	contactFields = davcore.Fields
)

type contactDTO struct {
	ID       int64  `json:"id"`
	BookID   int64  `json:"bookId"`
	UID      string `json:"uid"`
	HasPhoto bool   `json:"hasPhoto"`
	contactFields
	UpdatedAt time.Time `json:"updatedAt"`
}

type contactInput struct {
	BookID int64 `json:"bookId"`
	contactFields
}

type bookDTO struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	Description string `json:"description"`
	Count       int64  `json:"count"`
	URL         string `json:"url"`
}

func itoa64(n int64) string { return strconv.FormatInt(n, 10) }

// invalid turns davcore's field errors into a 422 answer.
func invalid(err error) error {
	var fe davcore.FieldErrors
	if errors.As(err, &fe) {
		return httpapi.Invalid(map[string]string(fe))
	}
	return err
}

// storedDTO describes a contact as stored, opening it when it is sealed.
func (m *module) storedDTO(ctx context.Context, o *object) (contactDTO, error) {
	o, err := m.opened(ctx, o)
	if err != nil {
		return contactDTO{}, err
	}
	return m.toDTO(o)
}

// toDTO describes a contact from its plaintext.
func (m *module) toDTO(o *object) (contactDTO, error) {
	cards, err := davcore.DecodeVCards(o.Data)
	if err != nil || len(cards) == 0 {
		return contactDTO{}, fmt.Errorf("%w: stored vCard %d", errInvalidData, o.ID)
	}
	return contactDTO{ID: o.ID, BookID: o.CollectionID, UID: o.UID, HasPhoto: cards[0].Get(vcard.FieldPhoto) != nil,
		contactFields: davcore.FieldsOf(cards[0]), UpdatedAt: o.UpdatedAt}, nil
}

// apiErr turns DAV storage errors into API errors.
func apiErr(err error) error {
	switch {
	case errors.Is(err, errLimit):
		return &httpapi.Error{Status: http.StatusInsufficientStorage, Code: "contacts_limit", Message: "Your contacts and calendars storage is full"}
	case errors.Is(err, errTooLarge):
		return &httpapi.Error{Status: http.StatusRequestEntityTooLarge, Code: "too_large", Message: "This contact is too large"}
	case errors.Is(err, errUIDConflict):
		return httpapi.Conflict("uid_conflict", "A contact with this UID already exists in the address book")
	case errors.Is(err, errPrecondition):
		return httpapi.Conflict("changed", "The contact was changed elsewhere; reload and try again")
	case errors.Is(err, errInvalidData):
		return httpapi.BadRequest("invalid_vcard", "The contact data is not a valid vCard")
	case errors.Is(err, errMustSeal), errors.Is(err, errLocked):
		return httpapi.Conflict("sealed", "This contact is encrypted with a key this session has not unlocked")
	}
	return err
}

func (m *module) bookFor(r *http.Request, userID, id int64) (*collection, error) {
	if id == 0 {
		books, err := m.listCollections(r.Context(), userID, kindAddressBook)
		if err != nil {
			return nil, err
		}
		return books[0], nil
	}
	return m.collectionByID(r.Context(), userID, kindAddressBook, id)
}

// ---------------------------------------------------------------- contacts

type listCursor struct {
	Name string `json:"n"`
	ID   int64  `json:"i"`
}

func likeEscape(s string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(strings.ToLower(s)) + "%"
}

func (m *module) apiList(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	if g := strings.TrimSpace(r.URL.Query().Get("group")); g != "" {
		return m.listGroup(w, r, g)
	}
	limit, cursor, err := httpapi.PageParams(r, 200, 1000)
	if err != nil {
		return err
	}
	if err := m.ensureDefaults(r.Context(), u.ID, kindAddressBook); err != nil {
		return err
	}
	where := []string{"user_id = ?", "component = 'VCARD'"}
	args := []any{u.ID}
	if b := r.URL.Query().Get("bookId"); b != "" {
		id, err := strconv.ParseInt(b, 10, 64)
		if err != nil {
			return httpapi.BadRequest("invalid_book", "bookId must be a number")
		}
		where, args = append(where, "collection_id = ?"), append(args, id)
	}
	if qs := strings.TrimSpace(r.URL.Query().Get("q")); qs != "" {
		where, args = append(where, `search LIKE ? ESCAPE '\'`), append(args, likeEscape(qs))
	}
	if cursor != "" {
		var c listCursor
		raw, err := base64.RawURLEncoding.DecodeString(cursor)
		if err != nil || json.Unmarshal(raw, &c) != nil {
			return httpapi.BadRequest("invalid_cursor", "Invalid cursor")
		}
		where = append(where, "(lower(full_name) > ? OR (lower(full_name) = ? AND id > ?))")
		args = append(args, c.Name, c.Name, c.ID)
	}
	args = append(args, limit+1)
	rows, err := m.st.Reader().QueryContext(r.Context(), `SELECT `+cols(true)+` FROM dav_objects WHERE `+strings.Join(where, " AND ")+
		` ORDER BY lower(full_name), id LIMIT ?`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	// Each card becomes its DTO as it is read: the page keeps no card data.
	var objs []*object
	dtos := map[int64]contactDTO{}
	for rows.Next() {
		o, err := scanObject(rows, true)
		if err != nil {
			return err
		}
		d, err := m.storedDTO(r.Context(), o)
		if err != nil {
			d = contactDTO{ID: o.ID, BookID: o.CollectionID, UID: o.UID, contactFields: contactFields{FullName: o.FullName,
				Emails: []typedValue{}, Phones: []typedValue{}, Addresses: []addressDTO{}, URLs: []string{}, Categories: []string{}}, UpdatedAt: o.UpdatedAt}
		}
		dtos[o.ID], o.Data = d, nil
		objs = append(objs, o)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	page := httpapi.NewPage(objs, limit, func(o *object) contactDTO { return dtos[o.ID] }, func(o *object) string {
		b, _ := json.Marshal(listCursor{Name: strings.ToLower(o.FullName), ID: o.ID})
		return base64.RawURLEncoding.EncodeToString(b)
	})
	httpapi.JSON(w, http.StatusOK, page)
	return nil
}

func (m *module) apiGet(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	o, _, err := m.contactByID(r.Context(), httpapi.UserFrom(r.Context()).ID, id)
	if err != nil {
		return err
	}
	d, err := m.storedDTO(r.Context(), o)
	if err != nil {
		return apiErr(err)
	}
	httpapi.JSON(w, http.StatusOK, d)
	return nil
}

func (m *module) saveCard(r *http.Request, book *collection, name string, c vcard.Card, cond putCond) (*object, bool, error) {
	data, err := davcore.EncodeCard(c)
	if err != nil {
		return nil, false, err
	}
	o, err := cardObject(name, c, data)
	if err != nil {
		return nil, false, err
	}
	created, err := m.storePlain(r.Context(), book, o, cond)
	return o, created, err
}

func (m *module) apiCreate(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	var in contactInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := invalid(in.Validate()); err != nil {
		return err
	}
	book, err := m.bookFor(r, u.ID, in.BookID)
	if err != nil {
		return err
	}
	uid := davcore.NewUID()
	c := davcore.NewCard(uid)
	davcore.ApplyFields(c, in.contactFields, m.now())
	o, _, err := m.saveCard(r, book, uid+".vcf", c, putCond{IfNoneMatch: "*"})
	if err != nil {
		return apiErr(err)
	}
	o.Data, _ = davcore.EncodeCard(c)
	d, err := m.toDTO(o)
	if err != nil {
		return apiErr(err)
	}
	httpapi.JSON(w, http.StatusCreated, d)
	return nil
}

func (m *module) apiUpdate(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var in contactInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := invalid(in.Validate()); err != nil {
		return err
	}
	o, book, err := m.contactByID(r.Context(), u.ID, id)
	if err != nil {
		return err
	}
	data, err := m.open(r.Context(), o)
	if err != nil {
		return apiErr(err)
	}
	cards, err := davcore.DecodeVCards(data)
	if err != nil || len(cards) != 1 {
		return apiErr(errInvalidData)
	}
	c := cards[0]
	davcore.ApplyFields(c, in.contactFields, m.now())
	saved, _, err := m.saveCard(r, book, o.Name, c, putCond{IfMatch: o.ETag})
	if err != nil {
		return apiErr(err)
	}
	if in.BookID != 0 && in.BookID != book.ID {
		dst, err := m.collectionByID(r.Context(), u.ID, kindAddressBook, in.BookID)
		if err != nil {
			return err
		}
		if _, err := m.moveObject(r.Context(), book, o.Name, dst, o.Name, false); err != nil {
			return apiErr(err)
		}
		saved.CollectionID = dst.ID
	}
	saved.Data, _ = davcore.EncodeCard(c)
	d, err := m.toDTO(saved)
	if err != nil {
		return apiErr(err)
	}
	httpapi.JSON(w, http.StatusOK, d)
	return nil
}

func (m *module) apiDelete(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	o, book, err := m.contactByID(r.Context(), u.ID, id)
	if err != nil {
		return err
	}
	if err := m.deleteObject(r.Context(), book, o.Name, putCond{}); err != nil {
		return apiErr(err)
	}
	httpapi.NoContent(w)
	return nil
}

// ---------------------------------------------------------------- books

func (m *module) davURL(r *http.Request, path string) string {
	base := strings.TrimRight(m.a.Cfg.PublicURL, "/")
	if base == "" {
		base = "https://" + r.Host
	}
	return base + path
}

func (m *module) apiBooks(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	books, err := m.listCollections(r.Context(), u.ID, kindAddressBook)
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
	out := make([]bookDTO, 0, len(books))
	for _, b := range books {
		out = append(out, bookDTO{ID: b.ID, Name: b.Name, DisplayName: b.DisplayName, Description: b.Description,
			Count: counts[b.ID], URL: m.davURL(r, collHref(b))})
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": out})
	return nil
}

type bookInput struct {
	DisplayName string `json:"displayName"`
}

func (in *bookInput) validate() error {
	in.DisplayName = davcore.Clean(in.DisplayName, 200)
	if in.DisplayName == "" {
		return httpapi.Invalid(map[string]string{"displayName": "Enter a name."})
	}
	return nil
}

func (m *module) apiCreateBook(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	var in bookInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := in.validate(); err != nil {
		return err
	}
	c := &collection{UserID: u.ID, Kind: kindAddressBook, Name: davcore.NewUID(), DisplayName: in.DisplayName}
	if err := m.createCollection(r.Context(), c); err != nil {
		if errors.Is(err, errLimit) {
			return httpapi.Conflict("book_limit", "You have reached the maximum number of address books")
		}
		return err
	}
	httpapi.JSON(w, http.StatusCreated, bookDTO{ID: c.ID, Name: c.Name, DisplayName: c.DisplayName, URL: m.davURL(r, collHref(c))})
	return nil
}

func (m *module) apiRenameBook(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var in bookInput
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := in.validate(); err != nil {
		return err
	}
	c, err := m.collectionByID(r.Context(), u.ID, kindAddressBook, id)
	if err != nil {
		return err
	}
	c.DisplayName = in.DisplayName
	if err := m.saveCollectionProps(r.Context(), c); err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}

func (m *module) apiDeleteBook(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	c, err := m.collectionByID(r.Context(), u.ID, kindAddressBook, id)
	if err != nil {
		return err
	}
	if err := m.deleteCollection(r.Context(), c); err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}

// ---------------------------------------------------------------- import / export

const maxImportBytes = 20 << 20

func (m *module) apiImport(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	release, err := takeImportSlot(w, r, maxImportBytes)
	if err != nil {
		return err
	}
	defer release()
	var in struct {
		BookID int64  `json:"bookId"`
		Data   string `json:"data"`
	}
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		return httpapi.BadRequest("invalid_content_type", "Expected application/json")
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxImportBytes)).Decode(&in); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return err
		}
		return httpapi.BadRequest("invalid_json", "Invalid JSON body")
	}
	book, err := m.bookFor(r, u.ID, in.BookID)
	if err != nil {
		return err
	}
	cards, err := davcore.DecodeVCards([]byte(in.Data))
	if err != nil && len(cards) == 0 {
		return apiErr(errInvalidData)
	}
	var created, updated, skipped int
	for _, c := range cards {
		uid, err := davcore.PrepareImport(c)
		if err != nil {
			skipped++
			continue
		}
		dst, name, err := m.importTarget(r, u.ID, book, uid, c)
		if err != nil {
			return err
		}
		_, isNew, err := m.saveCard(r, dst, name, c, putCond{})
		switch {
		case errors.Is(err, errLimit):
			return apiErr(err)
		case err != nil:
			skipped++
		case isNew:
			created++
		default:
			updated++
		}
	}
	httpapi.JSON(w, http.StatusOK, map[string]int{"created": created, "updated": updated, "skipped": skipped})
	return nil
}

// importTarget finds the contact an imported card c stands for, so that
// importing an export again updates instead of duplicating: first by UID in
// the target book, then by UID in the user's other books (an export of all
// books holds those too; the card is updated where it is), then by email
// address in the target book (the card then takes over that contact's UID).
// Else it is a new contact in book.
func (m *module) importTarget(r *http.Request, userID int64, book *collection, uid string, c vcard.Card) (*collection, string, error) {
	ctx := r.Context()
	db := m.st.Reader()
	var name string
	var collID int64
	err := db.QueryRowContext(ctx, `SELECT name, collection_id FROM dav_objects WHERE user_id = ? AND uid = ? AND component = 'VCARD'
		ORDER BY collection_id = ? DESC, id LIMIT 1`, userID, uid, book.ID).Scan(&name, &collID)
	switch {
	case err == nil && collID == book.ID:
		return book, name, nil
	case err == nil:
		if other, err := m.collectionByID(ctx, userID, kindAddressBook, collID); err == nil {
			return other, name, nil
		}
	case !errors.Is(err, sql.ErrNoRows):
		return nil, "", err
	}
	for _, f := range c[vcard.FieldEmail] {
		e := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(f.Value), "mailto:")))
		if !strings.Contains(e, "@") {
			continue
		}
		var oldUID string
		err := db.QueryRowContext(ctx, `SELECT o.name, o.uid FROM dav_emails e JOIN dav_objects o ON o.id = e.object_id
			WHERE e.user_id = ? AND e.email = ? AND o.collection_id = ? ORDER BY o.id LIMIT 1`, userID, e, book.ID).Scan(&name, &oldUID)
		if err == nil {
			c.SetValue(vcard.FieldUID, oldUID)
			return book, name, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, "", err
		}
	}
	return book, davcore.ObjectName(uid), nil
}

func (m *module) apiExport(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	var books []*collection
	if b := r.URL.Query().Get("bookId"); b != "" {
		id, err := strconv.ParseInt(b, 10, 64)
		if err != nil {
			return httpapi.BadRequest("invalid_book", "bookId must be a number")
		}
		c, err := m.collectionByID(r.Context(), u.ID, kindAddressBook, id)
		if err != nil {
			return err
		}
		books = []*collection{c}
	} else {
		var err error
		if books, err = m.listCollections(r.Context(), u.ID, kindAddressBook); err != nil {
			return err
		}
	}
	// The cards are read and written one at a time: an address book can
	// hold as much as the user's DAV storage allows.
	var lists [][]*object
	for _, b := range books {
		objs, err := m.listObjects(r.Context(), b.ID, false)
		if err != nil {
			return err
		}
		lists = append(lists, objs)
	}
	name := "contacts.vcf"
	// A sealed book this session cannot open has no name here.
	if len(books) == 1 && strings.TrimSpace(books[0].DisplayName) != "" {
		name = url.PathEscape(strings.ToLower(strings.ReplaceAll(books[0].DisplayName, " ", "-"))) + ".vcf"
	}
	w.Header().Set("Content-Type", "text/vcard; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+strings.ReplaceAll(name, `"`, "")+`"`)
	w.Header().Set("Cache-Control", "no-store")
	for i, objs := range lists {
		for _, o := range objs {
			full, err := m.objectByName(r.Context(), books[i].ID, o.Name, true)
			if errors.Is(err, store.ErrNotFound) {
				continue // deleted meanwhile
			}
			if err != nil {
				panic(http.ErrAbortHandler) // part of the file is out: cut the connection, do not end it as if complete
			}
			data, err := m.open(r.Context(), full)
			if err != nil {
				continue // sealed to a key this session has not unlocked
			}
			if _, err := w.Write(davcore.JoinVCards([][]byte{data})); err != nil {
				return nil
			}
		}
	}
	return nil
}

// DAVInfo is what "Connect your apps" shows for contacts and calendars.
type DAVInfo struct {
	Server       string `json:"server"`       // base URL clients can discover from
	PrincipalURL string `json:"principalUrl"` // explicit principal
	CardDAVURL   string `json:"carddavUrl"`   // address book home
	CalDAVURL    string `json:"caldavUrl"`    // calendar home
	Username     string `json:"username"`
	MaxBytes     int64  `json:"maxBytes"`
	UsedBytes    int64  `json:"usedBytes"`
}

// Info returns the DAV endpoints for a user. base is the public URL of the
// web app ("https://host"). It is nil when the dav module is not running.
func Info(ctx context.Context, a *app.App, base string, u *store.User) *DAVInfo {
	v, ok := modules.Load(a)
	if !ok {
		return nil
	}
	mod := v.(*module)
	base = strings.TrimRight(base, "/")
	info := &DAVInfo{Server: base + Prefix + "/", PrincipalURL: base + PrincipalPath(u.ID), CardDAVURL: base + AddressBookHomePath(u.ID),
		CalDAVURL: base + CalendarHomePath(u.ID), Username: u.Email, MaxBytes: mod.lim.maxUserBytes}
	_, info.UsedBytes, _ = mod.usage(ctx, u.ID)
	return info
}

func (m *module) apiDAVInfo(w http.ResponseWriter, r *http.Request) error {
	httpapi.JSON(w, http.StatusOK, Info(r.Context(), m.a, m.davURL(r, ""), httpapi.UserFrom(r.Context())))
	return nil
}
