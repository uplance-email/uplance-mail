package dav

// Contacts page extras on top of api.go: groups (vCard CATEGORIES), the
// contact photo, duplicates (cards sharing an email address) and merging.
//
//	GET    /api/contacts/groups              [{name, count}]
//	GET    /api/contacts?group=              contacts of one group (one page)
//	GET    /api/contacts/photo/{id}          the PHOTO as an image (embedded photos only)
//	PUT    /api/contacts/photo/{id}          {data: base64 JPEG/PNG/WebP/GIF, ≤ 256 KiB}
//	DELETE /api/contacts/photo/{id}
//	GET    /api/contacts/duplicates          [{email, ids[], names[]}]
//	POST   /api/contacts/merge               {ids: [keep, ...others]} → the merged contact

import (
	"net/http"
	"sort"
	"strings"

	"github.com/emersion/go-vcard"

	"uplancemail/internal/dav/davcore"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// ---------------------------------------------------------------- groups

type groupDTO struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// eachCardWithCategories calls fn with each of the user's cards that mention
// CATEGORIES, one at a time: nothing of a card is kept after fn returns.
func (m *module) eachCardWithCategories(r *http.Request, userID int64, fn func(o *object)) error {
	rows, err := m.st.Reader().QueryContext(r.Context(), `SELECT `+cols(true)+` FROM dav_objects
		WHERE user_id = ? AND component = 'VCARD' AND instr(upper(CAST(data AS TEXT)), 'CATEGORIES') > 0
		ORDER BY lower(full_name), id LIMIT 20000`, userID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		o, err := scanObject(rows, true)
		if err != nil {
			return err
		}
		fn(o)
	}
	return rows.Err()
}

func (m *module) apiGroups(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	counts := map[string]int{}
	names := map[string]string{}
	err := m.eachCardWithCategories(r, u.ID, func(o *object) {
		cards, err := davcore.DecodeVCards(o.Data)
		if err != nil || len(cards) == 0 {
			return
		}
		for _, c := range davcore.CategoriesOf(cards[0]) {
			k := strings.ToLower(c)
			if names[k] == "" {
				names[k] = c
			}
			counts[k]++
		}
	})
	if err != nil {
		return err
	}
	out := make([]groupDTO, 0, len(counts))
	for k, n := range counts {
		out = append(out, groupDTO{Name: names[k], Count: n})
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": out})
	return nil
}

// listGroup answers GET /api/contacts?group= in one page.
func (m *module) listGroup(w http.ResponseWriter, r *http.Request, group string) error {
	u := httpapi.UserFrom(r.Context())
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	book := r.URL.Query().Get("bookId")
	out := []contactDTO{}
	err := m.eachCardWithCategories(r, u.ID, func(o *object) {
		if book != "" && book != itoa64(o.CollectionID) {
			return
		}
		d, err := m.storedDTO(r.Context(), o)
		if err != nil {
			return
		}
		in := false
		for _, c := range d.Categories {
			if strings.EqualFold(c, group) {
				in = true
			}
		}
		if !in {
			return
		}
		if q != "" {
			info, err := davcore.CardInfoOf(o.Name, mustCard(o.Data))
			if err != nil || !strings.Contains(info.Search, q) {
				return
			}
		}
		out = append(out, d)
	})
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": out, "nextCursor": nil})
	return nil
}

func mustCard(data []byte) vcard.Card {
	cards, _ := davcore.DecodeVCards(data)
	if len(cards) == 0 {
		return vcard.Card{}
	}
	return cards[0]
}

// ---------------------------------------------------------------- photo

func (m *module) apiPhoto(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	o, _, err := m.contactByID(r.Context(), httpapi.UserFrom(r.Context()).ID, id)
	if err != nil {
		return err
	}
	data, err := m.open(r.Context(), o)
	if err != nil {
		return apiErr(err)
	}
	img, ct := davcore.PhotoOf(mustCard(data))
	if ct == "" {
		return store.ErrNotFound
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "private, max-age=3600")
	w.Header().Set("Content-Disposition", "inline")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(img)
	return nil
}

func (m *module) editCard(w http.ResponseWriter, r *http.Request, edit func(vcard.Card) error) error {
	u := httpapi.UserFrom(r.Context())
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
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
	if err := edit(c); err != nil {
		return err
	}
	c.SetRevision(m.now())
	saved, _, err := m.saveCard(r, book, o.Name, c, putCond{IfMatch: o.ETag})
	if err != nil {
		return apiErr(err)
	}
	saved.Data, _ = davcore.EncodeCard(c)
	d, err := m.toDTO(saved)
	if err != nil {
		return apiErr(err)
	}
	httpapi.JSON(w, http.StatusOK, d)
	return nil
}

func (m *module) apiSetPhoto(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Data string `json:"data"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	img, ct, err := davcore.CheckPhoto(in.Data)
	if err != nil {
		return invalid(err)
	}
	return m.editCard(w, r, func(c vcard.Card) error { davcore.SetPhoto(c, img, ct); return nil })
}

func (m *module) apiDeletePhoto(w http.ResponseWriter, r *http.Request) error {
	return m.editCard(w, r, func(c vcard.Card) error { davcore.SetPhoto(c, nil, ""); return nil })
}

// ---------------------------------------------------------------- duplicates

type duplicateDTO struct {
	Email string   `json:"email"`
	IDs   []int64  `json:"ids"`
	Names []string `json:"names"`
}

func (m *module) apiDuplicates(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	rows, err := m.st.Reader().QueryContext(r.Context(), `SELECT e.email, o.id, o.full_name FROM dav_emails e
		JOIN dav_objects o ON o.id = e.object_id
		WHERE e.user_id = ? AND e.email IN (SELECT email FROM dav_emails WHERE user_id = ? GROUP BY email HAVING COUNT(DISTINCT object_id) > 1)
		ORDER BY e.email, o.id LIMIT 5000`, u.ID, u.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []duplicateDTO{}
	seen := map[string]bool{} // id sets already listed
	var cur *duplicateDTO
	flush := func() {
		if cur == nil || len(cur.IDs) < 2 {
			return
		}
		key := ""
		for _, id := range cur.IDs {
			key += itoa64(id) + ","
		}
		if !seen[key] {
			seen[key] = true
			out = append(out, *cur)
		}
	}
	for rows.Next() {
		var email, name string
		var id int64
		if err := rows.Scan(&email, &id, &name); err != nil {
			return err
		}
		if cur == nil || cur.Email != email {
			flush()
			cur = &duplicateDTO{Email: email}
		}
		if n := len(cur.IDs); n > 0 && cur.IDs[n-1] == id {
			continue
		}
		cur.IDs = append(cur.IDs, id)
		cur.Names = append(cur.Names, name)
	}
	flush()
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": out})
	return nil
}

func (m *module) apiMerge(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	var in struct {
		IDs []int64 `json:"ids"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if len(in.IDs) < 2 || len(in.IDs) > 20 {
		return httpapi.BadRequest("invalid_ids", "Choose 2 to 20 contacts to merge")
	}
	type card struct {
		o    *object
		book *collection
		c    vcard.Card
	}
	var cs []card
	seen := map[int64]bool{}
	for _, id := range in.IDs {
		if seen[id] {
			continue
		}
		seen[id] = true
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
		cs = append(cs, card{o, book, cards[0]})
	}
	if len(cs) < 2 {
		return httpapi.BadRequest("invalid_ids", "Choose 2 to 20 contacts to merge")
	}
	keep := cs[0]
	others := make([]vcard.Card, 0, len(cs)-1)
	for _, other := range cs[1:] {
		others = append(others, other.c)
	}
	if err := davcore.Merge(keep.c, others, m.now()); err != nil {
		return invalid(err)
	}
	saved, _, err := m.saveCard(r, keep.book, keep.o.Name, keep.c, putCond{IfMatch: keep.o.ETag})
	if err != nil {
		return apiErr(err)
	}
	for _, other := range cs[1:] {
		if err := m.deleteObject(r.Context(), other.book, other.o.Name, putCond{IfMatch: other.o.ETag}); err != nil {
			return apiErr(err)
		}
	}
	saved.Data, _ = davcore.EncodeCard(keep.c)
	d, err := m.toDTO(saved)
	if err != nil {
		return apiErr(err)
	}
	httpapi.JSON(w, http.StatusOK, d)
	return nil
}
