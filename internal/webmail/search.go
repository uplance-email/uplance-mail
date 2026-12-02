package webmail

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"uplancemail/internal/httpapi"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
)

// ftsTerms turns user text into FTS5 prefix phrases, optionally limited to
// one column: `subject : "word"*`. Quotes inside a term are doubled, so the
// result is always a valid, injection-free expression.
func ftsTerms(column, text string) []string {
	var out []string
	for _, term := range strings.Fields(text) {
		term = strings.ReplaceAll(term, `"`, `""`)
		p := `"` + term + `"*`
		if column != "" {
			p = column + " : " + p
		}
		out = append(out, p)
	}
	return out
}

func likePattern(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + r.Replace(s) + "%"
}

// GET /api/search?q=&from=&to=&subject=&mailbox=&attachment=1&unread=1&flagged=1&cursor=&limit=
//
// Free text and the from/to/subject fields go through the full-text index
// (prefix match on every word); the rest are plain filters. Without a
// mailbox, Trash and Junk are left out. Newest first, store.Cursor paging.
//
// Sealed messages only have sender and recipients in the index: free text
// and subject terms are matched in the session (store.SealedSearch, body
// terms within its budget), and the two result lists are merged.
func (h *handlers) search(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	user := httpapi.UserFrom(ctx)
	q := r.URL.Query()
	limit, cursor, err := httpapi.PageParams(r, 50, 200)
	if err != nil {
		return err
	}
	var match, addrMatch []string
	match = append(match, ftsTerms("", q.Get("q"))...)
	addrMatch = append(addrMatch, ftsTerms("sender", q.Get("from"))...)
	addrMatch = append(addrMatch, ftsTerms("recipients", q.Get("to"))...)
	match = append(match, addrMatch...)
	match = append(match, ftsTerms("subject", q.Get("subject"))...)
	// Only sender/recipient terms: the index answers for sealed mail too.
	textual := len(match) > len(addrMatch)

	var where []string
	var args []any
	where = append(where, `m.user_id = ?`)
	args = append(args, user.ID)
	if v := q.Get("mailbox"); v != "" {
		mb, err := h.resolveMailbox(r, user.ID, v)
		if err != nil {
			return err
		}
		where = append(where, `m.mailbox_id = ?`)
		args = append(args, mb.ID)
	} else {
		where = append(where, `m.mailbox_id NOT IN (SELECT id FROM mailboxes WHERE user_id = ? AND special_use IN ('junk', 'trash'))`)
		args = append(args, user.ID)
	}
	if q.Get("attachment") == "1" {
		where = append(where, `m.has_attachments = 1`)
	}
	if q.Get("unread") == "1" {
		where = append(where, `(m.flags & `+strconv.Itoa(int(store.FlagSeen))+`) = 0`)
	}
	if q.Get("flagged") == "1" {
		where = append(where, `(m.flags & `+strconv.Itoa(int(store.FlagFlagged))+`) <> 0`)
	}
	if cursor != "" {
		c, err := store.ParseCursor(cursor)
		if err != nil {
			return httpapi.ErrInvalidCursor
		}
		where = append(where, `(m.internal_date, m.id) < (?, ?)`)
		args = append(args, c.Date, c.ID)
	}
	if len(match) == 0 && len(where) <= 2 && cursor == "" && q.Get("mailbox") == "" {
		// Nothing to search for.
		httpapi.JSON(w, http.StatusOK, httpapi.Page[MessageDTO]{Items: []MessageDTO{}})
		return nil
	}
	sealedFilter := ""
	if textual {
		sealedFilter = `b.sealed = 0`
	}
	msgs, err := h.searchIDs(ctx, user.ID, match, sealedFilter, where, args, limit+1)
	if err != nil {
		return err
	}
	if textual {
		sealed, err := h.searchSealed(ctx, user.ID, addrMatch, where, args, q, limit+1)
		if err != nil {
			return err
		}
		msgs = store.MergeNewest(msgs, sealed, limit+1)
	}
	marks, err := h.aliasMarks(ctx, user.ID, msgs...)
	if err != nil {
		return err
	}
	toDTO := func(m *store.Message) MessageDTO {
		d := NewMessageDTO(m)
		d.markAlias(marks)
		return d
	}
	httpapi.JSON(w, http.StatusOK, httpapi.NewPage(msgs, limit, toDTO,
		func(m *store.Message) string { return store.CursorOf(m).String() }))
	return nil
}

// searchIDs runs one search query (FTS terms, an extra condition, the
// filters) and loads its messages, newest first.
func (h *handlers) searchIDs(ctx context.Context, userID int64, match []string, extra string, where []string, args []any, limit int) ([]*store.Message, error) {
	sql := `SELECT m.id FROM messages m JOIN blobs b ON b.id = m.blob_id`
	var w []string
	var a []any
	if len(match) > 0 {
		sql += ` JOIN message_fts ON message_fts.rowid = m.blob_id`
		w = append(w, `message_fts MATCH ?`)
		a = append(a, strings.Join(match, " "))
	}
	if extra != "" {
		w = append(w, extra)
	}
	w = append(w, where...)
	a = append(a, args...)
	sql += ` WHERE ` + strings.Join(w, " AND ") + ` ORDER BY m.internal_date DESC, m.id DESC LIMIT ?`
	rows, err := h.st.Reader().QueryContext(ctx, sql, append(a, limit)...)
	if err != nil {
		if strings.Contains(err.Error(), "fts5") {
			return nil, httpapi.BadRequest("invalid_query", "This search cannot be run")
		}
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	msgs := make([]*store.Message, 0, len(ids))
	for _, id := range ids {
		if m, err := h.st.MessageByID(ctx, userID, id); err == nil {
			msgs = append(msgs, m)
		}
	}
	return msgs, nil
}

// searchSealed finds up to limit sealed messages for a search with free text
// or subject terms: sender/recipient terms through the index, the rest in
// the session, newest first, looking at most store.SealedSearchScan
// messages. Without the keyring only sender and recipient words can match.
func (h *handlers) searchSealed(ctx context.Context, userID int64, addrMatch, where []string, args []any, q url.Values, limit int) ([]*store.Message, error) {
	const page = 200
	ss := h.st.NewSealedSearch(ctx)
	var out []*store.Message
	w, a := where, args
	for scanned := 0; scanned < store.SealedSearchScan && len(out) < limit; {
		msgs, err := h.searchIDs(ctx, userID, addrMatch, `b.sealed = 1`, w, a, page)
		if err != nil {
			return nil, err
		}
		for _, m := range msgs {
			if ss.Match(m, q.Get("q"), store.SearchAll) && ss.Match(m, q.Get("subject"), store.SearchSubject) {
				if out = append(out, m); len(out) == limit {
					break
				}
			}
		}
		if len(msgs) < page {
			break
		}
		scanned += len(msgs)
		last := msgs[len(msgs)-1]
		w = append(append([]string{}, where...), `(m.internal_date, m.id) < (?, ?)`)
		a = append(append([]any{}, args...), last.InternalDate.UnixMilli(), last.ID)
	}
	return out, nil
}

// GET /api/search/contacts?q=&limit= — addresses the user wrote to or got mail
// from, plus the user's CardDAV contacts (dav_emails), best matches first
// (recipient autocomplete).
func (h *handlers) contacts(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	user := httpapi.UserFrom(ctx)
	text := strings.TrimSpace(r.URL.Query().Get("q"))
	limit := 8
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 && v <= 50 {
		limit = v
	}
	out := []mailmsg.Address{}
	if text == "" {
		httpapi.JSON(w, http.StatusOK, map[string]any{"items": out})
		return nil
	}
	pat := likePattern(text)
	rows, err := h.st.Reader().QueryContext(ctx, `
		SELECT email, MAX(name), SUM(score) AS s, MAX(last) AS l FROM (
			SELECT lower(email) AS email, name, uses * 3 AS score, last_used AS last FROM webmail_contacts
				WHERE user_id = ? AND (email LIKE ? ESCAPE '\' OR name LIKE ? ESCAPE '\')
			UNION ALL
			SELECT lower(from_addr), from_name, COUNT(*), MAX(internal_date) FROM messages
				WHERE user_id = ? AND from_addr <> '' AND (from_addr LIKE ? ESCAPE '\' OR from_name LIKE ? ESCAPE '\')
					AND mailbox_id NOT IN (SELECT id FROM mailboxes WHERE user_id = ? AND special_use = 'junk')
				GROUP BY lower(from_addr)
			UNION ALL
			SELECT email, name, 10, updated_at FROM dav_emails
				WHERE user_id = ? AND (email LIKE ? ESCAPE '\' OR name LIKE ? ESCAPE '\')
		) WHERE email <> lower(?) GROUP BY email ORDER BY s DESC, l DESC LIMIT ?`,
		user.ID, pat, pat, user.ID, pat, pat, user.ID, user.ID, pat, pat, user.Email, limit)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var a mailmsg.Address
		var score, last int64
		if err := rows.Scan(&a.Email, &a.Name, &score, &last); err != nil {
			return err
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": out})
	return nil
}

// rememberContacts records the recipients of a sent message (inside tx).
func rememberContacts(ctx context.Context, tx *store.Tx, userID int64, addrs []mailmsg.Address) error {
	for _, a := range addrs {
		_, err := tx.ExecContext(ctx, `INSERT INTO webmail_contacts (user_id, email, name, uses, last_used) VALUES (?, ?, ?, 1, ?)
			ON CONFLICT (user_id, email) DO UPDATE SET uses = uses + 1, last_used = excluded.last_used,
				name = CASE WHEN excluded.name <> '' THEN excluded.name ELSE name END`,
			userID, strings.ToLower(a.Email), a.Name, tx.Now())
		if err != nil {
			return err
		}
	}
	return nil
}
