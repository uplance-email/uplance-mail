package webmail

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"uplancemail/internal/aliases"
	"uplancemail/internal/crypt"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
)

// Inline (cid:) images are embedded into the HTML as data: URIs: the
// sandboxed iframe that shows the message has no origin of its own and
// would not send our session cookie with an image request.
const (
	maxInlineImage = 5 << 20
	maxInlineTotal = 15 << 20
)

// userMessage resolves a path id to a message of the signed-in user.
func (h *handlers) userMessage(r *http.Request) (*store.Message, error) {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return nil, err
	}
	return h.st.MessageByID(r.Context(), httpapi.UserFrom(r.Context()).ID, id)
}

// GET /api/messages/{id} — remote images always held back as placeholders,
// their URLs in remoteUrls: the app page loads them through the image proxy
// when the reader allows it (docs/E2EE.md, stage D). An old ?images=1 is
// ignored.
func (h *handlers) getMessage(w http.ResponseWriter, r *http.Request) error {
	m, err := h.userMessage(r)
	if err != nil {
		return err
	}
	d, err := h.messageDetail(r.Context(), m)
	if err != nil {
		return err
	}
	marks, err := h.aliasMarks(r.Context(), m.UserID, m)
	if err != nil {
		return err
	}
	d.markAlias(marks)
	if d.FromAliasState, err = aliases.FromState(r.Context(), h.st, httpapi.UserFrom(r.Context()), m); err != nil {
		return err
	}
	if m.Flags.Has(store.FlagDraft) {
		err := h.st.Reader().QueryRowContext(r.Context(), `SELECT reply_to_id, forward_of_id FROM webmail_draft_refs
			WHERE draft_id = ? AND user_id = ?`, m.ID, m.UserID).Scan(&d.ReplyToID, &d.ForwardOfID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	httpapi.JSON(w, http.StatusOK, d)
	return nil
}

func (h *handlers) messageDetail(ctx context.Context, m *store.Message) (*MessageDetailDTO, error) {
	if m.Sealed {
		if _, ok := crypt.KeyringFrom(ctx, m.UserID); !ok {
			// Stage B: the browser decrypts; answer the envelope only.
			return sealedDetail(m), nil
		}
	}
	// Opened once: a sealed message is decrypted per open, and inline
	// images re-read it below.
	f, err := h.st.OpenMessage(ctx, m)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	body, err := mailmsg.ParseBody(bufio.NewReaderSize(f, 64<<10))
	if err != nil && body == nil {
		return nil, errors.New("parse message: " + err.Error())
	}
	env := m.Envelope()
	d := &MessageDetailDTO{
		MessageDTO: NewMessageDTO(m),
		Cc:         nonNil(env.Cc), Bcc: nonNil(env.Bcc), ReplyTo: nonNil(env.ReplyTo),
		MessageID: m.MessageID, InReplyTo: m.InReplyTo, References: env.References,
		Text: body.Text, Truncated: body.Truncated,
	}
	if d.References == nil {
		d.References = []string{}
	}
	used := map[string]bool{} // part ids shown inline in the HTML
	if body.HTML != "" {
		byCID := map[string]mailmsg.Part{}
		for _, p := range body.Attachments {
			if p.ContentID != "" && strings.HasPrefix(p.ContentType, "image/") {
				byCID[strings.ToLower(p.ContentID)] = p
			}
		}
		total := 0
		res := sanitizeHTML(body.HTML, func(cid string) ([]byte, string, bool) {
			p, ok := byCID[strings.ToLower(cid)]
			if !ok || p.Size > maxInlineImage || total+int(p.Size) > maxInlineTotal || !safeImageType(p.ContentType) {
				return nil, "", false
			}
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return nil, "", false
			}
			data, err := readPart(f, p.ID, maxInlineImage)
			if err != nil {
				return nil, "", false
			}
			total += len(data)
			used[p.ID] = true
			return data, p.ContentType, true
		})
		d.HTML, d.RemoteImages, d.RemoteURLs, d.HTMLSanitized = res.HTML, res.BlockedImages, res.RemoteURLs, true
	}
	d.Attachments = []mailmsg.Part{}
	for _, p := range body.Attachments {
		if !used[p.ID] {
			d.Attachments = append(d.Attachments, p)
		}
	}
	return d, nil
}

// sealedDetail is the detail of a sealed message for a session without a
// server-side keyring: what the server knows, plus Sealed and EncMeta.
func sealedDetail(m *store.Message) *MessageDetailDTO {
	m.Locked = true
	env := m.Envelope()
	d := &MessageDetailDTO{
		MessageDTO: NewMessageDTO(m),
		Cc:         nonNil(env.Cc), Bcc: nonNil(env.Bcc), ReplyTo: nonNil(env.ReplyTo),
		MessageID: m.MessageID, InReplyTo: m.InReplyTo, References: env.References,
		Attachments: []mailmsg.Part{},
	}
	if d.References == nil {
		d.References = []string{}
	}
	return d
}

// safeImageType: raster formats only (an SVG can carry script and links).
func safeImageType(ct string) bool {
	switch ct {
	case "image/png", "image/jpeg", "image/jpg", "image/gif", "image/webp", "image/bmp", "image/avif":
		return true
	}
	return false
}

func readPart(f io.Reader, partID string, limit int64) ([]byte, error) {
	var buf bytes.Buffer
	err := mailmsg.ReadPart(bufio.NewReaderSize(f, 64<<10), partID, func(_ mailmsg.Part, body io.Reader) error {
		n, err := io.Copy(&buf, io.LimitReader(body, limit+1))
		if err == nil && n > limit {
			return errors.New("part too large")
		}
		return err
	})
	return buf.Bytes(), err
}

func attachmentDisposition(filename string) string {
	v := mime.FormatMediaType("attachment", map[string]string{"filename": filename})
	if v == "" {
		v = "attachment"
	}
	return v
}

// GET /api/messages/{id}/raw — the message as an .eml file.
func (h *handlers) rawMessage(w http.ResponseWriter, r *http.Request) error {
	m, err := h.userMessage(r)
	if err != nil {
		return err
	}
	f, err := h.st.OpenMessage(r.Context(), m)
	if err != nil {
		return err
	}
	defer f.Close()
	name := cleanFilename(m.Subject)
	if m.Subject == "" {
		name = "message"
	}
	w.Header().Set("Content-Type", "message/rfc822")
	w.Header().Set("Content-Disposition", attachmentDisposition(name+".eml"))
	w.Header().Set("Cache-Control", "private, no-store")
	_, _ = io.Copy(w, f)
	return nil
}

// GET /api/messages/{id}/attachments/{part} — one MIME part, as a download.
func (h *handlers) downloadPart(w http.ResponseWriter, r *http.Request) error {
	m, err := h.userMessage(r)
	if err != nil {
		return err
	}
	f, err := h.st.OpenMessage(r.Context(), m)
	if err != nil {
		return err
	}
	defer f.Close()
	err = mailmsg.ReadPart(bufio.NewReaderSize(f, 64<<10), r.PathValue("part"), func(p mailmsg.Part, body io.Reader) error {
		ct := p.ContentType
		if !strings.Contains(ct, "/") {
			ct = "application/octet-stream"
		}
		if strings.HasPrefix(ct, "text/") {
			ct += "; charset=utf-8" // text parts are decoded to UTF-8
		}
		name := p.Filename
		if name == "" {
			name = "part-" + p.ID
			if exts, _ := mime.ExtensionsByType(p.ContentType); len(exts) > 0 {
				name += exts[0]
			}
		}
		w.Header().Set("Content-Type", ct)
		w.Header().Set("Content-Disposition", attachmentDisposition(cleanFilename(name)))
		w.Header().Set("Cache-Control", "private, no-store")
		_, _ = io.Copy(w, body)
		return nil
	})
	if errors.Is(err, mailmsg.ErrPartNotFound) {
		return httpapi.ErrNotFound
	}
	return err
}

// ---------------------------------------------------------------- mailboxes

type mailboxBody struct {
	Name string `json:"name"`
}

// POST /api/mailboxes {name}
func (h *handlers) createMailbox(w http.ResponseWriter, r *http.Request) error {
	var b mailboxBody
	if err := httpapi.Decode(w, r, &b); err != nil {
		return err
	}
	name, err := store.CanonicalMailboxName(strings.TrimSpace(b.Name))
	if err != nil {
		return httpapi.Invalid(map[string]string{"name": "Enter a folder name without leading, trailing or double slashes."})
	}
	mb, err := h.st.CreateMailbox(r.Context(), httpapi.UserFrom(r.Context()).ID, name, "")
	if errors.Is(err, store.ErrExists) {
		return httpapi.Conflict("mailbox_exists", "A folder with this name already exists")
	}
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusCreated, NewMailboxDTO(mb))
	return nil
}

// userMailbox resolves a path id to a mailbox of the signed-in user.
func (h *handlers) userMailbox(r *http.Request) (*store.Mailbox, error) {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return nil, err
	}
	return h.st.MailboxByID(r.Context(), httpapi.UserFrom(r.Context()).ID, id)
}

// PATCH /api/mailboxes/{id} {name}
func (h *handlers) renameMailbox(w http.ResponseWriter, r *http.Request) error {
	mb, err := h.userMailbox(r)
	if err != nil {
		return err
	}
	var b mailboxBody
	if err := httpapi.Decode(w, r, &b); err != nil {
		return err
	}
	if mb.SpecialUse != "" {
		return httpapi.BadRequest("special_mailbox", "This folder cannot be renamed")
	}
	name, err := store.CanonicalMailboxName(strings.TrimSpace(b.Name))
	if err != nil || name == "INBOX" {
		return httpapi.Invalid(map[string]string{"name": "Enter a valid folder name."})
	}
	err = h.st.RenameMailbox(r.Context(), mb.UserID, mb.ID, name)
	if errors.Is(err, store.ErrExists) {
		return httpapi.Conflict("mailbox_exists", "A folder with this name already exists")
	}
	if err != nil {
		return err
	}
	mb, err = h.st.MailboxByID(r.Context(), mb.UserID, mb.ID)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, NewMailboxDTO(mb))
	return nil
}

// DELETE /api/mailboxes/{id} — the folder and its mail.
func (h *handlers) deleteMailbox(w http.ResponseWriter, r *http.Request) error {
	mb, err := h.userMailbox(r)
	if err != nil {
		return err
	}
	if mb.SpecialUse != "" {
		return httpapi.BadRequest("special_mailbox", "This folder cannot be deleted")
	}
	if err := h.st.DeleteMailbox(r.Context(), mb.UserID, mb.ID); err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}

// POST /api/mailboxes/{id}/empty — permanently deletes everything in Trash or Junk.
func (h *handlers) emptyMailbox(w http.ResponseWriter, r *http.Request) error {
	mb, err := h.userMailbox(r)
	if err != nil {
		return err
	}
	if mb.SpecialUse != store.SpecialTrash && mb.SpecialUse != store.SpecialJunk {
		return httpapi.BadRequest("not_emptiable", "Only Trash and Junk can be emptied")
	}
	if _, _, err := h.st.Expunge(r.Context(), store.ExpungeParams{MailboxID: mb.ID, Sel: store.UIDSel{All: true}}); err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}

// GET /api/threads/{id} — every message of a conversation, oldest first.
func (h *handlers) getThread(w http.ResponseWriter, r *http.Request) error {
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	userID := httpapi.UserFrom(r.Context()).ID
	msgs, err := h.st.ThreadMessages(r.Context(), userID, id)
	if err != nil {
		return err
	}
	marks, err := h.aliasMarks(r.Context(), userID, msgs...)
	if err != nil {
		return err
	}
	out := make([]MessageDTO, 0, len(msgs))
	for _, m := range msgs {
		d := NewMessageDTO(m)
		d.markAlias(marks)
		out = append(out, d)
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": out})
	return nil
}
