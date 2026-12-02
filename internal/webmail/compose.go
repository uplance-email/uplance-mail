package webmail

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"sync"
	"time"

	gomail "github.com/emersion/go-message/mail"
	"github.com/emersion/go-message/textproto"

	"uplancemail/internal/aliases"
	"uplancemail/internal/crypt"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// ---------------------------------------------------------------- DTOs

// AttachmentRef names a file for a draft or a message being sent: an upload
// (POST /api/attachments) or a part of one of the user's messages (when
// forwarding, or re-saving a draft that already carries the file).
type AttachmentRef struct {
	UploadID  string `json:"uploadId,omitempty"`
	MessageID int64  `json:"messageId,omitempty"`
	PartID    string `json:"partId,omitempty"`
}

// ComposeBody is the body of POST /api/drafts, PUT /api/drafts/{id} and POST /api/send.
type ComposeBody struct {
	From        string            `json:"from"` // an address the user may send as; "" = the default identity
	To          []mailmsg.Address `json:"to"`
	Cc          []mailmsg.Address `json:"cc"`
	Bcc         []mailmsg.Address `json:"bcc"`
	Subject     string            `json:"subject"`
	HTML        string            `json:"html"` // sanitized before sending
	Text        string            `json:"text"` // "" = derived from html
	Attachments []AttachmentRef   `json:"attachments"`
	InReplyTo   string            `json:"inReplyTo"`  // Message-ID (no brackets) of the message answered
	References  []string          `json:"references"` // the thread's Message-IDs, oldest first
	ReplyToID   int64             `json:"replyToId"`  // web id of the message answered: gets \Answered
	ForwardOfID int64             `json:"forwardOfId"`
	DraftID     int64             `json:"draftId"` // send: the draft to delete afterwards
	// SendAt (send only): schedule the message for this time (30 s to a
	// year ahead) instead of sending it now.
	SendAt *time.Time `json:"sendAt,omitempty"`
}

// IdentityDTO is a From address the user can choose (GET /api/send/identities).
type IdentityDTO struct {
	ID            int64  `json:"id"`
	Email         string `json:"email"`
	Name          string `json:"name"`
	ReplyTo       string `json:"replyTo"`
	IsDefault     bool   `json:"isDefault"`
	SignatureHTML string `json:"signatureHtml"`
	SignatureText string `json:"signatureText"`
	// Hidden marks a hide-my-email alias (internal/aliases): end-to-end mail
	// from it is not signed and not encrypted to the user's key.
	Hidden bool `json:"hidden,omitempty"`
}

// SendResultDTO answers POST /api/send: 200 when the message went to the
// queue right away, 202 with OutboxID when it waits for the undo-send window
// (web.undoSendSeconds; POST /api/send/{outboxId}/cancel takes it back).
type SendResultDTO struct {
	QueueID     int64      `json:"queueId"`
	SentID      int64      `json:"sentId"`                // the copy in Sent; 0 if it could not be filed
	Warning     string     `json:"warning,omitempty"`     // sent, but something after it failed
	OutboxID    int64      `json:"outboxId,omitempty"`    // undo send / scheduled: the waiting message
	SendAt      *time.Time `json:"sendAt,omitempty"`      // undo send / scheduled: when it goes
	UndoSeconds int        `json:"undoSeconds,omitempty"` // undo send: the window
	Scheduled   bool       `json:"scheduled,omitempty"`   // waits for a time the user chose
	// Bulk mail (docs/BULK.md): recipients left out because they
	// unsubscribed or bounced permanently. The web app words the toast in
	// the user's language (Warning is the English fallback).
	Skipped       int `json:"skipped,omitempty"`
	Undeliverable int `json:"undeliverable,omitempty"`
}

// ---------------------------------------------------------------- identities

// GET /api/send/identities
func (h *handlers) identities(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	user := httpapi.UserFrom(ctx)
	ids, err := h.st.ListIdentities(ctx, user.ID)
	if err != nil {
		return err
	}
	sigs, err := h.st.ListSignatures(ctx, user.ID)
	if err != nil {
		return err
	}
	hidden, err := aliases.Emails(ctx, h.st, user.ID)
	if err != nil {
		return err
	}
	byID := map[int64]*store.Signature{}
	for _, s := range sigs {
		byID[s.ID] = s
	}
	out := make([]IdentityDTO, 0, len(ids)+1)
	for _, id := range ids {
		d := IdentityDTO{ID: id.ID, Email: id.Email, Name: id.DisplayName, ReplyTo: id.ReplyTo, IsDefault: id.IsDefault,
			Hidden: isHidden(hidden, id.Email)}
		if s := byID[id.SignatureID]; s != nil {
			d.SignatureHTML, d.SignatureText = sanitizeOutgoing(s.HTML), s.Text
		}
		out = append(out, d)
	}
	if len(out) == 0 {
		out = append(out, IdentityDTO{Email: user.Email, Name: user.DisplayName, IsDefault: true})
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": out})
	return nil
}

// sender picks the From identity: the requested address if the user may send
// as it, else (empty request) the default identity.
func (h *handlers) sender(ctx context.Context, user *store.User, from string) (*gomail.Address, string, error) {
	from = strings.TrimSpace(from)
	ids, err := h.st.ListIdentities(ctx, user.ID)
	if err != nil {
		return nil, "", err
	}
	if from == "" {
		if len(ids) > 0 {
			return &gomail.Address{Name: ids[0].DisplayName, Address: ids[0].Email}, ids[0].ReplyTo, nil
		}
		return &gomail.Address{Name: user.DisplayName, Address: user.Email}, "", nil
	}
	a, err := mail.ParseAddress(from)
	if err != nil {
		return nil, "", httpapi.Invalid(map[string]string{"from": "Not a valid address."})
	}
	ok, err := h.st.CanSendAs(ctx, user.ID, a.Address)
	if err != nil {
		return nil, "", err
	}
	if !ok {
		return nil, "", submit.ErrSenderRefused
	}
	for _, id := range ids {
		if strings.EqualFold(id.Email, a.Address) {
			name := id.DisplayName
			if a.Name != "" {
				name = a.Name
			}
			return &gomail.Address{Name: name, Address: a.Address}, id.ReplyTo, nil
		}
	}
	if a.Name == "" && strings.EqualFold(a.Address, user.Email) {
		a.Name = user.DisplayName
	}
	return &gomail.Address{Name: a.Name, Address: a.Address}, "", nil
}

// ---------------------------------------------------------------- building

// cleanAddresses validates a recipient list. strict: every entry must be a
// valid address (send); otherwise invalid ones are dropped (draft).
func cleanAddresses(field string, in []mailmsg.Address, strict bool, bad map[string]string) []*gomail.Address {
	var out []*gomail.Address
	for _, a := range in {
		email := strings.TrimSpace(a.Email)
		p, err := mail.ParseAddress(email)
		if err != nil || p.Name != "" || !strings.Contains(p.Address, "@") {
			if strict {
				bad[field] = "“" + email + "” is not a valid address."
			}
			continue
		}
		if strict && !isASCII(p.Address) {
			// Mail goes out without SMTPUTF8 (RFC 6531): an international
			// address cannot be sent to yet (mail from one is received); an
			// IDN domain is written as A-labels (RFC 5890), so the header
			// stays ASCII.
			if store.UTF8LocalPart(p.Address) {
				bad[field] = "Sending to international addresses like “" + p.Address + "” (non-Latin letters before the @) is not supported yet."
				continue
			}
			a, err := store.ASCIIDomainAddress(p.Address)
			if err != nil {
				bad[field] = "“" + email + "” is not a valid address."
				continue
			}
			p.Address = a
		}
		name := strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, strings.TrimSpace(a.Name))
		out = append(out, &gomail.Address{Name: name, Address: p.Address})
	}
	return out
}

func cleanMsgIDs(ids ...string) []string {
	var out []string
	for _, id := range ids {
		id = strings.Trim(strings.TrimSpace(id), "<>")
		if id == "" || strings.ContainsAny(id, "<> \t\r\n") || len(id) > 250 {
			continue
		}
		out = append(out, id)
	}
	if len(out) > 50 { // keep the root and the most recent ones
		out = append(out[:1], out[len(out)-49:]...)
	}
	return out
}

func newMessageID(domain string) string {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 96))
	return strings.ToLower(n.Text(36)) + "." + time.Now().UTC().Format("20060102150405") + "@" + domain
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func cleanHeaderText(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s))
}

// built is a composed message. Its bytes are never held in memory: prepare
// streams them (attachments included) into the store's staging area.
type built struct {
	from      *gomail.Address
	rcpts     []*gomail.Address       // To + Cc + Bcc
	bccHeader []byte                  // "Bcc: ...\r\n" for copies kept by the user, nil without Bcc
	write     func(w io.Writer) error // writes the message without Bcc; call once
}

// build composes the RFC 5322 message. strict validates the recipients (send).
func (h *handlers) build(ctx context.Context, user *store.User, b *ComposeBody, strict bool) (*built, error) {
	from, replyTo, err := h.sender(ctx, user, b.From)
	if err != nil {
		return nil, err
	}
	bad := map[string]string{}
	to := cleanAddresses("to", b.To, strict, bad)
	cc := cleanAddresses("cc", b.Cc, strict, bad)
	bcc := cleanAddresses("bcc", b.Bcc, strict, bad)
	if strict && len(bad) == 0 && len(to)+len(cc)+len(bcc) == 0 {
		bad["to"] = "Add at least one recipient."
	}
	subject := cleanHeaderText(b.Subject)
	if len(subject) > 998 {
		bad["subject"] = "The subject is too long."
	}
	if len(bad) > 0 {
		return nil, httpapi.Invalid(bad)
	}

	var hdr gomail.Header
	hdr.SetDate(time.Now())
	hdr.SetAddressList("From", []*gomail.Address{from})
	if len(to) > 0 {
		hdr.SetAddressList("To", to)
	}
	if len(cc) > 0 {
		hdr.SetAddressList("Cc", cc)
	}
	if rt, err := mail.ParseAddress(replyTo); err == nil && replyTo != "" {
		hdr.SetAddressList("Reply-To", []*gomail.Address{{Name: rt.Name, Address: rt.Address}})
	}
	hdr.SetSubject(subject)
	_, domain, _ := strings.Cut(from.Address, "@")
	hdr.SetMessageID(newMessageID(domain))
	if irt := cleanMsgIDs(b.InReplyTo); len(irt) > 0 {
		hdr.SetMsgIDList("In-Reply-To", irt)
	}
	if refs := cleanMsgIDs(append(b.References, b.InReplyTo)...); len(refs) > 0 {
		// The answered message's id ends the chain; drop a duplicate of it.
		seen := map[string]bool{}
		var uniq []string
		for _, id := range refs {
			if !seen[id] {
				seen[id] = true
				uniq = append(uniq, id)
			}
		}
		hdr.SetMsgIDList("References", uniq)
	}
	hdr.Set("MIME-Version", "1.0")
	hdr.Set("User-Agent", "Uplance Mail")

	html := ""
	if strings.TrimSpace(b.HTML) != "" {
		html = sanitizeOutgoing(b.HTML)
	}
	text := b.Text
	if text == "" && html != "" {
		text = mailmsg.HTMLToText(html)
	}
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n")

	atts := b.Attachments
	out := &built{from: from, write: func(w io.Writer) error {
		return h.writeBody(ctx, user, w, hdr, text, html, atts)
	}}
	out.rcpts = append(append(append(out.rcpts, to...), cc...), bcc...)
	if len(bcc) > 0 {
		var bh gomail.Header
		bh.SetAddressList("Bcc", bcc)
		var hb bytes.Buffer
		if err := textproto.WriteHeader(&hb, bh.Header.Header); err != nil {
			return nil, err
		}
		out.bccHeader = bytes.TrimSuffix(hb.Bytes(), []byte("\r\n"))
	}
	return out, nil
}

var (
	errTooLarge     = errors.New("message too large")
	errPrepareEnded = errors.New("webmail: staging stopped reading")
)

// prepare streams the message (after prefix, e.g. the Bcc header of the
// user's own copy) through a pipe into store.PrepareMessage, so at most a
// pipe buffer of it is in memory.
func (h *handlers) prepare(ctx context.Context, msg *built, prefix []byte) (*store.Prepared, error) {
	max := h.cfg.MaxMessageBytes
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := func() error {
			lw := &limitWriter{w: pw, left: max}
			if _, err := lw.Write(prefix); err != nil {
				return err
			}
			return msg.write(lw)
		}()
		pw.CloseWithError(err) // nil: the reader sees EOF
		done <- err
	}()
	prep, err := h.st.PrepareMessage(ctx, pr)
	pr.CloseWithError(errPrepareEnded) // unblocks the writer if staging gave up early
	werr := <-done
	if werr != nil && !errors.Is(werr, errPrepareEnded) {
		if prep != nil {
			prep.Close()
		}
		err = werr
	}
	if errors.Is(err, errTooLarge) || errors.Is(err, store.ErrTooLarge) {
		return nil, tooLarge(max)
	}
	if err != nil {
		return nil, err
	}
	return prep, nil
}

type limitWriter struct {
	w    io.Writer
	left int64
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > l.left {
		return 0, errTooLarge
	}
	l.left -= int64(len(p))
	return l.w.Write(p)
}

func textHeader(ct string) gomail.InlineHeader {
	var h gomail.InlineHeader
	h.SetContentType(ct, map[string]string{"charset": "utf-8"})
	return h
}

func (h *handlers) writeBody(ctx context.Context, user *store.User, w io.Writer, hdr gomail.Header, text, html string, atts []AttachmentRef) error {
	if len(atts) == 0 && html == "" {
		hdr.SetContentType("text/plain", map[string]string{"charset": "utf-8"})
		pw, err := gomail.CreateSingleInlineWriter(w, hdr)
		if err != nil {
			return err
		}
		if _, err := io.WriteString(pw, text); err != nil {
			return err
		}
		return pw.Close()
	}
	writeAlt := func(iw *gomail.InlineWriter) error {
		for _, p := range []struct{ ct, body string }{{"text/plain", text}, {"text/html", html}} {
			pw, err := iw.CreatePart(textHeader(p.ct))
			if err != nil {
				return err
			}
			if _, err := io.WriteString(pw, p.body); err != nil {
				return err
			}
			if err := pw.Close(); err != nil {
				return err
			}
		}
		return iw.Close()
	}
	if len(atts) == 0 {
		iw, err := gomail.CreateInlineWriter(w, hdr)
		if err != nil {
			return err
		}
		return writeAlt(iw)
	}
	mw, err := gomail.CreateWriter(w, hdr)
	if err != nil {
		return err
	}
	if html != "" {
		iw, err := mw.CreateInline()
		if err != nil {
			return err
		}
		if err := writeAlt(iw); err != nil {
			return err
		}
	} else {
		pw, err := mw.CreateSingleInline(textHeader("text/plain"))
		if err != nil {
			return err
		}
		if _, err := io.WriteString(pw, text); err != nil {
			return err
		}
		if err := pw.Close(); err != nil {
			return err
		}
	}
	for i, ref := range atts {
		if err := h.writeAttachment(ctx, user, mw, ref); err != nil {
			if errors.Is(err, errTooLarge) {
				return err
			}
			var apiErr *httpapi.Error
			if errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound {
				return httpapi.Invalid(map[string]string{"attachments": "Attachment " + itoa(i+1) + " is no longer available; attach it again."})
			}
			if errors.Is(err, store.ErrNotFound) || errors.Is(err, mailmsg.ErrPartNotFound) {
				return httpapi.Invalid(map[string]string{"attachments": "Attachment " + itoa(i+1) + " is no longer available; attach it again."})
			}
			return err
		}
	}
	return mw.Close()
}

func itoa(n int) string { return big.NewInt(int64(n)).String() }

func attachmentHeader(filename, ct string) gomail.AttachmentHeader {
	var ah gomail.AttachmentHeader
	ah.SetContentType(cleanContentType(ct), nil)
	ah.SetFilename(cleanFilename(filename))
	return ah
}

// errSealedAttachment: a file of a sealed message cannot be attached by
// reference without a server-side keyring.
var errSealedAttachment = &httpapi.Error{Status: http.StatusConflict, Code: "sealed_attachment",
	Message: "This file is in an encrypted message. Attach it again from the opened message."}

func (h *handlers) writeAttachment(ctx context.Context, user *store.User, mw *gomail.Writer, ref AttachmentRef) error {
	if ref.UploadID != "" {
		f, d, err := h.uploads.open(user.ID, ref.UploadID)
		if err != nil {
			return err
		}
		defer f.Close()
		aw, err := mw.CreateAttachment(attachmentHeader(d.Filename, d.ContentType))
		if err != nil {
			return err
		}
		if _, err := io.Copy(aw, f); err != nil {
			return err
		}
		return aw.Close()
	}
	if ref.MessageID == 0 || ref.PartID == "" {
		return httpapi.ErrNotFound
	}
	m, err := h.st.MessageByID(ctx, user.ID, ref.MessageID)
	if err != nil {
		return err
	}
	f, err := h.st.OpenMessage(ctx, m)
	if errors.Is(err, crypt.ErrLocked) {
		// Sealed, and the server holds no key for this session (stage B):
		// the browser uploads the decrypted file instead.
		return errSealedAttachment
	}
	if err != nil {
		return err
	}
	defer f.Close()
	return mailmsg.ReadPart(bufio.NewReaderSize(f, 64<<10), ref.PartID, func(p mailmsg.Part, body io.Reader) error {
		name := p.Filename
		if name == "" {
			name = "attachment"
		}
		ah := attachmentHeader(name, p.ContentType)
		if strings.HasPrefix(p.ContentType, "text/") {
			ah.SetContentType(p.ContentType, map[string]string{"charset": "utf-8"})
		}
		aw, err := mw.CreateAttachment(ah)
		if err != nil {
			return err
		}
		if _, err := io.Copy(aw, body); err != nil {
			return err
		}
		return aw.Close()
	})
}

// ---------------------------------------------------------------- drafts

// POST /api/drafts, PUT /api/drafts/{id} — saves the draft as a new message
// in Drafts (\Draft \Seen) and removes the previous version. Answers the new
// message; its id replaces the old one.
func (h *handlers) saveDraft(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	user := httpapi.UserFrom(ctx)
	release, err := h.compose.acquire(user.ID)
	if err != nil {
		return err
	}
	defer release()
	var b ComposeBody
	if err := httpapi.Decode(w, r, &b); err != nil {
		return err
	}
	var old *store.Message
	if r.PathValue("id") != "" {
		var err error
		if old, err = h.userMessage(r); err != nil {
			return err
		}
		if !old.Flags.Has(store.FlagDraft) {
			return httpapi.BadRequest("not_a_draft", "This message is not a draft")
		}
	}
	msg, err := h.build(ctx, user, &b, false)
	if err != nil {
		return err
	}
	drafts, err := h.st.MailboxBySpecialUse(ctx, user.ID, store.SpecialDrafts)
	if err != nil {
		return err
	}
	prep, err := h.prepare(ctx, msg, msg.bccHeader)
	if err != nil {
		return err
	}
	defer prep.Close()
	// Sealed for a keyed user, before the write transaction.
	if prep, err = h.st.SealFor(ctx, prep, user.ID); err != nil {
		return err
	}
	defer prep.Close() // idempotent: the same Prepared for a user without a key
	var saved *store.Message
	err = h.st.Write(ctx, func(tx *store.Tx) error {
		var err error
		saved, err = tx.AppendMessage(ctx, store.AppendParams{MailboxID: drafts.ID, Message: prep, Flags: store.FlagDraft | store.FlagSeen})
		if err != nil {
			return err
		}
		if old != nil {
			if _, _, err = tx.Expunge(ctx, store.ExpungeParams{MailboxID: old.MailboxID, Sel: store.UIDSel{UIDs: []uint32{old.UID}}}); err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, `DELETE FROM webmail_draft_uploads WHERE draft_id = ?`, old.ID); err != nil {
				return err
			}
		}
		for _, a := range b.Attachments {
			if validUploadID(a.UploadID) {
				if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO webmail_draft_uploads (user_id, draft_id, upload_id) VALUES (?, ?, ?)`,
					user.ID, saved.ID, a.UploadID); err != nil {
					return err
				}
			}
		}
		// What the draft answers or forwards (the old version's row goes
		// with its message), so a send after reopening it is checked too.
		if b.ReplyToID > 0 || b.ForwardOfID > 0 {
			if _, err = tx.ExecContext(ctx, `INSERT OR REPLACE INTO webmail_draft_refs (draft_id, user_id, reply_to_id, forward_of_id)
				VALUES (?, ?, ?, ?)`, saved.ID, user.ID, max(b.ReplyToID, 0), max(b.ForwardOfID, 0)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	// Uploads stay until the message is sent, the draft is discarded, or
	// they expire: the client keeps referring to them while it edits.
	httpapi.JSON(w, http.StatusOK, NewMessageDTO(saved))
	return nil
}

// draftUploads lists the uploads recorded for a draft.
func (h *handlers) draftUploads(ctx context.Context, userID, draftID int64) ([]string, error) {
	rows, err := h.st.Reader().QueryContext(ctx, `SELECT upload_id FROM webmail_draft_uploads WHERE user_id = ? AND draft_id = ?`, userID, draftID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// forgetDraftUploads drops a draft's upload records (in tx) and answers the
// uploads no other draft of the user still refers to.
func forgetDraftUploads(ctx context.Context, tx *store.Tx, userID, draftID int64, ids []string) ([]string, error) {
	if _, err := tx.ExecContext(ctx, `DELETE FROM webmail_draft_uploads WHERE user_id = ? AND draft_id = ?`, userID, draftID); err != nil {
		return nil, err
	}
	var orphans []string
	for _, id := range ids {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM webmail_draft_uploads WHERE user_id = ? AND upload_id = ?`, userID, id).Scan(&n); err != nil {
			return nil, err
		}
		if n == 0 {
			orphans = append(orphans, id)
		}
	}
	return orphans, nil
}

// DELETE /api/drafts/{id}
func (h *handlers) deleteDraft(w http.ResponseWriter, r *http.Request) error {
	m, err := h.userMessage(r)
	if err != nil {
		return err
	}
	if !m.Flags.Has(store.FlagDraft) {
		return httpapi.BadRequest("not_a_draft", "This message is not a draft")
	}
	ctx := r.Context()
	user := httpapi.UserFrom(ctx)
	ids, err := h.draftUploads(ctx, user.ID, m.ID)
	if err != nil {
		return err
	}
	var orphans []string
	err = h.st.Write(ctx, func(tx *store.Tx) error {
		if _, _, err := tx.Expunge(ctx, store.ExpungeParams{MailboxID: m.MailboxID, Sel: store.UIDSel{UIDs: []uint32{m.UID}}}); err != nil {
			return err
		}
		var err error
		orphans, err = forgetDraftUploads(ctx, tx, user.ID, m.ID, ids)
		return err
	})
	if err != nil {
		return err
	}
	for _, id := range orphans {
		h.uploads.remove(user.ID, id)
	}
	httpapi.NoContent(w)
	return nil
}

// cleanupUploads removes uploads that are now part of a stored message (the
// draft or the sent copy carries them from here on).
func (h *handlers) cleanupUploads(userID int64, refs []AttachmentRef) {
	for _, a := range refs {
		if a.UploadID != "" {
			h.uploads.remove(userID, a.UploadID)
		}
	}
}

// ---------------------------------------------------------------- send

// errDraftSent: a send names a draft that was already sent, or is being
// sent, or waits in the outbox (undo send, scheduled). A draft goes out once.
var errDraftSent = httpapi.Conflict("already_sent", "This draft has already been sent.")

// draftSends holds the drafts being sent right now, per handlers (so per
// app), user and draft id.
var draftSends sync.Map

type draftSendKey struct {
	h             *handlers
	user, draftID int64
}

// claimDraft makes a send of draftID exclusive: a second send of the same
// draft while the first runs, or after it (the first deletes the draft when
// it is queued or parked in the outbox), is refused with errDraftSent.
// draftID 0 (no draft) is not checked.
func (h *handlers) claimDraft(ctx context.Context, userID, draftID int64) (release func(), err error) {
	if draftID == 0 {
		return func() {}, nil
	}
	key := draftSendKey{h: h, user: userID, draftID: draftID}
	if _, busy := draftSends.LoadOrStore(key, struct{}{}); busy {
		return nil, errDraftSent
	}
	release = func() { draftSends.Delete(key) }
	m, err := h.st.MessageByID(ctx, userID, draftID)
	if errors.Is(err, store.ErrNotFound) || err == nil && !m.Flags.Has(store.FlagDraft) {
		release()
		return nil, errDraftSent
	}
	if err != nil {
		release()
		return nil, err
	}
	return release, nil
}

// POST /api/send — builds the message, hands it to the outbound queue
// (submit.KindUser), files a copy in Sent, deletes the draft and marks the
// answered/forwarded original. Submit errors map to 403 (sender), 422
// (recipient), 429 (limits), 503 (outbound unavailable).
func (h *handlers) send(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	user := httpapi.UserFrom(ctx)
	release, err := h.compose.acquire(user.ID)
	if err != nil {
		return err
	}
	defer release()
	var b ComposeBody
	if err := httpapi.Decode(w, r, &b); err != nil {
		return err
	}
	unclaim, err := h.claimDraft(ctx, user.ID, b.DraftID)
	if err != nil {
		return err
	}
	defer unclaim()
	if b.SendAt != nil {
		if err := checkSendAt(*b.SendAt, time.Now()); err != nil {
			return err
		}
	}
	if err := aliases.CheckReplyFrom(ctx, h.st, user, b.From, b.ReplyToID, b.ForwardOfID); err != nil {
		return err
	}
	msg, err := h.build(ctx, user, &b, true)
	if err != nil {
		return err
	}
	prep, err := h.prepare(ctx, msg, nil)
	if err != nil {
		return err
	}
	defer prep.Close()
	// The copy in Sent counts against the quota like any other message: a
	// user whose mailbox cannot take it does not get to send it.
	if err := h.checkSentQuota(ctx, user.ID, prep.Size+int64(len(msg.bccHeader))); err != nil {
		return err
	}
	rcpts := envelopeRcpts(msg)
	f := newFollowUp(&b, msg)
	// Undo send: the message waits in the outbox; the checks of Submit
	// (limits, spam block, sender) and the quota run again when it goes.
	if b.SendAt != nil {
		return h.schedule(w, r, user, &b, msg, prep, rcpts, f, kindScheduled, *b.SendAt)
	}
	if delay := h.undoDelay(ctx, user.ID); delay > 0 {
		return h.schedule(w, r, user, &b, msg, prep, rcpts, f, kindUndo, time.Now().Add(delay))
	}
	receipt, err := h.out.Submit(ctx, submit.Submission{
		Kind: submit.KindUser, UserID: user.ID, MailFrom: msg.from.Address, Rcpts: rcpts,
		Message: prep, Source: "web",
	})
	if err != nil {
		return err
	}
	res := SendResultDTO{QueueID: receipt.ID}

	// Accepted: from here on failures must not look like "not sent".
	h.finishSend(ctx, user.ID, f, prep, &res, nil)
	if w := skippedWarning(receipt); w != "" && res.Warning == "" {
		res.Warning = w
	}
	res.Skipped, res.Undeliverable = receipt.Skipped, receipt.Undeliverable
	h.cleanupUploads(user.ID, b.Attachments)
	httpapi.JSON(w, http.StatusOK, res)
	return nil
}

// skippedWarning tells the sender of bulk mail (outbound sending pools,
// docs/BULK.md) which recipients were left out and why ("" = none).
func skippedWarning(r submit.Receipt) string {
	var parts []string
	count := func(n int) string {
		if n == 1 {
			return "1 recipient"
		}
		return strconv.Itoa(n) + " recipients"
	}
	if r.Skipped > 0 {
		parts = append(parts, count(r.Skipped)+" skipped: unsubscribed from your mail")
	}
	if r.Undeliverable > 0 {
		parts = append(parts, count(r.Undeliverable)+" skipped: undeliverable (an earlier message bounced permanently)")
	}
	if len(parts) == 0 {
		return ""
	}
	return "Sent. " + strings.Join(parts, "; ") + "."
}

// envelopeRcpts answers the message's recipients (To, Cc, Bcc), each once.
func envelopeRcpts(msg *built) []string {
	rcpts := make([]string, 0, len(msg.rcpts))
	seen := map[string]bool{}
	for _, a := range msg.rcpts {
		k := strings.ToLower(a.Address)
		if !seen[k] {
			seen[k] = true
			rcpts = append(rcpts, a.Address)
		}
	}
	return rcpts
}

// followUp is what happens once a message was accepted for sending: a copy
// in Sent, the draft deleted, the answered/forwarded original marked, the
// recipients remembered. The outbox keeps it (JSON, BccHeader in a column
// of its own) until a delayed message goes.
type followUp struct {
	BccHeader   []byte            `json:"-"`
	DraftID     int64             `json:"draftId,omitempty"`
	ReplyToID   int64             `json:"replyToId,omitempty"`
	ForwardOfID int64             `json:"forwardOfId,omitempty"`
	Contacts    []mailmsg.Address `json:"contacts,omitempty"`
	// No client address: nothing about where the user sent from is stored
	// or put into the message (older rows' clientIp is scrubbed by the store).
}

func newFollowUp(b *ComposeBody, msg *built) *followUp {
	f := &followUp{BccHeader: msg.bccHeader, DraftID: b.DraftID, ReplyToID: b.ReplyToID, ForwardOfID: b.ForwardOfID}
	for _, a := range msg.rcpts {
		f.Contacts = append(f.Contacts, mailmsg.Address{Name: a.Name, Email: a.Address})
	}
	return f
}

// finishSend runs afterSend and turns its failure into res.Warning: the
// message is accepted, so nothing after it may look like "not sent".
func (h *handlers) finishSend(ctx context.Context, userID int64, f *followUp, prep *store.Prepared, res *SendResultDTO, inTx func(tx *store.Tx) error) {
	if err := h.afterSend(ctx, userID, f, prep, res, inTx); err != nil {
		h.log.Warn("webmail: after send", "user", userID, "err", err)
		res.Warning = "Sent, but a copy could not be saved in Sent."
		if errors.Is(err, store.ErrQuotaExceeded) {
			res.Warning = "Sent, but your mailbox is full, so no copy was saved in Sent."
		}
	}
}

// sentOverdraft is how far a send may take the user past the quota: the
// larger of 1 MB and 1 % of the quota, so a nearly full mailbox can still
// send a short reply. The Sent copy itself is still appended with the normal
// quota check (never IgnoreQuota); within the overdraft it may be refused,
// and the send then reports a warning.
func sentOverdraft(quota int64) int64 {
	return max(1<<20, quota/100)
}

// checkSentQuota refuses (507) a send whose Sent copy of size bytes would put
// the user more than the overdraft over the quota.
func (h *handlers) checkSentQuota(ctx context.Context, userID, size int64) error {
	u, err := h.st.UserByID(ctx, userID)
	if err != nil {
		return err
	}
	if u.QuotaBytes > 0 && u.UsedBytes+size > u.QuotaBytes+sentOverdraft(u.QuotaBytes) {
		return errSentQuota
	}
	return nil
}

var errSentQuota = &httpapi.Error{Status: http.StatusInsufficientStorage, Code: "quota_exceeded",
	Message: "Your mailbox is full: there is no room for a copy of this message in Sent. Delete some mail (or attachments) and try again."}

// afterSend files the Sent copy and does the rest of f in one transaction;
// inTx (optional) joins it (the outbox removes its row there).
func (h *handlers) afterSend(ctx context.Context, userID int64, f *followUp, prep *store.Prepared, res *SendResultDTO, inTx func(tx *store.Tx) error) error {
	sent, err := h.st.MailboxBySpecialUse(ctx, userID, store.SpecialSent)
	if err != nil {
		return err
	}
	sentPrep := prep
	if len(f.BccHeader) > 0 {
		// The user's copy keeps the Bcc header: stream it with the staged
		// outgoing message from disk.
		file, err := prep.Open()
		if err != nil {
			return err
		}
		sentPrep, err = h.st.PrepareMessage(ctx, io.MultiReader(bytes.NewReader(f.BccHeader), file))
		file.Close()
		if err != nil {
			return err
		}
		defer sentPrep.Close()
	}
	// The Sent copy is sealed for a keyed user; prep stays plaintext for
	// the outbound queue.
	sealed, err := h.st.SealFor(ctx, sentPrep, userID)
	if err != nil {
		return err
	}
	if sealed != sentPrep {
		defer sealed.Close()
		sentPrep = sealed
	}
	var draftUploads []string
	var draft, original *store.Message
	if f.DraftID != 0 {
		if m, err := h.st.MessageByID(ctx, userID, f.DraftID); err == nil && m.Flags.Has(store.FlagDraft) {
			draft = m
			if draftUploads, err = h.draftUploads(ctx, userID, m.ID); err != nil {
				return err
			}
		}
	}
	origID, kw := f.ReplyToID, []string(nil)
	if f.ForwardOfID != 0 {
		origID, kw = f.ForwardOfID, []string{"$Forwarded"}
	}
	if origID != 0 {
		if m, err := h.st.MessageByID(ctx, userID, origID); err == nil {
			original = m
		}
	}
	var orphans []string
	var copyErr error
	err = h.st.Write(ctx, func(tx *store.Tx) error {
		copyErr = nil
		// The sent copy is subject to the quota (checked before sending,
		// with a small overdraft); if it does not fit, the caller warns.
		// The quota is checked before anything is written, so the rest of
		// the transaction (draft, flags, contacts) still goes ahead.
		m, err := tx.AppendMessage(ctx, store.AppendParams{MailboxID: sent.ID, Message: sentPrep, Flags: store.FlagSeen})
		switch {
		case errors.Is(err, store.ErrQuotaExceeded):
			copyErr = err
		case err != nil:
			return err
		default:
			res.SentID = m.ID
		}
		if draft != nil {
			if _, _, err := tx.Expunge(ctx, store.ExpungeParams{MailboxID: draft.MailboxID, Sel: store.UIDSel{UIDs: []uint32{draft.UID}}}); err != nil {
				return err
			}
			if orphans, err = forgetDraftUploads(ctx, tx, userID, draft.ID, draftUploads); err != nil {
				return err
			}
		}
		if original != nil {
			p := store.StoreFlagsParams{MailboxID: original.MailboxID, Sel: store.UIDSel{UIDs: []uint32{original.UID}}, Op: store.FlagsAdd}
			if kw != nil {
				p.Keywords = kw
			} else {
				p.Flags = store.FlagAnswered
			}
			if _, err := tx.StoreFlags(ctx, p); err != nil {
				return err
			}
		}
		if err := rememberContacts(ctx, tx, userID, f.Contacts); err != nil {
			return err
		}
		if inTx != nil {
			return inTx(tx)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, id := range orphans {
		h.uploads.remove(userID, id)
	}
	return copyErr
}
