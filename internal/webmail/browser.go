package webmail

// The zero-access web client (docs/E2EE.md, stage B, "Reading in the
// browser"): the browser reads stored blobs as they are and decrypts them
// itself, stores drafts it sealed itself, and hands a decrypted message to
// the spam filter only when the user marks it.
//
//	GET  /api/mail/messages/{id}/raw      the stored blob (sealed or not)
//	POST /api/mail/mailboxes/{id}/sealed  append a message the browser sealed
//	POST /api/mail/messages/{id}/train    train the spam filter with a decrypted copy
//	POST /api/mail/send-encrypted         send a PGP/MIME message the browser encrypted (encrypted.go)

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/crypt"
	"uplancemail/internal/events"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
)

const (
	// sealedOverhead is what an OpenPGP message adds to its plaintext (keys,
	// packet headers, MDC), generously.
	sealedOverhead = 1 << 20
	// maxTrainBytes bounds a message sent for training: the filter reads no
	// more of a stored message either (inbound.bayesMaxReadBytes).
	maxTrainBytes = 4 << 20
	// Browser training (trainRaw) per user: the web app sends at most 10
	// messages per action; a day allows as many as the trainings of one
	// account that may reach the global model (inbound.bayesGlobalDailyCap),
	// although these reach only the user's own.
	trainPerUserMinute = 60
	trainPerUserDay    = 200
	// trainQueueBytes bounds the decrypted copies waiting in memory for the
	// learner, over all users (the event bus and the learner's queue would
	// otherwise hold up to thousands of 4 MiB copies). A reservation not
	// given back by the learner lapses after trainReserveTTL.
	trainQueueBytes = 64 << 20
	trainReserveTTL = 2 * time.Minute
	// maxSealedAddrs bounds each address list of a client-sealed message.
	maxSealedAddrs = 500
)

func (h *handlers) browserRoutes(api *httpapi.Server) {
	api.User("GET /api/mail/messages/{id}/raw", h.storedBlob)
	api.User("POST /api/mail/mailboxes/{id}/sealed", h.appendSealed)
	api.User("POST /api/mail/messages/{id}/train", h.trainRaw)
	api.User("POST /api/mail/send-encrypted", h.sendEncrypted)
}

// GET /api/mail/messages/{id}/raw — the message's blob exactly as stored:
// for a sealed message the binary OpenPGP message (X-Sealed: 1), else the
// RFC 5322 bytes (X-Sealed: 0). Never decrypted here, never cached.
func (h *handlers) storedBlob(w http.ResponseWriter, r *http.Request) error {
	m, err := h.userMessage(r)
	if err != nil {
		return err
	}
	f, err := h.st.OpenStored(m)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.Size() > max(h.cfg.MaxMessageBytes, m.Size)+sealedOverhead {
		return &httpapi.Error{Status: http.StatusRequestEntityTooLarge, Code: "too_large", Message: "Message too large"}
	}
	hd := w.Header()
	hd.Set("Content-Type", "application/octet-stream")
	hd.Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
	hd.Set("Cache-Control", "private, no-store")
	hd.Set("X-Sealed", map[bool]string{true: "1", false: "0"}[m.Sealed])
	_, _ = io.Copy(w, io.LimitReader(f, fi.Size()))
	return nil
}

// sealedMeta is what the server may see of a message the browser sealed:
// the envelope, the ids for threading, the date and the flags.
type sealedMeta struct {
	MessageID      string            `json:"messageId"`
	InReplyTo      string            `json:"inReplyTo"`
	References     []string          `json:"references"`
	From           []mailmsg.Address `json:"from"`
	To             []mailmsg.Address `json:"to"`
	Cc             []mailmsg.Address `json:"cc"`
	Date           *time.Time        `json:"date"`
	HasAttachments bool              `json:"hasAttachments"`
	Flags          []string          `json:"flags"` // seen, flagged, answered, draft (IMAP names accepted)
}

// sealedBody is the body of POST /api/mail/mailboxes/{id}/sealed.
type sealedBody struct {
	Blob    []byte     `json:"blob"`    // base64: the OpenPGP message of the full RFC 5322 message
	EncMeta []byte     `json:"encMeta"` // base64: OpenPGP message of {"subject","preview"}
	Size    int64      `json:"size"`    // plaintext size in bytes
	Meta    sealedMeta `json:"meta"`
	// ReplaceID: a draft this message replaces (removed in the same step;
	// its upload records move to the new message).
	ReplaceID int64 `json:"replaceId,omitempty"`
}

// POST /api/mail/mailboxes/{id}/sealed — appends a message the browser
// encrypted to the user's own key (stage B drafts). Only into the user's own
// mailboxes; the blob and meta must be OpenPGP messages to one of the user's
// keys. The server indexes only sender and recipients. Answers the message.
func (h *handlers) appendSealed(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	user := httpapi.UserFrom(ctx)
	mb, err := h.userMailbox(r)
	if err != nil {
		return err
	}
	release, err := h.compose.acquire(user.ID)
	if err != nil {
		return err
	}
	defer release()
	limit := h.cfg.MaxMessageBytes + sealedOverhead
	var b sealedBody
	if err := decodeLarge(w, r, &b, limit*4/3+1<<20); err != nil {
		return err
	}
	if int64(len(b.Blob)) > limit || b.Size > h.cfg.MaxMessageBytes {
		return &httpapi.Error{Status: http.StatusRequestEntityTooLarge, Code: "too_large", Message: "Message too large"}
	}
	if len(b.Blob) == 0 || len(b.EncMeta) == 0 || b.Size <= 0 {
		return httpapi.BadRequest("invalid", "blob, encMeta and size are required")
	}
	flags, err := sealedFlags(b.Meta.Flags)
	if err != nil {
		return err
	}
	var old *store.Message
	if b.ReplaceID != 0 {
		if old, err = h.st.MessageByID(ctx, user.ID, b.ReplaceID); err != nil {
			return err
		}
		if !old.Flags.Has(store.FlagDraft) {
			return httpapi.BadRequest("not_a_draft", "This message is not a draft")
		}
	}
	prep, err := h.st.PrepareClientSealed(ctx, user.ID, bytes.NewReader(b.Blob), limit, store.ClientSealed{
		Meta: b.Meta.mailMeta(), Size: b.Size, EncMeta: b.EncMeta,
	})
	b.Blob = nil // staged; let the collector have it
	if errors.Is(err, store.ErrNotOpenPGP) {
		return httpapi.BadRequest("not_openpgp", "The message must be encrypted to your own key")
	}
	if errors.Is(err, store.ErrNoKey) {
		return httpapi.Conflict("no_key", "This account has no encryption key yet")
	}
	if err != nil {
		return err
	}
	defer prep.Close()
	var saved *store.Message
	err = h.st.Write(ctx, func(tx *store.Tx) error {
		var err error
		saved, err = tx.AppendMessage(ctx, store.AppendParams{MailboxID: mb.ID, Message: prep, Flags: flags})
		if err != nil || old == nil {
			return err
		}
		if _, _, err = tx.Expunge(ctx, store.ExpungeParams{MailboxID: old.MailboxID, Sel: store.UIDSel{UIDs: []uint32{old.UID}}}); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE OR IGNORE webmail_draft_uploads SET draft_id = ? WHERE user_id = ? AND draft_id = ?`,
			saved.ID, user.ID, old.ID)
		return err
	})
	if err != nil {
		return err
	}
	if _, ok := crypt.KeyringFrom(ctx, user.ID); !ok {
		saved.Locked = true // the DTO then carries encMeta, like a listing
	}
	httpapi.JSON(w, http.StatusCreated, NewMessageDTO(saved))
	return nil
}

func sealedFlags(in []string) (store.Flags, error) {
	var f store.Flags
	for _, s := range in {
		switch strings.ToLower(strings.TrimPrefix(s, `\`)) {
		case "seen":
			f |= store.FlagSeen
		case "flagged":
			f |= store.FlagFlagged
		case "answered":
			f |= store.FlagAnswered
		case "draft":
			f |= store.FlagDraft
		default:
			return 0, httpapi.Invalid(map[string]string{"flags": "Unknown flag " + strconv.Quote(s)})
		}
	}
	return f, nil
}

// mailMeta turns the client's facts into the meta the store threads and
// indexes by (no subject, no text: those are sealed).
func (m sealedMeta) mailMeta() *mailmsg.Meta {
	out := &mailmsg.Meta{
		From: cleanSealedAddrs(m.From), To: cleanSealedAddrs(m.To), Cc: cleanSealedAddrs(m.Cc),
		HasAttachments: m.HasAttachments,
	}
	if ids := cleanMsgIDs(m.MessageID); len(ids) > 0 {
		out.MessageID = ids[0]
	}
	if ids := cleanMsgIDs(m.InReplyTo); len(ids) > 0 {
		out.InReplyTo = ids[0]
	}
	out.References = cleanMsgIDs(m.References...)
	if out.InReplyTo != "" && !containsString(out.References, out.InReplyTo) {
		out.References = append(out.References, out.InReplyTo)
	}
	if m.Date != nil && !m.Date.IsZero() {
		out.Date = m.Date.UTC()
	}
	return out
}

func cleanSealedAddrs(in []mailmsg.Address) []mailmsg.Address {
	var out []mailmsg.Address
	for _, a := range in {
		email := strings.ToLower(cleanHeaderText(a.Email))
		if !strings.Contains(email, "@") || len(email) > 254 {
			continue
		}
		name := cleanHeaderText(a.Name)
		if len(name) > 200 {
			name = name[:200]
		}
		out = append(out, mailmsg.Address{Name: name, Email: email})
		if len(out) == maxSealedAddrs {
			break
		}
	}
	return out
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// decodeLarge is httpapi.Decode with a larger body limit, for bodies that
// carry a whole message.
func decodeLarge(w http.ResponseWriter, r *http.Request, v any, limit int64) error {
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mt != "application/json" {
		return &httpapi.Error{Status: http.StatusUnsupportedMediaType, Code: "unsupported_media_type", Message: "Content-Type must be application/json"}
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	if err := dec.Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return err
		}
		return httpapi.BadRequest("bad_json", "Malformed JSON body")
	}
	if _, err := dec.Token(); err != io.EOF {
		return httpapi.BadRequest("bad_json", "Unexpected data after JSON body")
	}
	return nil
}

// EventTrainRaw asks the spam filter to learn from a message the browser
// decrypted (internal/inbound). Data: *TrainRaw. In-process only: the
// message never reaches a client or the database.
const EventTrainRaw events.Type = "webmail.train_raw"

// TrainRaw is a decrypted message to train, held in memory until the
// learner has tokenized it.
type TrainRaw struct {
	m       *store.Message
	spam    bool
	raw     []byte
	release func()
}

// Release gives the copy's bytes back to the server-wide training budget;
// the learner calls it once it is done with (or drops) the copy.
func (t *TrainRaw) Release() {
	if t.release != nil {
		t.release()
	}
}

// TrainRaw returns the message as it was at the request (its blob keys the
// training; a move right after changes its id), the decrypted bytes and the
// verdict.
func (t *TrainRaw) TrainRaw() (*store.Message, []byte, bool) { return t.m, t.raw, t.spam }

// MarshalJSON keeps the message out of serialized events.
func (t *TrainRaw) MarshalJSON() ([]byte, error) { return []byte("null"), nil }

type trainBody struct {
	Raw  []byte `json:"raw"` // base64: the decrypted RFC 5322 message, at most 4 MiB (the start of a longer one)
	Spam bool   `json:"spam"`
}

// POST /api/mail/messages/{id}/train {raw, spam} — the explicit "spam" or
// "not spam" action on a sealed message: the browser sends the decrypted
// message, the filter learns from it in RAM, and it is discarded. 202.
// The text is unverifiable, so it trains only the user's own model
// (inbound.bayes.train with shared=false), not the global one.
func (h *handlers) trainRaw(w http.ResponseWriter, r *http.Request) error {
	m, err := h.userMessage(r)
	if err != nil {
		return err
	}
	now := time.Now()
	key := strconv.FormatInt(m.UserID, 10)
	if retry := h.trainMinute.allow(key, now); retry > 0 {
		return rateLimited(retry, "spam training requests")
	}
	if retry := h.trainDay.allow(key, now); retry > 0 {
		return rateLimited(retry, "spam training requests")
	}
	var b trainBody
	if err := decodeLarge(w, r, &b, maxTrainBytes*4/3+64<<10); err != nil {
		return err
	}
	if len(b.Raw) == 0 {
		return httpapi.BadRequest("invalid", "raw is required")
	}
	if len(b.Raw) > maxTrainBytes {
		b.Raw = b.Raw[:maxTrainBytes]
	}
	release, ok := h.trainBytes.reserve(int64(len(b.Raw)), now)
	if !ok {
		return &httpapi.Error{Status: http.StatusTooManyRequests, Code: "busy",
			Message: "The spam filter is busy; try again in a moment", RetryAfter: 30 * time.Second}
	}
	h.bus.Publish(events.Event{Type: EventTrainRaw, UserID: m.UserID, MessageID: m.ID,
		Data: &TrainRaw{m: m, spam: b.Spam, raw: b.Raw, release: release}})
	w.WriteHeader(http.StatusAccepted)
	return nil
}
