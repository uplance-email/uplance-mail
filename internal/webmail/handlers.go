package webmail

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"uplancemail/internal/aliases"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/mailmsg"
	"uplancemail/internal/store"
)

// ---------------------------------------------------------------- DTOs
//
// These JSON shapes are the contract with web/src/features/mail. Extend,
// don't rename. Timestamps are RFC 3339 UTC; ids are integers.

type MailboxDTO struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`       // full path, "/" separated
	SpecialUse string `json:"specialUse"` // "", inbox, sent, drafts, junk, trash, archive
	// Role "snoozed": the snooze folder (a plain folder named Snoozed).
	Role   string `json:"role,omitempty"`
	Total  int    `json:"total"`
	Unseen int    `json:"unseen"`
}

func NewMailboxDTO(m *store.Mailbox) MailboxDTO {
	d := MailboxDTO{ID: m.ID, Name: m.Name, SpecialUse: m.SpecialUse, Total: m.Total, Unseen: m.Unseen}
	if isSnoozedBox(m) {
		d.Role = roleSnoozed
	}
	return d
}

// MessageDTO is the list-view shape of a message.
type MessageDTO struct {
	ID             int64             `json:"id"`
	MailboxID      int64             `json:"mailboxId"`
	ThreadID       int64             `json:"threadId"`
	Subject        string            `json:"subject"`
	From           []mailmsg.Address `json:"from"`
	To             []mailmsg.Address `json:"to"`
	Date           time.Time         `json:"date"`             // when we received/stored it
	SentAt         *time.Time        `json:"sentAt,omitempty"` // Date header, if any
	Preview        string            `json:"preview"`
	Size           int64             `json:"size"`
	HasAttachments bool              `json:"hasAttachments"`
	Seen           bool              `json:"seen"`
	Flagged        bool              `json:"flagged"`
	Answered       bool              `json:"answered"`
	Draft          bool              `json:"draft"`
	Keywords       []string          `json:"keywords"`
	// Locked: the message is sealed and this session cannot decrypt it
	// (subject and preview are empty); the UI offers to unlock.
	Locked bool `json:"locked,omitempty"`
	// Sealed: the message is sealed and this session has no server-side
	// keyring (docs/E2EE.md, stage B): EncMeta (base64) is the sealed
	// {"subject","preview"} for the browser to decrypt, and the body comes
	// from GET /api/mail/messages/{id}/raw.
	Sealed  bool   `json:"sealed,omitempty"`
	EncMeta []byte `json:"encMeta,omitempty"`
	// SnoozedUntil: the message is snoozed and comes back to the inbox then.
	SnoozedUntil *time.Time `json:"snoozedUntil,omitempty"`
	// DeliveredTo: the envelope recipient the message was delivered to (the
	// user's address or alias, lower case, no +tag); absent for IMAP
	// APPEND, Sent copies, drafts and older mail. A reply goes out from it,
	// never from an address the sender named in To or Cc
	// (docs/ARCHITECTURE.md 5b).
	DeliveredTo string `json:"deliveredTo,omitempty"`
	// DeliveredToAlias: DeliveredTo is (or was) a hide-my-email alias of
	// this user; DeliveredToAliasState says whether it still is one:
	// "active", "disabled" or "deleted" (aliases.Delivered). A disabled or
	// deleted alias is no identity any more, and compose must not answer
	// from the account address instead without saying so.
	DeliveredToAlias      bool   `json:"deliveredToAlias,omitempty"`
	DeliveredToAliasState string `json:"deliveredToAliasState,omitempty"`
}

// aliasMarks answers aliases.Delivered for the delivered-to addresses of
// msgs: one query for a whole page.
func (h *handlers) aliasMarks(ctx context.Context, userID int64, msgs ...*store.Message) (map[string]string, error) {
	emails := make([]string, 0, len(msgs))
	for _, m := range msgs {
		emails = append(emails, m.DeliveredTo)
	}
	return aliases.Delivered(ctx, h.st, userID, emails)
}

// markAlias sets DeliveredToAlias and its state from marks (aliasMarks).
func (d *MessageDTO) markAlias(marks map[string]string) {
	if st, ok := marks[d.DeliveredTo]; ok && d.DeliveredTo != "" {
		d.DeliveredToAlias, d.DeliveredToAliasState = true, st
	}
}

func NewMessageDTO(m *store.Message) MessageDTO {
	env := m.Envelope()
	d := MessageDTO{
		ID: m.ID, MailboxID: m.MailboxID, ThreadID: m.ThreadID, Subject: m.Subject,
		From: nonNil(env.From), To: nonNil(env.To), Date: m.InternalDate.UTC(), Preview: m.Preview,
		Size: m.Size, HasAttachments: m.HasAttachments,
		Seen: m.Flags.Has(store.FlagSeen), Flagged: m.Flags.Has(store.FlagFlagged),
		Answered: m.Flags.Has(store.FlagAnswered), Draft: m.Flags.Has(store.FlagDraft),
		Keywords: m.Keywords, Locked: m.Locked, DeliveredTo: m.DeliveredTo,
	}
	if m.Sealed && m.Locked {
		d.Sealed, d.EncMeta = true, m.EncMeta
	}
	if d.Keywords == nil {
		d.Keywords = []string{}
	}
	if !m.SentAt.IsZero() {
		t := m.SentAt.UTC()
		d.SentAt = &t
	}
	return d
}

func nonNil(a []mailmsg.Address) []mailmsg.Address {
	if a == nil {
		return []mailmsg.Address{}
	}
	return a
}

// MessageDetailDTO is a full message for the reading pane.
type MessageDetailDTO struct {
	MessageDTO
	Cc         []mailmsg.Address `json:"cc"`
	Bcc        []mailmsg.Address `json:"bcc"`
	ReplyTo    []mailmsg.Address `json:"replyTo"`
	MessageID  string            `json:"messageId"`
	InReplyTo  string            `json:"inReplyTo"`
	References []string          `json:"references"`
	Text       string            `json:"text"`
	HTML       string            `json:"html"`
	// HTMLSanitized is true once the HTML went through sanitizeHTML. The
	// client renders it in a sandboxed iframe without scripts regardless.
	HTMLSanitized bool `json:"htmlSanitized"`
	// RemoteImages counts remote images held back as placeholders
	// (<img data-remote="i">); RemoteURLs are their URLs, each once, i the
	// index. The message frame never loads them: the app page fetches them
	// through the image proxy with its session when the reader allows it.
	RemoteImages int            `json:"remoteImages"`
	RemoteURLs   []string       `json:"remoteUrls,omitempty"`
	Truncated    bool           `json:"truncated"`
	Attachments  []mailmsg.Part `json:"attachments"` // without the inline images shown in the HTML
	// ReplyToID, ForwardOfID: what a saved draft answers or forwards
	// (webmail_draft_refs), so that its send is checked like the first one.
	ReplyToID   int64 `json:"replyToId,omitempty"`
	ForwardOfID int64 `json:"forwardOfId,omitempty"`
	// FromAliasState: the message has no DeliveredTo and its From is one of
	// the user's hide-my-email aliases ("active", "disabled"), or it is in
	// their Sent or Drafts mailbox and its From is no current identity of
	// theirs ("gone": e.g. an alias since deleted; aliases.FromState). It is
	// never "deleted": that would be an oracle on aliases_issued. A
	// follow-up must not go out from the account address instead.
	FromAliasState string `json:"fromAliasState,omitempty"`
}

// ---------------------------------------------------------------- handlers

// GET /api/mailboxes
func (h *handlers) listMailboxes(w http.ResponseWriter, r *http.Request) error {
	mbs, err := h.st.ListMailboxes(r.Context(), httpapi.UserFrom(r.Context()).ID)
	if err != nil {
		return err
	}
	out := make([]MailboxDTO, len(mbs))
	for i, m := range mbs {
		out[i] = NewMailboxDTO(m)
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": out})
	return nil
}

// resolveMailbox interprets a ?mailbox= value: a numeric id or a special-use
// role ("inbox", "sent", ...). The result always belongs to the user.
func (h *handlers) resolveMailbox(r *http.Request, userID int64, v string) (*store.Mailbox, error) {
	if v == "" {
		v = store.SpecialInbox
	}
	if id, err := strconv.ParseInt(v, 10, 64); err == nil {
		return h.st.MailboxByID(r.Context(), userID, id)
	}
	switch v {
	case store.SpecialInbox, store.SpecialSent, store.SpecialDrafts, store.SpecialJunk, store.SpecialTrash, store.SpecialArchive:
		return h.st.MailboxBySpecialUse(r.Context(), userID, v)
	case roleSnoozed:
		return h.st.MailboxByName(r.Context(), userID, SnoozedMailbox)
	}
	return nil, httpapi.BadRequest("invalid_mailbox", "mailbox must be an id or one of inbox, sent, drafts, junk, trash, archive, snoozed")
}

// GET /api/messages?mailbox=<id|role>&cursor=<token>&limit=<1..200>
func (h *handlers) listMessages(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	mb, err := h.resolveMailbox(r, u.ID, r.URL.Query().Get("mailbox"))
	if err != nil {
		return err
	}
	limit, cursor, err := httpapi.PageParams(r, 50, 200)
	if err != nil {
		return err
	}
	p := store.ListParams{MailboxID: mb.ID, Limit: limit + 1} // one extra row tells us whether a next page exists
	if cursor != "" {
		c, err := store.ParseCursor(cursor)
		if err != nil {
			return httpapi.ErrInvalidCursor
		}
		p.After = &c
	}
	msgs, err := h.st.ListMessages(r.Context(), p)
	if err != nil {
		return err
	}
	toDTO, err := h.listDTO(r.Context(), u.ID, mb, msgs)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, httpapi.NewPage(msgs, limit, toDTO,
		func(m *store.Message) string { return store.CursorOf(m).String() }))
	return nil
}

// listDTO answers NewMessageDTO plus the alias state of its delivered-to
// address (markAlias) and the snooze time of messages in the Snoozed folder.
func (h *handlers) listDTO(ctx context.Context, userID int64, mb *store.Mailbox, msgs []*store.Message) (func(*store.Message) MessageDTO, error) {
	marks, err := h.aliasMarks(ctx, userID, msgs...)
	if err != nil {
		return nil, err
	}
	var until map[int64]time.Time
	if isSnoozedBox(mb) {
		ids := make([]int64, len(msgs))
		for i, m := range msgs {
			ids[i] = m.ID
		}
		if until, err = h.snoozeTimes(ctx, userID, ids); err != nil {
			return nil, err
		}
	}
	return func(m *store.Message) MessageDTO {
		d := NewMessageDTO(m)
		d.markAlias(marks)
		if t, ok := until[m.ID]; ok {
			d.SnoozedUntil = &t
		}
		return d
	}, nil
}
