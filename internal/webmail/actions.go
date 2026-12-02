package webmail

import (
	"context"
	"net/http"
	"sort"

	"uplancemail/internal/crypt"
	"uplancemail/internal/events"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

const maxBulk = 1000

// idsBody selects messages by web id.
type idsBody struct {
	IDs []int64 `json:"ids"`
}

// msgGroup is the selection inside one mailbox.
type msgGroup struct {
	mailbox *store.Mailbox
	uids    []uint32
	idByUID map[uint32]int64
}

// groupIDs resolves client ids (ownership-checked) and groups them by
// mailbox. Unknown ids are skipped: they were moved or deleted meanwhile.
func (h *handlers) groupIDs(ctx context.Context, userID int64, ids []int64) ([]*msgGroup, error) {
	if len(ids) == 0 {
		return nil, httpapi.Invalid(map[string]string{"ids": "Select at least one message."})
	}
	if len(ids) > maxBulk {
		return nil, httpapi.Invalid(map[string]string{"ids": "Too many messages at once."})
	}
	groups := map[int64]*msgGroup{}
	for _, id := range ids {
		m, err := h.st.MessageByID(ctx, userID, id)
		if err != nil {
			continue
		}
		g := groups[m.MailboxID]
		if g == nil {
			mb, err := h.st.MailboxByID(ctx, userID, m.MailboxID)
			if err != nil {
				continue
			}
			g = &msgGroup{mailbox: mb, idByUID: map[uint32]int64{}}
			groups[m.MailboxID] = g
		}
		if _, dup := g.idByUID[m.UID]; !dup {
			g.uids = append(g.uids, m.UID)
			g.idByUID[m.UID] = m.ID
		}
	}
	out := make([]*msgGroup, 0, len(groups))
	for _, g := range groups {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].mailbox.ID < out[j].mailbox.ID })
	return out, nil
}

// ---------------------------------------------------------------- flags

type flagsBody struct {
	IDs     []int64 `json:"ids"`
	Seen    *bool   `json:"seen"`
	Flagged *bool   `json:"flagged"`
}

func (h *handlers) applyFlags(ctx context.Context, userID int64, b flagsBody) error {
	groups, err := h.groupIDs(ctx, userID, b.IDs)
	if err != nil {
		return err
	}
	var add, remove store.Flags
	set := func(v *bool, f store.Flags) {
		if v == nil {
			return
		}
		if *v {
			add |= f
		} else {
			remove |= f
		}
	}
	set(b.Seen, store.FlagSeen)
	set(b.Flagged, store.FlagFlagged)
	if add == 0 && remove == 0 {
		return httpapi.Invalid(map[string]string{"seen": "Nothing to change."})
	}
	return h.st.Write(ctx, func(tx *store.Tx) error {
		for _, g := range groups {
			sel := store.UIDSel{UIDs: g.uids}
			if add != 0 {
				if _, err := tx.StoreFlags(ctx, store.StoreFlagsParams{MailboxID: g.mailbox.ID, Sel: sel, Op: store.FlagsAdd, Flags: add}); err != nil {
					return err
				}
			}
			if remove != 0 {
				if _, err := tx.StoreFlags(ctx, store.StoreFlagsParams{MailboxID: g.mailbox.ID, Sel: sel, Op: store.FlagsRemove, Flags: remove}); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// PATCH /api/messages/{id} {seen?, flagged?}
func (h *handlers) patchMessage(w http.ResponseWriter, r *http.Request) error {
	m, err := h.userMessage(r)
	if err != nil {
		return err
	}
	var b flagsBody
	if err := httpapi.Decode(w, r, &b); err != nil {
		return err
	}
	b.IDs = []int64{m.ID}
	if err := h.applyFlags(r.Context(), m.UserID, b); err != nil {
		return err
	}
	if m, err = h.st.MessageByID(r.Context(), m.UserID, m.ID); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, NewMessageDTO(m))
	return nil
}

// POST /api/messages/flags {ids, seen?, flagged?}
func (h *handlers) bulkFlags(w http.ResponseWriter, r *http.Request) error {
	var b flagsBody
	if err := httpapi.Decode(w, r, &b); err != nil {
		return err
	}
	if err := h.applyFlags(r.Context(), httpapi.UserFrom(r.Context()).ID, b); err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}

// ---------------------------------------------------------------- move / delete

// MovedDTO maps a message's old id to its id in the destination (ids change on move).
type MovedDTO struct {
	ID    int64 `json:"id"`
	NewID int64 `json:"newId"`
}

// MoveResultDTO answers every move-like bulk action.
type MoveResultDTO struct {
	MailboxID int64      `json:"mailboxId,omitempty"` // destination, if any
	Moved     []MovedDTO `json:"moved"`
	Deleted   []int64    `json:"deleted"` // permanently removed
}

// moveGroups moves the groups into dst inside tx (groups already in dst are
// left alone). kwAdd/kwRemove are set on the messages first (they travel along).
func moveGroups(ctx context.Context, tx *store.Tx, groups []*msgGroup, dst *store.Mailbox, kwAdd, kwRemove []string, res *MoveResultDTO) error {
	for _, g := range groups {
		sel := store.UIDSel{UIDs: g.uids}
		if len(kwRemove) > 0 {
			if _, err := tx.StoreFlags(ctx, store.StoreFlagsParams{MailboxID: g.mailbox.ID, Sel: sel, Op: store.FlagsRemove, Keywords: kwRemove}); err != nil {
				return err
			}
		}
		if len(kwAdd) > 0 {
			if _, err := tx.StoreFlags(ctx, store.StoreFlagsParams{MailboxID: g.mailbox.ID, Sel: sel, Op: store.FlagsAdd, Keywords: kwAdd}); err != nil {
				return err
			}
		}
		if g.mailbox.ID == dst.ID {
			continue
		}
		moved, err := tx.MoveMessages(ctx, g.mailbox.ID, sel, dst.ID)
		if err != nil {
			return err
		}
		for _, c := range moved {
			res.Moved = append(res.Moved, MovedDTO{ID: g.idByUID[c.SrcUID], NewID: c.DstID})
		}
	}
	return nil
}

type moveBody struct {
	IDs     []int64 `json:"ids"`
	Mailbox string  `json:"mailbox"` // id or role
}

func (h *handlers) moveTo(w http.ResponseWriter, r *http.Request, ids []int64, dstSpec string, kwAdd, kwRemove []string) error {
	ctx := r.Context()
	user := httpapi.UserFrom(ctx)
	dst, err := h.resolveMailbox(r, user.ID, dstSpec)
	if err != nil {
		return err
	}
	groups, err := h.groupIDs(ctx, user.ID, ids)
	if err != nil {
		return err
	}
	res := MoveResultDTO{MailboxID: dst.ID, Moved: []MovedDTO{}, Deleted: []int64{}}
	if err := h.st.Write(ctx, func(tx *store.Tx) error {
		if err := moveGroups(ctx, tx, groups, dst, kwAdd, kwRemove, &res); err != nil {
			return err
		}
		emitSpamFeedback(ctx, tx, user.ID, groups, dst, kwAdd, &res)
		return nil
	}); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, res)
	return nil
}

// POST /api/messages/move {ids, mailbox}
func (h *handlers) bulkMove(w http.ResponseWriter, r *http.Request) error {
	var b moveBody
	if err := httpapi.Decode(w, r, &b); err != nil {
		return err
	}
	if b.Mailbox == "" {
		return httpapi.Invalid(map[string]string{"mailbox": "Choose a folder."})
	}
	return h.moveTo(w, r, b.IDs, b.Mailbox, nil, nil)
}

// POST /api/messages/archive {ids}
func (h *handlers) bulkArchive(w http.ResponseWriter, r *http.Request) error {
	var b idsBody
	if err := httpapi.Decode(w, r, &b); err != nil {
		return err
	}
	return h.moveTo(w, r, b.IDs, store.SpecialArchive, nil, nil)
}

// EventSpamFeedback is published when the user marks messages as spam or
// not spam (the spam filter learns from it). Data: SpamFeedback.
const EventSpamFeedback events.Type = "webmail.spam_feedback"

// SpamFeedback lists the messages (ids after the move) the user classified.
type SpamFeedback struct {
	Spam bool    `json:"spam"`
	IDs  []int64 `json:"ids"`

	keyring *crypt.Keyring // the session's, so sealed messages can be trained; in memory only
}

// EventKeyring returns the keyring of the session that gave the feedback.
func (f *SpamFeedback) EventKeyring() *crypt.Keyring { return f.keyring }

// emitSpamFeedback queues EventSpamFeedback when kwAdd carries $Junk or
// $NotJunk, i.e. for the spam / not-spam actions.
func emitSpamFeedback(ctx context.Context, tx *store.Tx, userID int64, groups []*msgGroup, dst *store.Mailbox, kwAdd []string, res *MoveResultDTO) {
	if len(kwAdd) == 0 || (kwAdd[0] != "$Junk" && kwAdd[0] != "$NotJunk") {
		return
	}
	fb := &SpamFeedback{Spam: kwAdd[0] == "$Junk"}
	fb.keyring, _ = crypt.KeyringFrom(ctx, userID)
	for _, g := range groups {
		if g.mailbox.ID == dst.ID {
			for _, id := range g.idByUID {
				fb.IDs = append(fb.IDs, id)
			}
		}
	}
	for _, m := range res.Moved {
		fb.IDs = append(fb.IDs, m.NewID)
	}
	if len(fb.IDs) > 0 {
		tx.Emit(events.Event{Type: EventSpamFeedback, UserID: userID, Data: fb})
	}
}

// POST /api/messages/spam {ids} — to Junk, keyword $Junk.
func (h *handlers) bulkSpam(w http.ResponseWriter, r *http.Request) error {
	var b idsBody
	if err := httpapi.Decode(w, r, &b); err != nil {
		return err
	}
	return h.moveTo(w, r, b.IDs, store.SpecialJunk, []string{"$Junk"}, []string{"$NotJunk"})
}

// POST /api/messages/notspam {ids} — back to the Inbox, keyword $NotJunk.
func (h *handlers) bulkNotSpam(w http.ResponseWriter, r *http.Request) error {
	var b idsBody
	if err := httpapi.Decode(w, r, &b); err != nil {
		return err
	}
	return h.moveTo(w, r, b.IDs, store.SpecialInbox, []string{"$NotJunk"}, []string{"$Junk"})
}

type deleteBody struct {
	IDs       []int64 `json:"ids"`
	Permanent bool    `json:"permanent"`
}

// POST /api/messages/delete {ids, permanent?} — to Trash; messages already in
// Trash or Junk (or with permanent) are deleted for good.
func (h *handlers) bulkDelete(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	user := httpapi.UserFrom(ctx)
	var b deleteBody
	if err := httpapi.Decode(w, r, &b); err != nil {
		return err
	}
	groups, err := h.groupIDs(ctx, user.ID, b.IDs)
	if err != nil {
		return err
	}
	trash, err := h.st.MailboxBySpecialUse(ctx, user.ID, store.SpecialTrash)
	if err != nil {
		return err
	}
	res := MoveResultDTO{MailboxID: trash.ID, Moved: []MovedDTO{}, Deleted: []int64{}}
	err = h.st.Write(ctx, func(tx *store.Tx) error {
		var toTrash []*msgGroup
		for _, g := range groups {
			su := g.mailbox.SpecialUse
			if !b.Permanent && su != store.SpecialTrash && su != store.SpecialJunk {
				toTrash = append(toTrash, g)
				continue
			}
			uids, _, err := tx.Expunge(ctx, store.ExpungeParams{MailboxID: g.mailbox.ID, Sel: store.UIDSel{UIDs: g.uids}})
			if err != nil {
				return err
			}
			for _, u := range uids {
				res.Deleted = append(res.Deleted, g.idByUID[u])
			}
		}
		return moveGroups(ctx, tx, toTrash, trash, nil, nil, &res)
	})
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, res)
	return nil
}
