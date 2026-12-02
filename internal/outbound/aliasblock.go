package outbound

// Hide-my-email aliases as senders (docs/ARCHITECTURE.md 5b).
//
// Envelope: when a header From (or Sender) is a hide-my-email alias, the
// envelope sender becomes that alias (alignEnvelope), so Return-Path, DSNs
// and the admin queue show the alias only, never the account next to it.
//
// Sanctions: spam blocks and bounce-rate flags of mail sent from one of the
// user's aliases count for that alias, not for the account. At the limits
// the alias is blocked for sending (aliases.BlockSending: it still receives)
// and the owner is told (an event to the owner, a notice mail to the alias).
// Administrators learn only that an alias was blocked: an audit entry and an
// alert with no user, no address, and the number of blocked aliases. An
// account suspension (stored, audited and alerted with the user id) next to
// the alias's hidden spam rows would tie the two together.

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"uplancemail/internal/aliases"
	"uplancemail/internal/events"
	"uplancemail/internal/notices"
	"uplancemail/internal/store"
	"uplancemail/internal/submit"
)

// Events of the per-alias block.
const (
	// EventAliasBlocked goes to every moderator, admin and owner
	// (moderatorIDs): an alias was blocked for sending.
	// Data: {cause, blocked (aliases blocked in total)}; no user, no address.
	EventAliasBlocked events.Type = "outbound.alias_blocked"
	// EventAliasSendBlocked goes to the owner: {alias, cause}.
	EventAliasSendBlocked events.Type = "aliases.send_blocked"
)

const aliasBlockedMessage = "Sending from this alias is blocked after repeated spam blocks. Mail to it still arrives. The notice in your mailbox explains why and how to appeal."

// Causes of a per-alias block.
const (
	causeSpam    = "spam"
	causeBounces = "bounces"
)

var errAliasMix = fmt.Errorf("%w: a hide-my-email alias cannot be combined with another sender address", submit.ErrSenderRefused)

func envelopeAddr(s string) string {
	return strings.TrimSpace(strings.Trim(strings.TrimSpace(s), "<>"))
}

// alignEnvelope makes the envelope sender of a KindUser submission agree
// with a hide-my-email alias in its header: when a From or Sender is an
// alias, every From and Sender must be that alias (any +tag), else the
// submission is refused (errAliasMix: the header would name the alias next
// to another address), and the envelope sender becomes the alias's base
// address unless it already is the alias. An alias envelope sender under a
// header From that is no alias becomes that From, so Return-Path never pairs
// an alias with the account. Send-as is checked later (checkUser).
func (q *Queue) alignEnvelope(ctx context.Context, sub submit.Submission) (submit.Submission, error) {
	if sub.Kind != submit.KindUser || sub.Message == nil || sub.Message.Meta == nil {
		return sub, nil
	}
	meta := sub.Message.Meta
	var hdr []string
	for _, a := range meta.From {
		hdr = append(hdr, a.Email)
	}
	for _, a := range meta.Sender {
		hdr = append(hdr, a.Email)
	}
	alias := ""
	for _, a := range hdr {
		issued, err := aliases.Issued(ctx, q.st, a)
		if err != nil {
			return sub, err
		}
		if issued {
			alias, _ = store.BaseAddress(a)
			break
		}
	}
	mf := envelopeAddr(sub.MailFrom)
	if alias == "" {
		if mf == "" || len(meta.From) != 1 {
			return sub, nil
		}
		issued, err := aliases.Issued(ctx, q.st, mf)
		if err != nil {
			return sub, err
		}
		if issued {
			sub.MailFrom = meta.From[0].Email
		}
		return sub, nil
	}
	for _, a := range hdr {
		if b, err := store.BaseAddress(a); err != nil || b != alias {
			return sub, errAliasMix
		}
	}
	if b, err := store.BaseAddress(mf); err != nil || b != alias {
		sub.MailFrom = alias
	}
	return sub, nil
}

type aliasQueryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// senderAlias returns the base address of userID's own hide-my-email alias
// that mailFrom is (any +tag), else "", and whether its sending is blocked.
func senderAlias(ctx context.Context, db aliasQueryer, userID int64, mailFrom string) (alias string, blocked bool, err error) {
	mailFrom = envelopeAddr(mailFrom)
	if userID <= 0 || mailFrom == "" {
		return "", false, nil
	}
	own, blocked, err := aliases.SenderState(ctx, db, userID, mailFrom)
	if err != nil || !own {
		return "", false, err
	}
	alias, err = store.BaseAddress(mailFrom)
	return alias, blocked, err
}

// queuedAlias is senderAlias for a queued KindUser message.
func (q *Queue) queuedAlias(ctx context.Context, m *qmessage) string {
	if m.Kind != submit.KindUser || !m.Hidden {
		return ""
	}
	alias, _, err := senderAlias(ctx, q.st.Reader(), m.UserID, m.MailFrom)
	if err != nil {
		q.log.Warn("alias lookup failed", "queue_id", m.ID, "err", err)
	}
	return alias
}

func aliasSendBucket(alias string) string   { return "outbound:alias:" + alias }
func aliasBounceBucket(alias string) string { return "outbound:alias-bounce:" + alias }

// noteAliasBlock blocks userID's alias for sending once its spam blocks
// (holds and rejects not approved by an admin) within the window reach
// BlockLimit. They never count toward the account's suspension (noteBlock).
func (q *Queue) noteAliasBlock(ctx context.Context, tx *store.Tx, set *SpamSettings, userID int64, alias string) error {
	if set.BlockLimit <= 0 {
		return nil
	}
	since := q.now().Add(-time.Duration(set.BlockWindowHours) * time.Hour).UnixMilli()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM outbound_spam WHERE alias = ? AND kind = 'user' AND created_at > ?
		AND decision <> 'approved'`, alias, since).Scan(&n); err != nil {
		return err
	}
	if n < set.BlockLimit {
		return nil
	}
	return q.blockAlias(ctx, tx, userID, alias, causeSpam, n, set.BlockWindowHours)
}

// checkAliasBounceRate is checkBounceRate for mail sent from an alias: the
// bounces and recipients of the alias alone, and a block of the alias
// instead of a flag on the account.
func (q *Queue) checkAliasBounceRate(ctx context.Context, userID int64, alias string) {
	since := q.now().Add(-24 * time.Hour)
	bounces, err := q.st.CountRateEvents(ctx, aliasBounceBucket(alias), since)
	if err != nil || bounces < q.opts.BounceMin {
		return
	}
	sent, err := q.st.CountRateEvents(ctx, aliasSendBucket(alias), since)
	if err != nil {
		return
	}
	if float64(bounces)/float64(max(sent, 1)) <= q.opts.BounceRate {
		return
	}
	if err := q.st.Write(ctx, func(tx *store.Tx) error {
		return q.blockAlias(ctx, tx, userID, alias, causeBounces, 0, 24)
	}); err != nil {
		q.log.Warn("alias bounce block failed", "err", err)
	}
}

// blockAlias blocks userID's alias for sending (once) and tells the owner
// (a statement of reasons, mailed to the alias) and, without naming either,
// the moderators. blocks within windowHours are the facts of a spam block.
func (q *Queue) blockAlias(ctx context.Context, tx *store.Tx, userID int64, alias, cause string, blocks, windowHours int) error {
	ok, err := aliases.BlockSending(ctx, tx, userID, alias)
	if err != nil || !ok {
		return err
	}
	var total int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM aliases_aliases WHERE send_blocked = 1`).Scan(&total); err != nil {
		return err
	}
	if err := tx.Audit(ctx, store.AuditEntry{Actor: "system", Action: "outbound.alias_blocked", Target: "alias",
		Detail: map[string]any{"cause": cause, "blocked": total}}); err != nil {
		return err
	}
	mods, err := moderatorIDs(ctx, tx, 0) // names no account: the alias stays unlinked
	if err != nil {
		return err
	}
	for _, a := range mods {
		tx.Emit(events.Event{Type: EventAliasBlocked, UserID: a, Data: map[string]any{"cause": cause, "blocked": total}})
	}
	tx.Emit(events.Event{Type: EventAliasSendBlocked, UserID: userID, Data: map[string]any{"alias": alias, "cause": cause}})
	// The notice goes to the alias itself: it reaches the owner, and mail to
	// an alias is hidden in the queue and the delivery log like any other
	// (docs/ARCHITECTURE.md 5b).
	nc := notices.CauseSpam
	if cause == causeBounces {
		nc = notices.CauseBounces
	}
	if _, err := notices.Add(ctx, tx, notices.Notice{UserID: userID, Kind: notices.KindAliasBlocked, Ref: "alias", MailTo: alias,
		Facts: notices.Facts{Alias: alias, Cause: nc, Blocks: blocks, WindowHours: windowHours}}); err != nil {
		return err
	}
	q.log.Warn("hide-my-email alias blocked for sending", "cause", cause)
	return nil
}
