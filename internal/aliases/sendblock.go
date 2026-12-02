package aliases

// Per-alias sending block (docs/ARCHITECTURE.md 5b, "Sanctions"). The
// outbound module counts spam blocks and bounces of mail sent from an alias
// per alias and, at its limits, blocks the alias for sending (BlockSending)
// instead of suspending the owner's account: an account suspension (stored,
// audited and alerted with the user id) next to the alias's hidden spam rows
// would tie the two together in the admin views. Each block is also a strike
// against the owner (day only, no alias); with SettingStrikeLimit strikes in
// strikeWindowDays creating aliases is refused, so throwaway aliases are no
// way around the spam block.

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// SettingStrikeLimit is the number of aliases blocked for sending within
// strikeWindowDays after which a user may not create aliases (0 = never).
const (
	SettingStrikeLimit = "aliases.send_block_strikes"
	DefaultStrikeLimit = 3
)

const strikeWindowDays = 30

const dayMs = int64(24 * time.Hour / time.Millisecond)

// ownerOf returns the alias row (address id, owner, send_blocked) of the
// live hide-my-email alias email (+tag stripped); ok false when there is none.
func ownerOf(ctx context.Context, q queryer, email string) (addrID, userID int64, blocked, ok bool, err error) {
	local, domain, err := store.SplitAddress(email)
	if err != nil {
		return 0, 0, false, false, nil
	}
	err = q.QueryRowContext(ctx, `SELECT x.address_id, x.user_id, x.send_blocked`+aliasFrom+` WHERE lower(a.local_part) = ? AND lower(d.name) = ?`,
		store.BaseLocalPart(local), domain).Scan(&addrID, &userID, &blocked)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, false, false, nil
	}
	return addrID, userID, blocked, err == nil, err
}

// SenderState reports, for an address userID sends from (any +tag),
// whether it is one of userID's live hide-my-email aliases (own: blocks of
// mail from it count for the alias) and whether its sending is blocked.
func SenderState(ctx context.Context, q queryer, userID int64, email string) (own, blocked bool, err error) {
	_, owner, b, ok, err := ownerOf(ctx, q, email)
	if !ok || owner != userID {
		return false, false, err
	}
	return true, b, err
}

// BlockSending blocks sending from userID's alias email and records a strike
// for userID. blocked is false when the alias is not userID's or was blocked
// already.
func BlockSending(ctx context.Context, tx *store.Tx, userID int64, email string) (blocked bool, err error) {
	addrID, owner, already, ok, err := ownerOf(ctx, tx, email)
	if err != nil || !ok || owner != userID || already {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE aliases_aliases SET send_blocked = 1 WHERE address_id = ?`, addrID); err != nil {
		return false, err
	}
	today := tx.Now() / dayMs
	if _, err := tx.ExecContext(ctx, `DELETE FROM aliases_strikes WHERE user_id = ? AND day < ?`, userID, today-2*strikeWindowDays); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO aliases_strikes (user_id, day) VALUES (?, ?)`, userID, today); err != nil {
		return false, err
	}
	return true, nil
}

// checkStrikes refuses alias creation while the user has too many aliases
// blocked for sending within strikeWindowDays.
func checkStrikes(ctx context.Context, tx *store.Tx, limit, userID int64) error {
	if limit <= 0 {
		return nil
	}
	var n int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM aliases_strikes WHERE user_id = ? AND day > ?`,
		userID, tx.Now()/dayMs-strikeWindowDays).Scan(&n); err != nil {
		return err
	}
	if n >= limit {
		return &httpapi.Error{Status: http.StatusForbidden, Code: "alias_creation_suspended",
			Message: "Creating aliases is paused: several of your aliases were blocked for sending after spam blocks. Try again later."}
	}
	return nil
}
