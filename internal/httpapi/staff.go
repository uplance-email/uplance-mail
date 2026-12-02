package httpapi

import (
	"context"
	"errors"
	"strings"

	"uplancemail/internal/store"
)

// ErrRank answers a staff action on an account the signed-in user may not
// change (store.User.MayActOn): their own, or one of the same or a higher
// rank.
var ErrRank = Forbidden("rank", "Your role does not allow changing this account.")

// ActOn loads the account a Staff route is about to change and checks that
// the signed-in user may act on it: ErrRank if not, store.ErrNotFound (404)
// if there is no such account. Every staff route that changes one specific
// other account goes through it, so support and moderators never reach each
// other, administrators or the owner.
func (s *Server) ActOn(ctx context.Context, targetID int64) (*store.User, error) {
	target, err := s.st.UserByID(ctx, targetID)
	if err != nil {
		return nil, err
	}
	if u := UserFrom(ctx); u == nil || !u.MayActOn(target) {
		return nil, ErrRank
	}
	return target, nil
}

// ActOnIfExists is ActOn for rows that may outlive their account (sending
// flags, suspensions): a deleted account has nobody left to protect.
func (s *Server) ActOnIfExists(ctx context.Context, targetID int64) error {
	_, err := s.ActOn(ctx, targetID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	return err
}

// SeeAccount is ActOn for an account's private details (its sign-in
// activity, its two-factor methods): one's own, or one below one's rank.
// Looking an account up (store.PermUsers) does not reach a colleague's or a
// superior's.
func (s *Server) SeeAccount(ctx context.Context, targetID int64) (*store.User, error) {
	if u := UserFrom(ctx); u != nil && u.ID == targetID {
		return s.st.UserByID(ctx, targetID)
	}
	return s.ActOn(ctx, targetID)
}

// ActOnScope is ActOn for lists: an SQL condition on col, a users.id column
// (0 or NULL = no account), that keeps the rows of accounts the signed-in
// user may act on, of accounts that no longer exist and of no account. The
// owner keeps every row.
func ActOnScope(ctx context.Context, col string) (string, []any) {
	u := UserFrom(ctx)
	if u == nil {
		return "0 = 1", nil
	}
	if u.Can(store.PermOwner) {
		return "1 = 1", nil
	}
	// The roles at or above the viewer's: constants, safe to inline.
	var above []string
	for _, r := range store.StaffRoles {
		if store.StaffRank(r) >= store.StaffRank(u.StaffRole) {
			above = append(above, "'"+r+"'")
		}
	}
	return "COALESCE(" + col + ", 0) NOT IN (SELECT id FROM users WHERE id = ? OR staff_role IN (" + strings.Join(above, ", ") + "))",
		[]any{u.ID}
}
