package domains

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"uplancemail/internal/aliases"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/notices"
	"uplancemail/internal/store"
)

// Forward review: migration 0005 kept every outside forward that existed at
// the upgrade without a confirmation (the Poste.io import, operators, and
// possibly an attacker's leftover from before targets had to be confirmed)
// as an approval with needs_review = 1, so no mail is lost. The team with
// store.PermModerate decides on each, within its rank (reviewScope), under
// Admin → Domains: Approve (it stays, needs_review = 0) or Remove (the
// target leaves the address; an address with no other destination is
// deleted). Every decision is audited. The admin dashboard shows the count
// until the list is empty (ForwardReviewCount).

// maxForwardReviews caps one listing; decisions shorten it.
const maxForwardReviews = 500

// reviewWhere selects the approvals waiting for a decision whose forward
// still exists (p = domains_forward_approvals).
const reviewWhere = `p.needs_review = 1
	AND EXISTS (SELECT 1 FROM address_forwards f WHERE f.address_id = p.address_id AND f.target = p.target)`

// ForwardReviewDTO is one outside forward waiting for a decision.
type ForwardReviewDTO struct {
	AddressID int64  `json:"addressId"`
	Address   string `json:"address"` // local@domain, "*@domain" for a catch-all
	DomainID  int64  `json:"domainId"`
	Target    string `json:"target"`
	// LastDestination: removing the target deletes the address, which has
	// no mailbox and no other forward.
	LastDestination bool `json:"lastDestination"`
}

// ForwardReviewCount is the number of outside forwards waiting for a decision.
func ForwardReviewCount(ctx context.Context, st *store.Store) (int64, error) {
	var n int64
	err := st.Reader().QueryRowContext(ctx, `SELECT count(*) FROM domains_forward_approvals p WHERE `+reviewWhere).Scan(&n)
	return n, err
}

// reviewScope keeps the forwards a staff member may decide on: those of
// addresses delivering to an account below their rank or to none (the owner
// decides on all). A hide-my-email alias names no account in the admin views
// (docs/ARCHITECTURE.md 5b), so whose it is must not show in what is listed
// or refused: it stays for everyone but its own user.
func reviewScope(ctx context.Context) (string, []any) {
	me := httpapi.UserFrom(ctx)
	if me.Can(store.PermOwner) {
		return "1 = 1", nil
	}
	below, args := httpapi.ActOnScope(ctx, "a.user_id")
	return `(COALESCE(a.user_id, 0) = 0 OR (` + aliases.HiddenWhere + ` AND a.user_id <> ?) OR (NOT ` + aliases.HiddenWhere + ` AND ` + below + `))`,
		append([]any{me.ID}, args...)
}

func (s *service) listForwardReviews(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	scope, args := reviewScope(ctx)
	from := ` FROM domains_forward_approvals p JOIN addresses a ON a.id = p.address_id JOIN domains d ON d.id = a.domain_id
		WHERE ` + reviewWhere + ` AND ` + scope
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT a.id, a.local_part, d.name, d.id, p.target,
			a.user_id IS NULL AND (SELECT count(*) FROM address_forwards f WHERE f.address_id = a.id) = 1`+
		from+` ORDER BY d.name, a.local_part, p.target LIMIT ?`, append(args, maxForwardReviews)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	items := []ForwardReviewDTO{}
	for rows.Next() {
		var x ForwardReviewDTO
		var local, domain string
		if err := rows.Scan(&x.AddressID, &local, &domain, &x.DomainID, &x.Target, &x.LastDestination); err != nil {
			return err
		}
		x.Address = local + "@" + domain
		items = append(items, x)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	var total int64 // of the viewer's scope
	if err := s.st.Reader().QueryRowContext(ctx, `SELECT count(*)`+from, args...).Scan(&total); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"items": items, "total": total})
	return nil
}

type forwardReviewIn struct {
	AddressID int64  `json:"addressId"`
	Target    string `json:"target"`
}

// forwardReview reads a decision and the address it is about; 404 unless
// that forward is waiting for one.
func (s *service) forwardReview(w http.ResponseWriter, r *http.Request) (*store.Address, string, error) {
	var in forwardReviewIn
	if err := httpapi.Decode(w, r, &in); err != nil {
		return nil, "", err
	}
	target := strings.ToLower(strings.TrimSpace(in.Target))
	var one int
	err := s.st.Reader().QueryRowContext(r.Context(), `SELECT 1 FROM domains_forward_approvals p
		WHERE p.address_id = ? AND p.target = ? AND `+reviewWhere, in.AddressID, target).Scan(&one)
	if err != nil {
		return nil, "", httpapi.ErrNotFound
	}
	a, err := s.st.AddressByID(r.Context(), in.AddressID)
	if err != nil {
		return nil, "", err
	}
	if err := s.actOnAddressUser(r.Context(), a); err != nil {
		return nil, "", err
	}
	return a, target, nil
}

// actOnAddressUser checks that the signed-in staff member may decide on
// address a (reviewScope): its account below their rank, or none; of a
// hide-my-email alias only their own is refused.
func (s *service) actOnAddressUser(ctx context.Context, a *store.Address) error {
	me := httpapi.UserFrom(ctx)
	if a.UserID == 0 || me.Can(store.PermOwner) {
		return nil
	}
	hidden, err := aliases.IsHidden(ctx, s.st, a.ID)
	if err != nil {
		return err
	}
	if hidden {
		if a.UserID == me.ID {
			return httpapi.ErrRank
		}
		return nil
	}
	// Out of scope answers like an address that does not exist.
	if err := s.a.API.ActOnIfExists(ctx, a.UserID); errors.Is(err, httpapi.ErrRank) {
		return httpapi.ErrNotFound
	} else if err != nil {
		return err
	}
	return nil
}

func (s *service) approveForwardReview(w http.ResponseWriter, r *http.Request) error {
	a, target, err := s.forwardReview(w, r)
	if err != nil {
		return err
	}
	if err := s.st.Write(r.Context(), func(tx *store.Tx) error {
		res, err := tx.ExecContext(r.Context(), `UPDATE domains_forward_approvals SET needs_review = 0, created_at = ?
			WHERE address_id = ? AND target = ? AND needs_review = 1`, tx.Now(), a.ID, target)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return store.ErrNotFound // decided meanwhile
		}
		return nil
	}); err != nil {
		return err
	}
	s.audit(r, "domain.forward.approve", a.Email(), map[string]any{"target": target, "domain": a.Domain})
	httpapi.NoContent(w)
	return nil
}

func (s *service) removeForwardReview(w http.ResponseWriter, r *http.Request) error {
	a, target, err := s.forwardReview(w, r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	var rest []string
	for _, f := range a.Forwards {
		if !strings.EqualFold(f, target) {
			rest = append(rest, f)
		}
	}
	deleted := a.Kind != "mailbox" && a.UserID == 0 && len(rest) == 0
	// Whose forward it was: the address's account, else the domain's owner
	// (platform addresses without an account have nobody to tell).
	tell := a.UserID
	if tell == 0 {
		if d, err := s.st.DomainByID(ctx, a.DomainID); err == nil && d.Kind == store.DomainUser {
			tell = d.OwnerUserID
		}
	}
	if err := s.st.Write(ctx, func(tx *store.Tx) error {
		if tell > 0 {
			if _, err := notices.Add(ctx, tx, notices.Notice{UserID: tell, Kind: notices.KindForwardRemoved, Ref: "forward:" + a.Email(),
				Facts: notices.Facts{Target: a.Email(), Email: target}}); err != nil {
				return err
			}
		}
		if deleted {
			return tx.DeleteAddress(ctx, a.ID) // the approval goes with it
		}
		// Just this target: a mailbox address (an imported redirect) and
		// an alias with a local user or other targets keep the rest.
		if _, err := tx.ExecContext(ctx, `DELETE FROM address_forwards WHERE address_id = ? AND target = ?`, a.ID, target); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM domains_forward_approvals WHERE address_id = ? AND target = ?`, a.ID, target)
		return err
	}); err != nil {
		return err
	}
	s.audit(r, "domain.forward.remove", a.Email(), map[string]any{"target": target, "domain": a.Domain, "addressDeleted": deleted})
	httpapi.NoContent(w)
	return nil
}
