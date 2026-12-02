package domains

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/auth"
	"uplancemail/internal/events"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// Invitations to administer a domain.
//
// Adding an administrator makes nobody an administrator yet: it writes a
// pending invitation that the invited account accepts or declines in the
// app (until it expires, inviteTTL). The answer to the inviter is the same
// whether the address has an account that may administer the domain or not
// (none, a server admin, a suspended account): a row is written either way
// and listed back to the inviter, who typed the address. Only an eligible
// account is bound to the row (user_id) and sees it; acceptance checks the
// signed-in account's id, never the address. Pending invitations count
// towards maxAdminsPerDomain.
//
//	POST   /api/domains/{id}/admins                 {email}  owner of a user domain, global admin: invite (202)
//	GET    /api/domains/{id}/admins/invites         owner, global admin: pending invitations
//	DELETE /api/domains/{id}/admins/invites/{iid}   owner, global admin: revoke
//	GET    /api/domains/invites                      the caller's pending invitations
//	POST   /api/domains/invites/{iid}/accept         the invited account: become administrator
//	POST   /api/domains/invites/{iid}/decline        the invited account: delete the invitation

// inviteTTL is how long an invitation can be accepted.
const inviteTTL = 7 * 24 * time.Hour

// EventInvite is published to the invited account when an invitation for it
// is written (the web app refreshes its invitations card). Data: {id}.
const EventInvite events.Type = "domains.invite"

func (s *service) inviteRoutes(api *httpapi.Server) {
	api.User("GET /api/domains/{id}/admins/invites", s.listInvites)
	api.User("DELETE /api/domains/{id}/admins/invites/{iid}", s.revokeInvite)
	api.User("GET /api/domains/invites", s.myInvites)
	api.User("POST /api/domains/invites/{iid}/accept", s.acceptInvite)
	api.User("POST /api/domains/invites/{iid}/decline", s.declineInvite)
}

// InviteDTO is a pending invitation as the inviter sees it.
type InviteDTO struct {
	ID        int64     `json:"id"`
	Email     string    `json:"email"`
	InvitedBy string    `json:"invitedBy"` // email of the inviter
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// MyInviteDTO is a pending invitation as the invited account sees it.
type MyInviteDTO struct {
	ID                int64     `json:"id"`
	DomainID          int64     `json:"domainId"`
	Domain            string    `json:"domain"`
	DomainDisplayName string    `json:"domainDisplayName"`
	InvitedBy         string    `json:"invitedBy"`
	ExpiresAt         time.Time `json:"expiresAt"`
}

func ms(at int64) time.Time { return time.UnixMilli(at).UTC() }

// addAdmin is POST /api/domains/{id}/admins: invite an administrator.
func (s *service) addAdmin(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	acc, err := s.resolve(r, false, true)
	if err != nil {
		return err
	}
	if acc.delegated() {
		return httpapi.ErrForbidden
	}
	var in struct {
		Email string `json:"email"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	email := strings.ToLower(strings.TrimSpace(in.Email))
	if at := strings.LastIndexByte(email, '@'); at <= 0 || at == len(email)-1 || len(email) > 254 {
		return httpapi.Invalid(map[string]string{"email": "Enter the address of an account."})
	}
	// Every invitation counts: the answer is the same for all addresses, so
	// the limit only caps how many the caller can send (or probe) per hour.
	undo, ok := s.a.Auth.Take("domains:grant:"+strconv.FormatInt(acc.u.ID, 10), grantLimit)
	if !ok {
		return &auth.RateLimitedError{RetryAfter: grantLimit.Window}
	}
	target, err := s.st.UserByEmail(ctx, email)
	if errors.Is(err, store.ErrNotFound) {
		target = nil
	} else if err != nil {
		undo()
		return err
	}
	if target != nil {
		// The caller knows the owner (it is them, or a global admin) and
		// sees the active administrators, so these answers tell nothing new.
		if acc.d.Kind == store.DomainUser && target.ID == acc.d.OwnerUserID {
			undo()
			return httpapi.Invalid(map[string]string{"email": "The owner manages the domain already."})
		}
		is, err := IsDomainAdmin(ctx, s.st, acc.d.ID, target.ID)
		if err != nil {
			undo()
			return err
		}
		if is {
			undo()
			return httpapi.Conflict("already_admin", target.Email+" is an administrator of this domain already.")
		}
	}
	// Bound to an account only when it may administer the domain.
	var bind any
	if target != nil && !target.IsAdmin && target.Status == store.UserActive {
		bind = target.ID
	}
	now := s.now()
	out := InviteDTO{Email: email, InvitedBy: acc.u.Email, CreatedAt: now.UTC(), ExpiresAt: now.Add(inviteTTL).UTC()}
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM domains_admin_invites WHERE domain_id = ? AND expires_at <= ?`,
			acc.d.ID, now.UnixMilli()); err != nil {
			return err
		}
		err := tx.QueryRowContext(ctx, `SELECT id FROM domains_admin_invites WHERE domain_id = ? AND email = ?`, acc.d.ID, email).Scan(&out.ID)
		switch {
		case err == nil: // invited again: renewed
			_, err = tx.ExecContext(ctx, `UPDATE domains_admin_invites SET user_id = ?, invited_by = ?, created_at = ?, expires_at = ? WHERE id = ?`,
				bind, acc.u.ID, now.UnixMilli(), out.ExpiresAt.UnixMilli(), out.ID)
			if err != nil {
				return err
			}
		case errors.Is(err, sql.ErrNoRows):
			var n int64
			if err := tx.QueryRowContext(ctx, `SELECT
				(SELECT count(*) FROM domains_admins WHERE domain_id = ?1) +
				(SELECT count(*) FROM domains_admin_invites WHERE domain_id = ?1)`, acc.d.ID).Scan(&n); err != nil {
				return err
			}
			if n >= maxAdminsPerDomain {
				return httpapi.Conflict("limit_reached", "A domain can have at most 50 administrators, pending invitations included.")
			}
			if err := tx.QueryRowContext(ctx, `INSERT INTO domains_admin_invites (domain_id, email, user_id, invited_by, created_at, expires_at)
				VALUES (?, ?, ?, ?, ?, ?) RETURNING id`, acc.d.ID, email, bind, acc.u.ID, now.UnixMilli(), out.ExpiresAt.UnixMilli()).Scan(&out.ID); err != nil {
				return err
			}
		default:
			return err
		}
		if bind != nil {
			tx.Emit(events.Event{Type: EventInvite, UserID: target.ID, Data: map[string]any{"id": out.ID}})
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.auditAs(r, acc, "domain.admin.invite", acc.d.Name, map[string]any{"email": email})
	httpapi.JSON(w, http.StatusAccepted, out)
	return nil
}

// owns resolves {id} for the owner of a user domain or a global admin.
func (s *service) owns(r *http.Request) (*access, error) {
	acc, err := s.resolve(r, false, true)
	if err != nil {
		return nil, err
	}
	if acc.delegated() {
		return nil, httpapi.ErrForbidden
	}
	return acc, nil
}

func (s *service) listInvites(w http.ResponseWriter, r *http.Request) error {
	acc, err := s.owns(r)
	if err != nil {
		return err
	}
	rows, err := s.st.Reader().QueryContext(r.Context(), `SELECT x.id, x.email, COALESCE(b.email, ''), x.created_at, x.expires_at
		FROM domains_admin_invites x LEFT JOIN users b ON b.id = x.invited_by
		WHERE x.domain_id = ? AND x.expires_at > ? ORDER BY x.email`, acc.d.ID, s.now().UnixMilli())
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []InviteDTO{}
	for rows.Next() {
		var v InviteDTO
		var created, expires int64
		if err := rows.Scan(&v.ID, &v.Email, &v.InvitedBy, &created, &expires); err != nil {
			return err
		}
		v.CreatedAt, v.ExpiresAt = ms(created), ms(expires)
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, httpapi.Page[InviteDTO]{Items: out})
	return nil
}

func (s *service) revokeInvite(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	acc, err := s.owns(r)
	if err != nil {
		return err
	}
	iid, err := httpapi.PathInt64(r, "iid")
	if err != nil {
		return err
	}
	var email string
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT email FROM domains_admin_invites WHERE id = ? AND domain_id = ?`, iid, acc.d.ID).Scan(&email)
		if errors.Is(err, sql.ErrNoRows) {
			return httpapi.ErrNotFound
		} else if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM domains_admin_invites WHERE id = ?`, iid)
		return err
	})
	if err != nil {
		return err
	}
	s.auditAs(r, acc, "domain.admin.invite.revoke", acc.d.Name, map[string]any{"email": email})
	httpapi.NoContent(w)
	return nil
}

func (s *service) myInvites(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	rows, err := s.st.Reader().QueryContext(r.Context(), `SELECT x.id, d.id, d.name, COALESCE(b.email, ''), x.expires_at
		FROM domains_admin_invites x JOIN domains d ON d.id = x.domain_id LEFT JOIN users b ON b.id = x.invited_by
		WHERE x.user_id = ? AND x.expires_at > ? ORDER BY x.created_at`, u.ID, s.now().UnixMilli())
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []MyInviteDTO{}
	for rows.Next() {
		var v MyInviteDTO
		var expires int64
		if err := rows.Scan(&v.ID, &v.DomainID, &v.Domain, &v.InvitedBy, &expires); err != nil {
			return err
		}
		v.DomainDisplayName, v.ExpiresAt = UnicodeName(v.Domain), ms(expires)
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, httpapi.Page[MyInviteDTO]{Items: out})
	return nil
}

// pendingInvite is an invitation of the signed-in account, loaded inside tx.
type pendingInvite struct {
	domainID, invitedBy, ownerID int64
	domain, kind, inviter        string
}

// invitation loads invitation iid of userID. Someone else's invitation is
// not found: an id alone never lets another account in. expired: whether
// an expired invitation is found too (to decline it).
func invitation(r *http.Request, tx *store.Tx, iid, userID int64, now time.Time, expired bool) (*pendingInvite, error) {
	limit := now.UnixMilli()
	if expired {
		limit = 0
	}
	var p pendingInvite
	err := tx.QueryRowContext(r.Context(), `SELECT x.domain_id, x.invited_by, d.name, d.kind, COALESCE(d.owner_user_id, 0), COALESCE(b.email, '')
		FROM domains_admin_invites x JOIN domains d ON d.id = x.domain_id LEFT JOIN users b ON b.id = x.invited_by
		WHERE x.id = ? AND x.user_id = ? AND x.expires_at > ?`, iid, userID, limit).
		Scan(&p.domainID, &p.invitedBy, &p.domain, &p.kind, &p.ownerID, &p.inviter)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, httpapi.ErrNotFound
	}
	return &p, err
}

func (s *service) acceptInvite(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	iid, err := httpapi.PathInt64(r, "iid")
	if err != nil {
		return err
	}
	var p *pendingInvite
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		var err error
		if p, err = invitation(r, tx, iid, u.ID, s.now(), false); err != nil {
			return err
		}
		// What the invitation checked may have changed since.
		if u.IsAdmin || u.Status != store.UserActive || (p.kind == store.DomainUser && p.ownerID == u.ID) {
			return httpapi.Conflict("not_eligible", "This account cannot become an administrator of the domain.")
		}
		var n int64
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM domains_admins WHERE domain_id = ?`, p.domainID).Scan(&n); err != nil {
			return err
		}
		if n >= maxAdminsPerDomain {
			return httpapi.Conflict("limit_reached", "A domain can have at most 50 administrators.")
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO domains_admins (domain_id, user_id, added_by, created_at) VALUES (?, ?, ?, ?)
			ON CONFLICT (domain_id, user_id) DO NOTHING`, p.domainID, u.ID, p.invitedBy, tx.Now()); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM domains_admin_invites WHERE id = ?`, iid)
		return err
	})
	if err != nil {
		return err
	}
	s.audit(r, "domain.admin.add", p.domain, map[string]any{"domain": p.domain, "admin": u.Email, "adminId": u.ID,
		"invitedBy": p.inviter, "role": "invitee"})
	httpapi.JSON(w, http.StatusOK, map[string]any{"domainId": p.domainID})
	return nil
}

func (s *service) declineInvite(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	iid, err := httpapi.PathInt64(r, "iid")
	if err != nil {
		return err
	}
	var p *pendingInvite
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		var err error
		if p, err = invitation(r, tx, iid, u.ID, s.now(), true); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM domains_admin_invites WHERE id = ?`, iid)
		return err
	})
	if err != nil {
		return err
	}
	s.audit(r, "domain.admin.invite.decline", p.domain, map[string]any{"domain": p.domain, "invitedBy": p.inviter})
	httpapi.NoContent(w)
	return nil
}
