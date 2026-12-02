package admin

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"uplancemail/internal/events"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// Team roles (store/staff.go).
//
//	GET /api/admin/team            admin: the team (everyone with a role) and whether there is an owner
//	PUT /api/admin/users/{id}/role admin: {role} → {role, previous}
//
// Who may set what: admins give and take support and moderator (only on
// accounts below admin); the owner also gives and takes admin, and hands
// ownership over (then becomes admin). Nobody changes their own role, the
// new owner must have two-factor authentication on, and a suspended account
// gets no role. Each change is audited (admin.user.role) and published to
// the person as store.EventRoleChanged, so their app and their Discord roles
// (internal/discord) follow at once.
//
// Signed commitments (store/esign.go, docs/TEAM.md): while documents are
// flagged required, an account gets a team role (or a different one of no
// lower rank) only with a countersigned signature of the current version of
// each (409 signature_required). A new account is not created with the
// admin role then (users.go): it has signed nothing. Taking a role,
// stepping down and the owner handover are not held up. The team list shows what each member still has
// to sign.

type teamMember struct {
	ID          int64   `json:"id"`
	Email       string  `json:"email"`
	DisplayName string  `json:"displayName"`
	Role        string  `json:"role"`
	Status      string  `json:"status"`
	TwoFactor   bool    `json:"twoFactor"`
	LastLoginAt *string `json:"lastLoginAt"`
	// MissingDocuments: titles of the required documents without a
	// countersigned signature of their current version.
	MissingDocuments []string `json:"missingDocuments"`
}

func (h *handlers) team(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	staff, err := h.st.StaffUsers(ctx)
	if err != nil {
		return err
	}
	out := struct {
		Members  []teamMember `json:"members"`
		HasOwner bool         `json:"hasOwner"`
		// RequiredDocuments: how many documents are required before a role.
		RequiredDocuments int `json:"requiredDocuments"`
	}{Members: []teamMember{}}
	if out.RequiredDocuments, err = h.st.RequiredSignDocuments(ctx); err != nil {
		return err
	}
	for _, u := range staff {
		m := teamMember{ID: u.ID, Email: u.Email, DisplayName: u.DisplayName, Role: u.StaffRole, Status: u.Status, MissingDocuments: []string{}}
		if out.RequiredDocuments > 0 {
			missing, err := h.st.MissingSignatures(ctx, u.ID)
			if err != nil {
				return err
			}
			m.MissingDocuments = signDocTitles(missing)
		}
		if h.a.Auth != nil {
			m.TwoFactor, _ = h.a.Auth.MFAEnabled(ctx, u.ID)
		}
		if !u.LastLoginAt.IsZero() {
			t := u.LastLoginAt.UTC().Format(time.RFC3339)
			m.LastLoginAt = &t
		}
		out.HasOwner = out.HasOwner || u.StaffRole == store.RoleOwner
		out.Members = append(out.Members, m)
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

func (h *handlers) setRole(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Role string `json:"role"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	role := strings.ToLower(strings.TrimSpace(in.Role))
	if role == "none" {
		role = store.RoleNone
	}
	if !store.ValidStaffRole(role) {
		return httpapi.Invalid(map[string]string{"role": "owner, admin, moderator, support or none"})
	}
	actor := httpapi.UserFrom(ctx)
	if id == actor.ID {
		return httpapi.BadRequest("self", "You cannot change your own role.")
	}
	target, err := h.st.UserByID(ctx, id)
	if err != nil {
		return err
	}
	if target.StaffRole == role {
		httpapi.JSON(w, http.StatusOK, store.RoleChange{Role: role, Previous: role})
		return nil
	}
	// Admin and owner are the owner's to give and take; everything else
	// needs a rank above both the old and the new role.
	needsOwner := role == store.RoleAdmin || role == store.RoleOwner || store.StaffRank(target.StaffRole) >= store.StaffRank(store.RoleAdmin)
	if needsOwner && !actor.Can(store.PermOwner) {
		return httpapi.Forbidden("owner_only", "Only the owner gives or takes the admin role and hands ownership over.")
	}
	if !needsOwner && !actor.MayActOn(target) {
		return httpapi.Forbidden("rank", "You cannot change the role of this account.")
	}
	if role != store.RoleNone && target.Status != store.UserActive {
		return httpapi.Conflict("not_active", "A suspended account cannot get a team role.")
	}
	// A new role, or another one of no lower rank, needs the required
	// documents signed and countersigned; taking a role, stepping down and
	// the handover do not.
	if role != store.RoleNone && role != store.RoleOwner && store.StaffRank(role) >= store.StaffRank(target.StaffRole) {
		missing, err := h.st.MissingSignatures(ctx, target.ID)
		if err != nil {
			return err
		}
		if len(missing) > 0 {
			return signatureRequired(target.Email, missing)
		}
	}
	if role == store.RoleOwner && h.a.Auth != nil {
		on, err := h.a.Auth.MFAEnabled(ctx, target.ID)
		if err != nil {
			return err
		}
		if !on {
			return httpapi.Conflict("target_2fa_required", "The new owner must turn on two-factor sign-in first.")
		}
	}
	// The checks above were made on these roles; the write applies only
	// while both still hold (two changes at once cannot pass the ranks).
	prev := target.StaffRole
	err = h.st.ChangeStaffRole(ctx, target.ID, role, store.RoleGuard{ActorID: actor.ID, ActorRole: actor.StaffRole, TargetRole: prev})
	switch {
	case errors.Is(err, store.ErrRoleChanged):
		return httpapi.Conflict("role_changed", "A role changed meanwhile. Reload and try again.")
	case errors.Is(err, store.ErrInvalid):
		return httpapi.Conflict("owner", "Hand ownership over to someone else instead.")
	case err != nil:
		return err
	}
	h.audit(r, "admin.user.role", target.Email, map[string]any{"from": prev, "to": role})
	evs := []events.Event{{Type: store.EventRoleChanged, UserID: target.ID, Data: store.RoleChange{Role: role, Previous: prev}}}
	if role == store.RoleOwner {
		// The handover: the previous owner (the actor) is admin now.
		h.audit(r, "admin.user.role", actor.Email, map[string]any{"from": store.RoleOwner, "to": store.RoleAdmin})
		evs = append(evs, events.Event{Type: store.EventRoleChanged, UserID: actor.ID, Data: store.RoleChange{Role: store.RoleAdmin, Previous: store.RoleOwner}})
	}
	if h.a.Bus != nil {
		h.a.Bus.Publish(evs...)
	}
	httpapi.JSON(w, http.StatusOK, store.RoleChange{Role: role, Previous: prev})
	return nil
}

// signatureRequired is the 409 for a role without the required signatures:
// the message names the documents, and fields.documents lists them for the
// app's own words ("Title (v2); Other (v1)").
func signatureRequired(who string, missing []*store.SignDocument) error {
	titles := strings.Join(signDocTitles(missing), "; ")
	e := httpapi.Conflict("signature_required", "Before getting a team role, "+who+
		" must sign, and the owner countersign, the current version of: "+titles+".")
	e.Fields = map[string]string{"documents": titles}
	return e
}

func signDocTitles(docs []*store.SignDocument) []string {
	out := make([]string, 0, len(docs))
	for _, d := range docs {
		out = append(out, d.Title+" (v"+strconv.Itoa(d.Version)+")")
	}
	return out
}
