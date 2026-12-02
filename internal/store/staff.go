package store

import (
	"context"
	"errors"
	"fmt"

	"uplancemail/internal/events"
)

// EventRoleChanged is published to a user whose staff role changed (the
// role API in internal/admin; the CLI changes roles without a running
// server, so nothing is published then). Data is RoleChange. Consumers:
// the user's web app (refreshes /api/me), internal/discord (their Discord
// roles), internal/support (unassigns tickets when the desk is gone).
const EventRoleChanged events.Type = "staff.role_changed"

// RoleChange is the payload of EventRoleChanged.
type RoleChange struct {
	Role     string `json:"role"`
	Previous string `json:"previous"`
}

// Staff roles (users.staff_role). Each person on the team has exactly one;
// customers have none.
//
//	owner      everything, and the only one who grants or takes the admin
//	           role and hands ownership over. At most one.
//	admin      everything else: platform domains, settings, backups, news,
//	           users (but not admins or the owner).
//	moderator  abuse and spam: held mail, sending blocks, the outbound
//	           queue and delivery log, forward reviews, suspending accounts.
//	support    the support desk, looking accounts up, and helping a
//	           locked-out customer (password and two-factor reset).
//
// is_admin is kept equal to role admin or owner (the store writes both), so
// the many existing administrator checks mean "admin or owner".
const (
	RoleNone      = ""
	RoleSupport   = "support"
	RoleModerator = "moderator"
	RoleAdmin     = "admin"
	RoleOwner     = "owner"
)

// StaffRoles lists the roles in rising rank.
var StaffRoles = []string{RoleSupport, RoleModerator, RoleAdmin, RoleOwner}

// ValidStaffRole reports whether r is a role (or "" for none).
func ValidStaffRole(r string) bool {
	return r == RoleNone || r == RoleSupport || r == RoleModerator || r == RoleAdmin || r == RoleOwner
}

// StaffRank orders the roles for acting on each other's accounts: support
// and moderator are peers.
func StaffRank(role string) int {
	switch role {
	case RoleOwner:
		return 3
	case RoleAdmin:
		return 2
	case RoleSupport, RoleModerator:
		return 1
	}
	return 0
}

// Perm is what a staff route needs (httpapi.Server.Staff).
type Perm int

const (
	// PermUsers: look accounts up (read only): every staff role.
	PermUsers Perm = iota + 1
	// PermSupport: the support desk and helping customers: support, admin, owner.
	PermSupport
	// PermModerate: abuse and spam: moderator, admin, owner.
	PermModerate
	// PermAdmin: running the platform: admin, owner.
	PermAdmin
	// PermOwner: the team's top: owner.
	PermOwner
)

func (p Perm) String() string {
	switch p {
	case PermUsers:
		return "users"
	case PermSupport:
		return "support"
	case PermModerate:
		return "moderate"
	case PermAdmin:
		return "admin"
	case PermOwner:
		return "owner"
	}
	return "none"
}

// Perms are all permissions, for listing them (/api/me).
var Perms = []Perm{PermUsers, PermSupport, PermModerate, PermAdmin, PermOwner}

// IsStaff reports whether the user has a staff role.
func (u *User) IsStaff() bool { return u.StaffRole != RoleNone }

// Can reports whether the user's role grants p. httpapi hands handlers a
// user without role while two-factor authentication required for staff is
// missing, so Can on UserFrom(ctx) is the effective answer.
func (u *User) Can(p Perm) bool {
	switch u.StaffRole {
	case RoleOwner:
		return true
	case RoleAdmin:
		return p != PermOwner
	case RoleModerator:
		return p == PermUsers || p == PermModerate
	case RoleSupport:
		return p == PermUsers || p == PermSupport
	}
	return false
}

// MayActOn reports whether u may change target's account (suspend, reset a
// password or two-factor, delete, change the role): only a higher rank, and
// never one's own account through staff tools.
func (u *User) MayActOn(target *User) bool {
	return u.ID != target.ID && StaffRank(u.StaffRole) > StaffRank(target.StaffRole)
}

// ErrNoOwner is returned when an action needs the owner and there is none.
var ErrNoOwner = errors.New("store: no owner")

// ErrRoleChanged: a role the caller decided on changed before the write
// (ChangeStaffRole); nothing was changed.
var ErrRoleChanged = errors.New("store: role changed meanwhile")

// RoleGuard pins roles a change was decided on: it applies only while the
// actor still has ActorRole and the target still has TargetRole.
type RoleGuard struct {
	ActorID    int64
	ActorRole  string
	TargetRole string
}

// SetStaffRole sets the user's role and is_admin with it, and returns the
// role before. Making someone owner hands ownership over: the previous
// owner (if any) becomes admin in the same transaction. Taking the owner
// role away any other way is refused (ErrInvalid): there is always the one
// owner once there was one.
func (s *Store) SetStaffRole(ctx context.Context, userID int64, role string) (prev string, err error) {
	return s.setStaffRole(ctx, userID, role, nil)
}

// ChangeStaffRole is SetStaffRole for a change someone asked for: the
// checks of who may do it were made on the roles in g, and the change
// applies only if both are still the same inside the write (else
// ErrRoleChanged). So two changes at once cannot step past the ranks, and
// of two handovers at once only one wins.
func (s *Store) ChangeStaffRole(ctx context.Context, userID int64, role string, g RoleGuard) error {
	_, err := s.setStaffRole(ctx, userID, role, &g)
	return err
}

func (s *Store) setStaffRole(ctx context.Context, userID int64, role string, g *RoleGuard) (prev string, err error) {
	if !ValidStaffRole(role) {
		return "", fmt.Errorf("%w: role %q", ErrInvalid, role)
	}
	err = s.Write(ctx, func(tx *Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT staff_role FROM users WHERE id = ?`, userID).Scan(&prev); err != nil {
			return notFound(err)
		}
		if g != nil {
			var actor string
			if err := tx.QueryRowContext(ctx, `SELECT staff_role FROM users WHERE id = ? AND status = 'active'`, g.ActorID).Scan(&actor); err != nil {
				return ErrRoleChanged
			}
			if actor != g.ActorRole || prev != g.TargetRole {
				return ErrRoleChanged
			}
		}
		if prev == role {
			return nil
		}
		if prev == RoleOwner {
			return fmt.Errorf("%w: hand ownership over to someone else instead", ErrInvalid)
		}
		if role == RoleOwner {
			if _, err := tx.ExecContext(ctx, `UPDATE users SET staff_role = 'admin', is_admin = 1, updated_at = ? WHERE staff_role = 'owner'`, tx.Now()); err != nil {
				return err
			}
		}
		admin := role == RoleAdmin || role == RoleOwner
		return tx.execOne(ctx, `UPDATE users SET staff_role = ?, is_admin = ?, updated_at = ? WHERE id = ?`, role, b2i(admin), tx.Now(), userID)
	})
	return prev, err
}

// Owner returns the owner, or ErrNotFound.
func (s *Store) Owner(ctx context.Context) (*User, error) {
	return scanUser(s.r.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE staff_role = 'owner'`))
}

// StaffUsers returns everyone with a staff role, highest rank first.
func (s *Store) StaffUsers(ctx context.Context) ([]*User, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+userCols+` FROM users WHERE staff_role <> ''
		ORDER BY CASE staff_role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 WHEN 'moderator' THEN 2 ELSE 3 END, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}
