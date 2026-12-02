package support_test

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	_ "uplancemail/internal/admin" // the role API (PUT /api/admin/users/{id}/role)
	"uplancemail/internal/apptest"
	"uplancemail/internal/auth"
	"uplancemail/internal/store"
	"uplancemail/internal/support"
)

// setRole gives the account a team role in the store (as the CLI does: no
// event).
func setRole(t *testing.T, f *fixture, email, role string) *store.User {
	t.Helper()
	ctx := context.Background()
	u, err := f.env.App.Store.UserByEmail(ctx, email)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.env.App.Store.SetStaffRole(ctx, u.ID, role); err != nil {
		t.Fatal(err)
	}
	return u
}

// The desk follows the team roles: support, admin and owner work it, a
// moderator does not. Taking the role away closes it at once and puts the
// person's tickets back on the shared list.
func TestDeskFollowsRoles(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	setRole(t, f, "admin@uplance.cloud", store.RoleOwner) // gives every role below
	f.env.User("carl@uplance.cloud", pw)
	carl := setRole(t, f, "carl@uplance.cloud", store.RoleModerator)
	ben, err := f.env.App.Store.UserByEmail(ctx, "ben@uplance.cloud")
	if err != nil {
		t.Fatal(err)
	}
	role := func(u *store.User, r string) {
		t.Helper()
		if st := f.admin.Put(fmt.Sprintf("/api/admin/users/%d/role", u.ID), map[string]string{"role": r}, nil); st != http.StatusOK {
			t.Fatalf("role %s for %s: %d", r, u.Email, st)
		}
	}
	role(ben, store.RoleSupport)

	var mine struct {
		Ticket support.MyTicketDTO `json:"ticket"`
	}
	f.user.Post("/api/support/tickets", map[string]string{"subject": "Hilfe", "message": "Bitte helfen."}, &mine)
	tpath := fmt.Sprintf("/api/admin/support/tickets/%d", mine.Ticket.ID)
	if st := f.admin.Patch(tpath, map[string]any{"assigneeId": ben.ID}, nil); st != http.StatusOK {
		t.Fatalf("assign to support: %d", st)
	}
	var e apptest.APIError
	if st := f.admin.Do(http.MethodPatch, tpath, map[string]any{"assigneeId": carl.ID}, nil, &e); st != http.StatusUnprocessableEntity ||
		e.Error.Fields["assigneeId"] != "not_staff" {
		t.Errorf("assign to a moderator: %d %+v", st, e)
	}
	var team struct {
		Items []support.Person `json:"items"`
	}
	if st := f.other.Get("/api/admin/support/team", &team); st != http.StatusOK || len(team.Items) != 2 {
		t.Fatalf("team (admin and ben): %d %+v", st, team)
	}
	carlC := f.env.Login("carl@uplance.cloud", pw)
	if st := carlC.Get("/api/admin/support/tickets", nil); st != http.StatusForbidden {
		t.Errorf("moderator at the desk: %d", st)
	}
	var list listResp
	if st := f.other.Get("/api/admin/support/tickets?filter=mine", &list); st != http.StatusOK || len(list.Items) != 1 {
		t.Fatalf("ben's tickets: %d %+v", st, list)
	}

	// The role goes: the desk closes, the ticket is nobody's again.
	role(ben, store.RoleNone)
	if st := f.other.Get("/api/admin/support/tickets", nil); st != http.StatusForbidden {
		t.Errorf("desk after the role was taken: %d", st)
	}
	var me struct {
		Staff bool `json:"staff"`
	}
	if f.other.Get("/api/support/me", &me); me.Staff {
		t.Error("me.staff still true")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		var d support.TicketDetail
		f.admin.Get(tpath+"?peek=1", &d)
		if d.Ticket.Assignee == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("ticket still assigned to %+v", d.Ticket.Assignee)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Moving between roles that keep the desk leaves the tickets alone.
	role(carl, store.RoleSupport)
	if st := f.admin.Patch(tpath, map[string]any{"assigneeId": carl.ID}, nil); st != http.StatusOK {
		t.Fatalf("assign to carl: %d", st)
	}
	role(carl, store.RoleAdmin)
	time.Sleep(200 * time.Millisecond) // the event went out; nothing may follow from it
	var d support.TicketDetail
	if f.admin.Get(tpath+"?peek=1", &d); d.Ticket.Assignee == nil || d.Ticket.Assignee.ID != carl.ID {
		t.Errorf("ticket after support → admin: %+v", d.Ticket.Assignee)
	}
	// A change without an event (the CLI) is caught up with by the next one.
	setRole(t, f, "carl@uplance.cloud", store.RoleNone)
	role(ben, store.RoleSupport)
	deadline = time.Now().Add(5 * time.Second)
	for f.admin.Get(tpath+"?peek=1", &d); d.Ticket.Assignee != nil; f.admin.Get(tpath+"?peek=1", &d) {
		if time.Now().After(deadline) {
			t.Fatalf("ticket still assigned to %+v after the sweep", d.Ticket.Assignee)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// While two-factor sign-in is required for staff, support without it
	// does not work the desk.
	if err := f.env.App.Store.SetSetting(ctx, auth.SettingRequireAdminMFA, "1"); err != nil {
		t.Fatal(err)
	}
	if st := f.other.Do(http.MethodGet, "/api/admin/support/tickets", nil, nil, &e); st != http.StatusForbidden || e.Error.Code != "admin_2fa_required" {
		t.Errorf("desk without 2FA: %d %+v", st, e)
	}
	if f.other.Get("/api/support/me", &me); me.Staff {
		t.Error("me.staff true without 2FA")
	}
}

// Migration 0004: the desk's old list becomes the role support; accounts
// with a role keep it.
func TestMigrationStaffRoles(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, store.Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateDomain(ctx, store.CreateDomainParams{Name: "uplance.cloud", Kind: store.DomainPlatform, Verified: true}); err != nil {
		t.Fatal(err)
	}
	users := map[string]*store.User{}
	for _, p := range []store.CreateUserParams{{Email: "desk@uplance.cloud"}, {Email: "root@uplance.cloud", IsAdmin: true},
		{Email: "mod@uplance.cloud", StaffRole: store.RoleModerator}, {Email: "anna@uplance.cloud"}} {
		p.PasswordHash, p.AllowV1 = "x", true
		u, err := st.CreateUser(ctx, p)
		if err != nil {
			t.Fatal(err)
		}
		users[u.Email] = u
	}
	st.Close()
	db, err := sql.Open("sqlite", filepath.Join(dir, "uplancemail.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		// Back to before 0004: later sets are undone too, so they run again after it.
		`DELETE FROM schema_migrations WHERE owner = 'support' AND version >= 4`,
		`DROP INDEX support_tickets_priority`,
		`ALTER TABLE support_tickets DROP COLUMN priority`,
		`ALTER TABLE support_tickets DROP COLUMN lang`,
		fmt.Sprintf(`INSERT INTO support_staff (user_id, added_at) VALUES (%d, 1), (%d, 1), (%d, 1)`,
			users["desk@uplance.cloud"].ID, users["root@uplance.cloud"].ID, users["mod@uplance.cloud"].ID),
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	db.Close()
	if st, err = store.Open(ctx, store.Options{Dir: dir}); err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	want := map[string]string{"desk@uplance.cloud": store.RoleSupport, "root@uplance.cloud": store.RoleAdmin,
		"mod@uplance.cloud": store.RoleModerator, "anna@uplance.cloud": store.RoleNone}
	for email, role := range want {
		u, err := st.UserByID(ctx, users[email].ID)
		if err != nil || u.StaffRole != role {
			t.Errorf("%s: role %q, want %q (%v)", email, u.StaffRole, role, err)
		}
	}
}
