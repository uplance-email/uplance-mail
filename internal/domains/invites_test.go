package domains_test

import (
	"context"
	"fmt"
	"net/http"
	"reflect"
	"strconv"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/domains"
	"uplancemail/internal/store"
)

type inviteDTO struct {
	ID        int64  `json:"id"`
	Email     string `json:"email"`
	InvitedBy string `json:"invitedBy"`
	ExpiresAt string `json:"expiresAt"`
}

func pendingInvites(t *testing.T, c *apptest.Client, id int64) []inviteDTO {
	t.Helper()
	var page struct {
		Items []inviteDTO `json:"items"`
	}
	if code := c.Get(path(id, "/admins/invites"), &page); code != http.StatusOK {
		t.Fatalf("pending invites: HTTP %d", code)
	}
	return page.Items
}

func invitePath(id int64, action string) string {
	return "/api/domains/invites/" + strconv.FormatInt(id, 10) + "/" + action
}

// Inviting answers alike for every address; only an eligible account is
// bound to its invitation, and only that account can accept it.
func TestAdminInviteSameAnswerAndBinding(t *testing.T) {
	s := start(t)
	ctx := context.Background()
	st := s.env.App.Store
	d := s.addVerified(t, "invite.example")
	s.env.Admin("root@uplance.test", pw)
	s.env.User("sus@uplance.test", pw)
	sus, _ := st.UserByEmail(ctx, "sus@uplance.test")
	suspended := store.UserSuspended
	if err := st.UpdateUser(ctx, sus.ID, store.UserUpdate{Status: &suspended}); err != nil {
		t.Fatal(err)
	}
	s.env.User("bob@uplance.test", pw)
	bob := s.env.Login("bob@uplance.test", pw)
	bobU, _ := st.UserByEmail(ctx, "bob@uplance.test")
	s.env.User("carl@uplance.test", pw)
	carl := s.env.Login("carl@uplance.test", pw)
	root := s.env.Login("root@uplance.test", pw)

	var shape map[string]bool
	for _, addr := range []string{"nobody@uplance.test", "root@uplance.test", "sus@uplance.test", "Bob@uplance.test"} {
		var out map[string]any
		var e apptest.APIError
		wantCode(t, "invite "+addr, s.c.Do(http.MethodPost, path(d.ID, "/admins"), map[string]string{"email": addr}, &out, &e), http.StatusAccepted)
		keys := map[string]bool{}
		for k := range out {
			keys[k] = true
		}
		if shape == nil {
			shape = keys
		} else if !reflect.DeepEqual(keys, shape) {
			t.Fatalf("%s answered differently: %v vs %v", addr, keys, shape)
		}
	}
	if auditCount(t, st, "domain.admin.invite") != 4 {
		t.Fatal("invitations not audited")
	}
	// The inviter sees every address typed, eligible or not.
	if got := pendingInvites(t, s.c, d.ID); len(got) != 4 || got[0].Email != "bob@uplance.test" || got[0].InvitedBy != "ann@uplance.test" || got[0].ExpiresAt == "" {
		t.Fatalf("pending: %+v", got)
	}
	// Nobody is an administrator yet.
	if ok, _ := domains.IsDomainAdmin(ctx, st, d.ID, bobU.ID); ok {
		t.Fatal("invited before accepting is an administrator")
	}
	wantCode(t, "bob before accepting", bob.Get(path(d.ID, "/mailboxes"), nil), http.StatusNotFound)
	// Only the eligible account sees an invitation.
	if got := myInvites(t, root); len(got) != 0 {
		t.Fatalf("server admin got an invitation: %+v", got)
	}
	var bound int
	if err := st.Reader().QueryRow(`SELECT count(*) FROM domains_admin_invites WHERE user_id IS NOT NULL`).Scan(&bound); err != nil || bound != 1 {
		t.Fatalf("bound invitations %d %v", bound, err)
	}
	mine := myInvites(t, bob)
	if len(mine) != 1 || mine[0].Domain != "invite.example" {
		t.Fatalf("bob's invitations: %+v", mine)
	}
	// Someone else cannot accept or decline it, and no id of an unbound one works.
	var e apptest.APIError
	wantCode(t, "carl accepts bob's", carl.Do(http.MethodPost, invitePath(mine[0].ID, "accept"), nil, nil, &e), http.StatusNotFound)
	wantCode(t, "carl declines bob's", carl.Do(http.MethodPost, invitePath(mine[0].ID, "decline"), nil, nil, &e), http.StatusNotFound)
	for _, v := range pendingInvites(t, s.c, d.ID) {
		if v.Email != "bob@uplance.test" {
			wantCode(t, "bob accepts "+v.Email, bob.Do(http.MethodPost, invitePath(v.ID, "accept"), nil, nil, &e), http.StatusNotFound)
		}
	}
	// The right account accepts.
	wantCode(t, "bob accepts", bob.Post(invitePath(mine[0].ID, "accept"), nil, nil), http.StatusOK)
	if ok, _ := domains.IsDomainAdmin(ctx, st, d.ID, bobU.ID); !ok {
		t.Fatal("accepted, but not an administrator")
	}
	if auditCount(t, st, "domain.admin.add") != 1 {
		t.Fatal("acceptance not audited")
	}
	wantCode(t, "bob after accepting", bob.Get(path(d.ID, "/mailboxes"), nil), http.StatusOK)
	wantCode(t, "accept twice", bob.Do(http.MethodPost, invitePath(mine[0].ID, "accept"), nil, nil, &e), http.StatusNotFound)
	if got := pendingInvites(t, s.c, d.ID); len(got) != 3 {
		t.Fatalf("pending after accept: %+v", got)
	}
	// Administrators neither see nor revoke invitations.
	wantCode(t, "admin lists invites", bob.Do(http.MethodGet, path(d.ID, "/admins/invites"), nil, nil, &e), http.StatusForbidden)
	// An administrator already: refused, as before.
	wantCode(t, "invite bob again", s.c.Do(http.MethodPost, path(d.ID, "/admins"), map[string]string{"email": "bob@uplance.test"}, nil, &e), http.StatusConflict)
}

// Declining deletes the invitation; the owner revokes; invitations expire.
func TestAdminInviteDeclineRevokeExpire(t *testing.T) {
	s := start(t)
	ctx := context.Background()
	st := s.env.App.Store
	d := s.addVerified(t, "life.example")
	s.env.User("bob@uplance.test", pw)
	bob := s.env.Login("bob@uplance.test", pw)
	bobU, _ := st.UserByEmail(ctx, "bob@uplance.test")
	var e apptest.APIError

	// Decline.
	wantCode(t, "invite", s.c.Post(path(d.ID, "/admins"), map[string]string{"email": "bob@uplance.test"}, nil), http.StatusAccepted)
	mine := myInvites(t, bob)
	if len(mine) != 1 {
		t.Fatalf("invitations: %+v", mine)
	}
	wantCode(t, "decline", bob.Post(invitePath(mine[0].ID, "decline"), nil, nil), http.StatusNoContent)
	if len(myInvites(t, bob)) != 0 || len(pendingInvites(t, s.c, d.ID)) != 0 {
		t.Fatal("declined invitation kept")
	}
	wantCode(t, "accept after decline", bob.Do(http.MethodPost, invitePath(mine[0].ID, "accept"), nil, nil, &e), http.StatusNotFound)
	if auditCount(t, st, "domain.admin.invite.decline") != 1 {
		t.Fatal("decline not audited")
	}

	// Revoke.
	wantCode(t, "invite again", s.c.Post(path(d.ID, "/admins"), map[string]string{"email": "bob@uplance.test"}, nil), http.StatusAccepted)
	mine = myInvites(t, bob)
	p := pendingInvites(t, s.c, d.ID)
	if len(mine) != 1 || len(p) != 1 {
		t.Fatalf("invitations: %+v %+v", mine, p)
	}
	wantCode(t, "bob revokes", bob.Do(http.MethodDelete, path(d.ID, "/admins/invites/"+strconv.FormatInt(p[0].ID, 10)), nil, nil, &e), http.StatusNotFound)
	wantCode(t, "revoke", s.c.Delete(path(d.ID, "/admins/invites/"+strconv.FormatInt(p[0].ID, 10))), http.StatusNoContent)
	wantCode(t, "revoke twice", s.c.Do(http.MethodDelete, path(d.ID, "/admins/invites/"+strconv.FormatInt(p[0].ID, 10)), nil, nil, &e), http.StatusNotFound)
	wantCode(t, "accept revoked", bob.Do(http.MethodPost, invitePath(mine[0].ID, "accept"), nil, nil, &e), http.StatusNotFound)
	if auditCount(t, st, "domain.admin.invite.revoke") != 1 {
		t.Fatal("revoke not audited")
	}

	// Expiry: after seven days nothing is left to accept.
	wantCode(t, "invite a third time", s.c.Post(path(d.ID, "/admins"), map[string]string{"email": "bob@uplance.test"}, nil), http.StatusAccepted)
	mine = myInvites(t, bob)
	domains.SetNow(func() time.Time { return time.Now().Add(7*24*time.Hour + time.Minute) })
	t.Cleanup(func() { domains.SetNow(time.Now) })
	if len(myInvites(t, bob)) != 0 || len(pendingInvites(t, s.c, d.ID)) != 0 {
		t.Fatal("expired invitation still listed")
	}
	wantCode(t, "accept expired", bob.Do(http.MethodPost, invitePath(mine[0].ID, "accept"), nil, nil, &e), http.StatusNotFound)
	if ok, _ := domains.IsDomainAdmin(ctx, st, d.ID, bobU.ID); ok {
		t.Fatal("expired invitation granted")
	}
	// Inviting again renews it.
	wantCode(t, "renew", s.c.Post(path(d.ID, "/admins"), map[string]string{"email": "bob@uplance.test"}, nil), http.StatusAccepted)
	if mine = myInvites(t, bob); len(mine) != 1 {
		t.Fatalf("renewed: %+v", mine)
	}
	wantCode(t, "accept renewed", bob.Post(invitePath(mine[0].ID, "accept"), nil, nil), http.StatusOK)
}

// Pending invitations count towards the 50 administrators; the hourly
// limit applies to every invitation, eligible or not.
func TestAdminInviteCapAndRateLimit(t *testing.T) {
	s := start(t)
	ctx := context.Background()
	st := s.env.App.Store
	d := s.addVerified(t, "cap.example")
	s.env.User("bob@uplance.test", pw)
	bob := s.env.Login("bob@uplance.test", pw)
	grantVia(t, s.c, bob, d.ID, "bob@uplance.test") // 1 active, 1 of 20 per hour
	// 48 pending ones (as if sent earlier).
	if err := st.Write(ctx, func(tx *store.Tx) error {
		for i := 0; i < 48; i++ {
			if _, err := tx.ExecContext(ctx, `INSERT INTO domains_admin_invites (domain_id, email, invited_by, created_at, expires_at) VALUES (?, ?, 0, ?, ?)`,
				d.ID, fmt.Sprintf("p%d@uplance.test", i), tx.Now(), time.Now().Add(time.Hour).UnixMilli()); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var e apptest.APIError
	wantCode(t, "50th", s.c.Post(path(d.ID, "/admins"), map[string]string{"email": "last@uplance.test"}, nil), http.StatusAccepted)
	if code := s.c.Do(http.MethodPost, path(d.ID, "/admins"), map[string]string{"email": "over@uplance.test"}, nil, &e); code != http.StatusConflict || e.Error.Code != "limit_reached" {
		t.Fatalf("51st: HTTP %d %+v", code, e)
	}
	// Renewing a pending one adds nothing.
	wantCode(t, "renew at the cap", s.c.Post(path(d.ID, "/admins"), map[string]string{"email": "p1@uplance.test"}, nil), http.StatusAccepted)

	// 4 counted so far (grant, 50th, 51st, renewal); the 21st is refused.
	other := s.addVerified(t, "rate.example")
	for i := 4; i < 20; i++ {
		wantCode(t, "invite", s.c.Post(path(other.ID, "/admins"), map[string]string{"email": "x" + strconv.Itoa(i) + "@uplance.test"}, nil), http.StatusAccepted)
	}
	wantCode(t, "over the limit", s.c.Do(http.MethodPost, path(other.ID, "/admins"), map[string]string{"email": "y@uplance.test"}, nil, &e), http.StatusTooManyRequests)
	s.env.User("fred@uplance.test", pw)
	wantCode(t, "eligible over the limit", s.c.Do(http.MethodPost, path(other.ID, "/admins"), map[string]string{"email": "fred@uplance.test"}, nil, &e), http.StatusTooManyRequests)
}
