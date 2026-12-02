package outbound

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/auth"
	"uplancemail/internal/store"
)

// Held mail is moderation work (store/staff.go): every moderator, admin and
// owner is told live and may decide; support and customers are not.
func TestModeratorsReviewHeldMail(t *testing.T) {
	h := setup(t, nil)
	ctx := context.Background()
	h.env.Admin("root@example.test", pw)
	mod := h.env.User("mod@example.test", pw)
	sup := h.env.User("sup@example.test", pw)
	for u, role := range map[*store.User]string{mod: store.RoleModerator, sup: store.RoleSupport} {
		if _, err := h.st.SetStaffRole(ctx, u.ID, role); err != nil {
			t.Fatal(err)
		}
	}
	modSub := h.env.App.Bus.Subscribe(mod.ID, 16)
	defer modSub.Close()
	supSub := h.env.App.Bus.Subscribe(sup.ID, 16)
	defer supSub.Close()
	h.spamSet(func(s *SpamSettings) { s.BlockLimit = 0 })

	var ids []int64
	err := h.st.Write(ctx, func(tx *store.Tx) error {
		var err error
		ids, err = moderatorIDs(ctx, tx, 0)
		return err
	})
	if err != nil || len(ids) != 2 {
		t.Fatalf("moderatorIDs = %v, %v (want root and mod)", ids, err)
	}

	rec, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, holdMsg("alice@example.test"))
	if err != nil || h.hold(rec.ID) != "held" {
		t.Fatalf("held: %v %q", err, h.hold(rec.ID))
	}
	waitEvent(t, modSub, EventHeld)
	time.Sleep(100 * time.Millisecond)
	select {
	case ev := <-supSub.C:
		t.Fatalf("support got %s", ev.Type)
	default:
	}

	m := h.env.Login("mod@example.test", pw)
	var page struct{ Items []SpamEntryDTO }
	if s := m.Get("/api/admin/outbound/spam/held", &page); s != 200 || len(page.Items) != 1 {
		t.Fatalf("held list as moderator: %d %+v", s, page)
	}
	if s := m.Get("/api/admin/outbound/spam/settings", nil); s != 403 {
		t.Errorf("spam settings as moderator: %d", s)
	}
	if s := h.env.Login("sup@example.test", pw).Get("/api/admin/outbound/spam/held", nil); s != 403 {
		t.Errorf("held list as support: %d", s)
	}
	if s := m.Post(fmt.Sprintf("/api/admin/outbound/spam/held/%d/approve", rec.ID), nil, nil); s != 204 {
		t.Fatalf("approve as moderator: %d", s)
	}
	waitFor(t, "delivery", func() bool { return len(h.mx.received()) == 1 })
}

// Held and queued mail follow the ranks: nobody decides on their own mail
// or a colleague's or superior's; mail from a hide-my-email alias names no
// account, so it stays with every other moderator and only its own user is
// refused (nothing tells whose alias it is).
func TestHeldMailFollowsRanks(t *testing.T) {
	h := setup(t, nil)
	ctx := context.Background()
	h.env.Admin("root@example.test", pw)
	mod := h.env.User("mod@example.test", pw)
	alias := h.newAlias() // alice's
	for _, id := range []int64{mod.ID, h.alice.ID} {
		if _, err := h.st.SetStaffRole(ctx, id, store.RoleModerator); err != nil {
			t.Fatal(err)
		}
	}
	h.spamSet(func(s *SpamSettings) { s.BlockLimit = 0 })
	own, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, holdMsg("alice@example.test"))
	if err != nil || h.hold(own.ID) != "held" {
		t.Fatalf("own held: %v %q", err, h.hold(own.ID))
	}
	hidden, err := h.aliasSubmit(alias, holdMsg(alias))
	if err != nil || h.hold(hidden.ID) != "held" {
		t.Fatalf("alias held: %v %q", err, h.hold(hidden.ID))
	}
	asAlice, asMod, root := h.env.Login("alice@example.test", pw), h.env.Login("mod@example.test", pw), h.env.Login("root@example.test", pw)
	ids := func(c *apptest.Client, path string) []int64 {
		t.Helper()
		var page struct {
			Items []struct {
				ID      int64  `json:"id"`
				QueueID int64  `json:"queueId"`
				UserID  int64  `json:"userId"`
				Source  string `json:"source"`
			} `json:"items"`
		}
		if s := c.Get(path, &page); s != 200 {
			t.Fatalf("GET %s: %d", path, s)
		}
		var out []int64
		for _, x := range page.Items {
			if x.Source == "notice" {
				continue // the senders' held-mail notices (system mail)
			}
			id := x.QueueID
			if path == "/api/admin/outbound/queue" {
				id = x.ID
			}
			if id == hidden.ID && x.UserID != 0 {
				t.Errorf("%s names the alias owner: %+v", path, x)
			}
			out = append(out, id)
		}
		slices.Sort(out)
		return out
	}
	for _, p := range []string{"/api/admin/outbound/spam/held", "/api/admin/outbound/queue", "/api/admin/outbound/spam/log"} {
		if got := ids(asAlice, p); len(got) != 0 {
			t.Errorf("alice's own mail in %s: %v", p, got)
		}
		if got := ids(asMod, p); fmt.Sprint(got) != fmt.Sprint([]int64{hidden.ID}) {
			t.Errorf("moderator's %s: %v, want only the alias mail %d", p, got, hidden.ID)
		}
		if got := ids(root, p); fmt.Sprint(got) != fmt.Sprint([]int64{own.ID, hidden.ID}) {
			t.Errorf("admin's %s: %v", p, got)
		}
	}
	// Out of scope answers 404 like a missing row (probing ids tells
	// nothing); only one's own alias mail, which the list shows, says 403.
	refused := func(c *apptest.Client, who string, id int64, status int, code string) {
		t.Helper()
		for _, req := range []struct{ method, path string }{
			{"GET", fmt.Sprintf("/api/admin/outbound/spam/held/%d", id)},
			{"POST", fmt.Sprintf("/api/admin/outbound/spam/held/%d/approve", id)},
			{"POST", fmt.Sprintf("/api/admin/outbound/spam/held/%d/reject", id)},
			{"GET", fmt.Sprintf("/api/admin/outbound/queue/%d", id)},
			{"POST", fmt.Sprintf("/api/admin/outbound/queue/%d/retry", id)},
			{"DELETE", fmt.Sprintf("/api/admin/outbound/queue/%d", id)},
		} {
			var e apptest.APIError
			if s := c.Do(req.method, req.path, nil, nil, &e); s != status || e.Error.Code != code {
				t.Errorf("%s %s %s: %d %+v", who, req.method, req.path, s, e)
			}
		}
	}
	refused(asAlice, "alice (own)", own.ID, 404, "not_found")
	refused(asAlice, "alice (own alias)", hidden.ID, 403, "rank")
	refused(asMod, "moderator (a colleague's)", own.ID, 404, "not_found")
	if h.hold(own.ID) != "held" || h.hold(hidden.ID) != "held" {
		t.Fatal("a refused decision went through")
	}
	if s := asMod.Post(fmt.Sprintf("/api/admin/outbound/spam/held/%d/approve", hidden.ID), nil, nil); s != 204 {
		t.Errorf("moderator approves the alias mail: %d", s)
	}
	if s := root.Post(fmt.Sprintf("/api/admin/outbound/spam/held/%d/approve", own.ID), nil, nil); s != 204 {
		t.Errorf("admin approves the moderator's mail: %d", s)
	}
}

// While two-factor sign-in is required for staff, the moderation events go
// only to those who have it: the others are kept out of the routes that
// show the mail.
func TestModerationEventsNeedTwoFactor(t *testing.T) {
	h := setup(t, nil)
	ctx := context.Background()
	root := h.env.Admin("root@example.test", pw)
	mod := h.env.User("mod@example.test", pw)
	if _, err := h.st.SetStaffRole(ctx, mod.ID, store.RoleModerator); err != nil {
		t.Fatal(err)
	}
	mods := func() []int64 {
		t.Helper()
		var ids []int64
		if err := h.st.Write(ctx, func(tx *store.Tx) error {
			var err error
			ids, err = moderatorIDs(ctx, tx, 0)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		slices.Sort(ids)
		return ids
	}
	if got := mods(); len(got) != 2 {
		t.Fatalf("setting off: %v", got)
	}
	if err := h.st.SetSetting(ctx, auth.SettingRequireAdminMFA, "1"); err != nil {
		t.Fatal(err)
	}
	if got := mods(); len(got) != 0 {
		t.Fatalf("nobody has 2FA: %v", got)
	}
	if err := h.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO auth_totp (user_id, secret, confirmed_at, created_at) VALUES (?, 'JBSWY3DPEHPK3PXP', 1, 1)`, mod.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := mods(); fmt.Sprint(got) != fmt.Sprint([]int64{mod.ID}) {
		t.Fatalf("only the moderator has 2FA: %v", got)
	}
	modSub, rootSub := h.env.App.Bus.Subscribe(mod.ID, 16), h.env.App.Bus.Subscribe(root.ID, 16)
	defer modSub.Close()
	defer rootSub.Close()
	h.spamSet(func(s *SpamSettings) { s.BlockLimit = 0 })
	if _, err := h.userSubmit("alice@example.test", []string{"x@remote.test"}, holdMsg("alice@example.test")); err != nil {
		t.Fatal(err)
	}
	waitEvent(t, modSub, EventHeld)
	time.Sleep(100 * time.Millisecond)
	select {
	case ev := <-rootSub.C:
		t.Fatalf("the admin without 2FA got %s", ev.Type)
	default:
	}
}

// The flag and suspension lists show a viewer only accounts they may act
// on: a moderator does not see an administrator's flag or suspension.
func TestFlagAndSuspensionListsFollowRanks(t *testing.T) {
	h := setup(t, nil)
	ctx := context.Background()
	root := h.env.Admin("root@example.test", pw)
	mod := h.env.User("mod@example.test", pw)
	cust := h.env.User("cust@example.test", pw)
	if _, err := h.st.SetStaffRole(ctx, mod.ID, store.RoleModerator); err != nil {
		t.Fatal(err)
	}
	err := h.st.Write(ctx, func(tx *store.Tx) error {
		for _, u := range []*store.User{root, cust} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO outbound_flags (user_id, reason, flagged_at) VALUES (?, 'bounces', 1)`, u.ID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO outbound_spam_suspensions (user_id, reason, suspended_at) VALUES (?, 'spam', 1)`, u.ID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	emails := func(c *apptest.Client, path string) []string {
		t.Helper()
		var raw json.RawMessage
		if s := c.Get(path, &raw); s != 200 {
			t.Fatalf("%s: %d", path, s)
		}
		type row struct {
			Email string `json:"email"`
		}
		var rows []row
		if json.Unmarshal(raw, &rows) != nil {
			var page struct{ Items []row }
			if err := json.Unmarshal(raw, &page); err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			rows = page.Items
		}
		var out []string
		for _, r := range rows {
			out = append(out, r.Email)
		}
		slices.Sort(out)
		return out
	}
	m, a := h.env.Login("mod@example.test", pw), h.env.Login("root@example.test", pw)
	for _, path := range []string{"/api/admin/outbound/flags", "/api/admin/outbound/spam/suspensions"} {
		if got := emails(m, path); !slices.Equal(got, []string{"cust@example.test"}) {
			t.Errorf("moderator %s: %v", path, got)
		}
		if got := emails(a, path); !slices.Equal(got, []string{"cust@example.test"}) {
			t.Errorf("admin %s (own row hidden too): %v", path, got)
		}
	}
}

// Moderation events about an account go only to staff who may act on it:
// the owner always, the others only below their own rank.
func TestModerationEventsFollowRanks(t *testing.T) {
	h := setup(t, nil)
	ctx := context.Background()
	owner := h.env.Admin("owner@example.test", pw)
	admin := h.env.Admin("admin@example.test", pw)
	mod := h.env.User("mod@example.test", pw)
	cust := h.env.User("cust@example.test", pw)
	for u, role := range map[*store.User]string{owner: store.RoleOwner, mod: store.RoleModerator} {
		if _, err := h.st.SetStaffRole(ctx, u.ID, role); err != nil {
			t.Fatal(err)
		}
	}
	told := func(about int64) []int64 {
		t.Helper()
		var ids []int64
		err := h.st.Write(ctx, func(tx *store.Tx) error {
			var err error
			ids, err = moderatorIDs(ctx, tx, about)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(ids)
		return ids
	}
	all := []int64{owner.ID, admin.ID, mod.ID}
	slices.Sort(all)
	for name, c := range map[string]struct {
		about int64
		want  []int64
	}{
		"nobody (alias)": {0, all},
		"a customer":     {cust.ID, all},
		"the moderator":  {mod.ID, []int64{owner.ID, admin.ID}},
		"the admin":      {admin.ID, []int64{owner.ID}},
		"the owner":      {owner.ID, []int64{owner.ID}},
	} {
		want := slices.Clone(c.want)
		slices.Sort(want)
		if got := told(c.about); !slices.Equal(got, want) {
			t.Errorf("%s: told %v, want %v", name, got, want)
		}
	}
}
