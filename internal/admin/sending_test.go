package admin_test

import (
	"context"
	"net/http"
	"strconv"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/outbound/sendpool"
	"uplancemail/internal/store"
)

type sending struct {
	Pool          *string  `json:"pool"`
	TierPool      string   `json:"tierPool"`
	EffectivePool string   `json:"effectivePool"`
	Trusted       bool     `json:"trusted"`
	Unsubscribed  int64    `json:"unsubscribed"`
	Undeliverable int64    `json:"undeliverable"`
	Pools         []string `json:"pools"`
}

// The sending pool and the trusted-sender flag are the administrators',
// audited, and follow the rank rules: never on one's own account (except
// the owner's), never on someone of the same or a higher rank.
func TestSendingPoolAndTrustedFlag(t *testing.T) {
	env := apptest.Start(t, apptest.WithEnv(sendpool.Env, "bulk=192.0.2.57/out1.example.net"))
	ctx := context.Background()
	env.Domain("uplance.test")
	env.Admin("root@uplance.test", pw)
	ann := env.User("ann@uplance.test", pw)
	other := env.Admin("other@uplance.test", pw)
	mod := env.User("mod@uplance.test", pw)
	boss := env.User("boss@uplance.test", pw)
	setRole(t, env, mod, store.RoleModerator)
	setRole(t, env, boss, store.RoleOwner)
	root := env.Login("root@uplance.test", pw)
	annURL := "/api/admin/users/" + strconv.FormatInt(ann.ID, 10)

	detail := func() sending {
		t.Helper()
		var d struct {
			Sending sending `json:"sending"`
		}
		if code := root.Get(annURL, &d); code != http.StatusOK {
			t.Fatalf("detail: HTTP %d", code)
		}
		return d.Sending
	}
	if s := detail(); s.Pool != nil || s.EffectivePool != "" || s.Trusted || len(s.Pools) != 1 || s.Pools[0] != "bulk" {
		t.Fatalf("defaults: %+v", s)
	}
	if code := root.Patch(annURL, map[string]any{"sendPool": "bulk", "trustedSender": true}, nil); code != http.StatusOK {
		t.Fatalf("set: HTTP %d", code)
	}
	if s := detail(); s.Pool == nil || *s.Pool != "bulk" || s.EffectivePool != "bulk" || !s.Trusted {
		t.Fatalf("after set: %+v", s)
	}
	var n int
	env.App.Store.Reader().QueryRow(`SELECT count(*) FROM audit_log WHERE action IN ('admin.user.send_pool', 'admin.user.trusted_sender')`).Scan(&n)
	if n != 2 {
		t.Fatalf("%d audit entries", n)
	}
	// Other fields keep the pool; null hands it back to the tier, "" pins the main address.
	if code := root.Patch(annURL, map[string]any{"displayName": "Ann"}, nil); code != http.StatusOK || detail().Pool == nil {
		t.Fatalf("an unrelated change dropped the pool (HTTP %d)", code)
	}
	if code := root.Patch(annURL, map[string]any{"sendPool": nil}, nil); code != http.StatusOK || detail().Pool != nil {
		t.Fatalf("null: HTTP %d %+v", code, detail())
	}
	if code := root.Patch(annURL, map[string]any{"sendPool": "nope"}, nil); code != http.StatusUnprocessableEntity {
		t.Errorf("unknown pool: HTTP %d", code)
	}
	if code := root.Patch(annURL, map[string]any{"sendPool": 7}, nil); code != http.StatusUnprocessableEntity {
		t.Errorf("not a string: HTTP %d", code)
	}

	// Moderators suspend, but do not touch sending.
	m := env.Login("mod@uplance.test", pw)
	if code := m.Patch(annURL, map[string]any{"trustedSender": false}, nil); code != http.StatusForbidden {
		t.Errorf("moderator: HTTP %d", code)
	}
	// Not on oneself, not on a peer.
	if code := root.Patch("/api/admin/users/"+strconv.FormatInt(other.ID, 10), map[string]any{"trustedSender": true}, nil); code != http.StatusForbidden {
		t.Errorf("another admin: HTTP %d", code)
	}
	rootUser, err := env.App.Store.UserByEmail(ctx, "root@uplance.test")
	if err != nil {
		t.Fatal(err)
	}
	if code := root.Patch("/api/admin/users/"+strconv.FormatInt(rootUser.ID, 10), map[string]any{"sendPool": "bulk"}, nil); code != http.StatusForbidden {
		t.Errorf("own account as admin: HTTP %d", code)
	}
	// The owner may set it on everyone, also on their own account.
	b := env.Login("boss@uplance.test", pw)
	if code := b.Patch("/api/admin/users/"+strconv.FormatInt(boss.ID, 10), map[string]any{"trustedSender": true}, nil); code != http.StatusOK {
		t.Errorf("owner on their own account: HTTP %d", code)
	}
	if pol, _ := env.App.Store.SendPolicy(ctx, boss.ID); !pol.Trusted {
		t.Error("owner flag not stored")
	}
	// A team member's pool, pool limits and flag are the owner's, even for
	// an admin who outranks the member.
	modURL := "/api/admin/users/" + strconv.FormatInt(mod.ID, 10)
	for _, body := range []map[string]any{{"sendPool": "bulk"}, {"trustedSender": true}, {"poolSendLimits": map[string]any{"perDay": 5000}}} {
		var e apptest.APIError
		if code := root.Do(http.MethodPatch, modURL, body, nil, &e); code != http.StatusForbidden || e.Error.Code != "owner_only" {
			t.Errorf("admin on a moderator %v: HTTP %d %s", body, code, e.Error.Code)
		}
		if code := b.Patch(modURL, body, nil); code != http.StatusOK {
			t.Errorf("owner on a moderator %v: HTTP %d", body, code)
		}
	}
	// Pool limits of a customer: admin; null = the normal limits.
	if code := root.Patch(annURL, map[string]any{"poolSendLimits": map[string]any{"perHour": 500, "perDay": 5000}}, nil); code != http.StatusOK {
		t.Fatalf("pool limits: HTTP %d", code)
	}
	var d struct {
		Sending struct {
			PoolLimits struct {
				SendPerHour, SendPerDay int64
				OwnSendPerDay           *int64
			} `json:"poolLimits"`
			OwnerOnly bool `json:"ownerOnly"`
		} `json:"sending"`
	}
	root.Get(annURL, &d)
	if d.Sending.PoolLimits.SendPerHour != 500 || d.Sending.PoolLimits.SendPerDay != 5000 || d.Sending.OwnerOnly {
		t.Fatalf("pool limits: %+v", d.Sending)
	}
	if l, _ := env.App.Store.UserLimits(ctx, ann.ID); l.SendPerDay != 500 {
		t.Fatalf("normal limits changed: %+v", l)
	}
	root.Get(modURL, &d)
	if !d.Sending.OwnerOnly {
		t.Error("moderator account not marked owner-only")
	}

	// A tier's pool reaches its users whose own setting is null; it is the
	// owner's to change.
	var tiers struct {
		Items []struct {
			ID       int64  `json:"id"`
			Name     string `json:"name"`
			SendPool string `json:"sendPool"`
		} `json:"items"`
	}
	root.Get("/api/admin/tiers", &tiers)
	free := tiers.Items[0]
	body := map[string]any{"name": free.Name, "isDefault": true, "quotaBytes": 0, "sendPerHour": -1, "sendPerDay": -1, "maxRcpts": -1,
		"maxDomains": -1, "maxAliases": -1, "maxMailboxes": -1, "sendPool": "bulk"}
	var saved struct {
		SendPool string `json:"sendPool"`
	}
	var e apptest.APIError
	if code := root.Do(http.MethodPut, "/api/admin/tiers/"+strconv.FormatInt(free.ID, 10), body, nil, &e); code != http.StatusForbidden || e.Error.Code != "owner_only" {
		t.Fatalf("tier pool by an admin: HTTP %d %s", code, e.Error.Code)
	}
	if code := b.Put("/api/admin/tiers/"+strconv.FormatInt(free.ID, 10), body, &saved); code != http.StatusOK || saved.SendPool != "bulk" {
		t.Fatalf("tier pool: HTTP %d %+v", code, saved)
	}
	// An admin may still save the tier with its pool unchanged.
	if code := root.Put("/api/admin/tiers/"+strconv.FormatInt(free.ID, 10), body, &saved); code != http.StatusOK || saved.SendPool != "bulk" {
		t.Fatalf("unchanged tier pool by an admin: HTTP %d %+v", code, saved)
	}
	if s := detail(); s.TierPool != "bulk" || s.EffectivePool != "bulk" || s.Pool != nil {
		t.Fatalf("tier pool on the user: %+v", s)
	}
	delete(body, "sendPool") // older clients keep it
	if code := root.Put("/api/admin/tiers/"+strconv.FormatInt(free.ID, 10), body, &saved); code != http.StatusOK || saved.SendPool != "bulk" {
		t.Fatalf("tier save without the field: HTTP %d %+v", code, saved)
	}
	body["sendPool"] = "nope"
	if code := root.Put("/api/admin/tiers/"+strconv.FormatInt(free.ID, 10), body, nil); code != http.StatusUnprocessableEntity {
		t.Errorf("unknown tier pool: HTTP %d", code)
	}
}
