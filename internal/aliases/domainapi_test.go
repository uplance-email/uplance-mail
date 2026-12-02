package aliases_test

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/delivery"
	_ "uplancemail/internal/domains" // the domain address API
	"uplancemail/internal/store"
)

// A delegated administrator of the platform domain listed every
// hide-my-email alias with its owner (GET /api/domains/{id}/aliases), and a
// PUT with their own address rerouted the alias's mail to them
// (verification audit v3, N4). The domain address API does not see hide-my-
// email aliases at all, for global admins neither: only the owner manages
// them, through /api/aliases.
func TestDomainAPIHidesHideMyEmailAliases(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	st := f.env.App.Store
	d, err := st.DomainByName(ctx, "uplance.cloud")
	if err != nil {
		t.Fatal(err)
	}
	ben, err := st.UserByEmail(ctx, "ben@uplance.cloud")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO domains_admins (domain_id, user_id, added_by, created_at) VALUES (?, ?, 0, 0)`, d.ID, ben.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	f.env.Admin("root@uplance.cloud", pw)
	root := f.env.Login("root@uplance.cloud", pw)

	live := f.create(t, f.anna, "shop")
	off := f.create(t, f.anna, "old")
	if st := f.anna.Patch(fmt.Sprintf("/api/aliases/%d", off.ID), map[string]any{"enabled": false}, nil); st != http.StatusOK {
		t.Fatalf("disable: %d", st)
	}
	// An ordinary alias of the domain, which the admins do manage.
	var team struct {
		ID int64 `json:"id"`
	}
	if st := root.Post(fmt.Sprintf("/api/domains/%d/aliases", d.ID), map[string]any{"localPart": "team", "targets": []string{"ben@uplance.cloud"}}, &team); st != http.StatusCreated {
		t.Fatalf("create team@: %d", st)
	}

	base := fmt.Sprintf("/api/domains/%d", d.ID)
	for name, c := range map[string]*apptest.Client{"domain admin": f.ben, "global admin": root} {
		var list struct {
			Items []struct {
				ID      int64    `json:"id"`
				Email   string   `json:"email"`
				Targets []string `json:"targets"`
			} `json:"items"`
		}
		if st := c.Get(base+"/aliases", &list); st != http.StatusOK {
			t.Fatalf("%s: list %d", name, st)
		}
		if len(list.Items) != 1 || list.Items[0].ID != team.ID {
			t.Errorf("%s lists %+v, want team@ only", name, list.Items)
		}
		var dom struct {
			Aliases int64 `json:"aliases"`
		}
		if st := c.Get(base, &dom); st != http.StatusOK || dom.Aliases != 1 {
			t.Errorf("%s: the domain (%d) counts %d aliases, want 1", name, st, dom.Aliases)
		}
		for _, a := range []int64{live.ID, off.ID} {
			p := fmt.Sprintf("%s/aliases/%d", base, a)
			var e apptest.APIError
			if st := c.Do(http.MethodPut, p, map[string]any{"targets": []string{"ben@uplance.cloud"}}, nil, &e); st != http.StatusNotFound {
				t.Errorf("%s: reroute %d: %d %+v", name, a, st, e)
			}
			if st := c.Do(http.MethodPut, p, map[string]any{"enabled": true}, nil, nil); st != http.StatusNotFound {
				t.Errorf("%s: enable %d: %d", name, a, st)
			}
			if st := c.Delete(p); st != http.StatusNotFound {
				t.Errorf("%s: delete %d: %d", name, a, st)
			}
		}
	}
	// Untouched: still anna's, enabled and disabled as she left them.
	l := f.list(t, f.anna)
	if len(l.Items) != 2 || l.Active != 1 {
		t.Fatalf("anna's aliases: %+v", l)
	}
	r, err := f.env.App.Delivery.Resolve(ctx, live.Email)
	if err != nil || len(r.Users) != 1 || r.Users[0] != f.annaU.ID || len(r.External) != 0 {
		t.Fatalf("route of the alias: %+v %v", r, err)
	}

	// A catch-all of the domain does not take the mail of a disabled or
	// deleted hide-my-email alias: refused like an unknown address would be
	// without one.
	if st := root.Post(base+"/aliases", map[string]any{"localPart": "*", "targets": []string{"ben@uplance.cloud"}}, nil); st != http.StatusCreated {
		t.Fatalf("create catch-all: %d", st)
	}
	if st := f.anna.Delete(fmt.Sprintf("/api/aliases/%d", live.ID)); st/100 != 2 {
		t.Fatalf("delete alias: %d", st)
	}
	for _, rcpt := range []string{off.Email, live.Email, "Tag+x@uplance.cloud"} {
		r, err := f.env.App.Delivery.Resolve(ctx, rcpt)
		if rcpt == "Tag+x@uplance.cloud" {
			if err != nil || len(r.Users) != 1 || r.Users[0] != ben.ID {
				t.Fatalf("catch-all for an unknown address: %+v %v", r, err)
			}
			continue
		}
		if err != delivery.ErrNoSuchUser {
			t.Fatalf("%s: %+v %v, want ErrNoSuchUser", rcpt, r, err)
		}
	}
}
