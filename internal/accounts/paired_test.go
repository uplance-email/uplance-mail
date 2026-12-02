package accounts_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"

	_ "uplancemail/internal/admin" // the backfill and domain routes
	"uplancemail/internal/apptest"
	"uplancemail/internal/paired"
	"uplancemail/internal/store"
)

type backfillReport struct {
	DryRun  bool
	Checked int
	Already int
	Added   []string
	Roles   []string
	Skipped []struct{ Address, For, Reason string }
	Missing []string
}

// pairedEnv: uplance.test (the old domain) paired with new.test (added
// later, sign-up closed until the backfill ran), an owner to run it.
func pairedEnv(t *testing.T) (*apptest.Env, *apptest.Client) {
	t.Helper()
	env, _ := start(t, apptest.WithEnv(paired.Env, "uplance.test:new.test"))
	owner := env.Admin("olga@uplance.test", pw)
	if _, err := env.App.Store.SetStaffRole(context.Background(), owner.ID, store.RoleOwner); err != nil {
		t.Fatal(err)
	}
	return env, env.Login("olga@uplance.test", pw)
}

func backfill(t *testing.T, c *apptest.Client, body map[string]any) (backfillReport, int) {
	t.Helper()
	var rep backfillReport
	var e apptest.APIError
	status := c.Do(http.MethodPost, "/api/admin/domains/paired/backfill", body, &rep, &e)
	return rep, status
}

// Paired domains (internal/paired, internal/store/paired.go).
func TestPairedDomains(t *testing.T) {
	env, oc := pairedEnv(t)
	ctx := context.Background()
	st := env.App.Store

	// Accounts from before the second domain existed.
	bob := env.User("bob@uplance.test", pw)
	carol := env.User("carol@uplance.test", pw)
	sup := env.User("support@uplance.test", pw) // a reserved name, given by an administrator
	if err := st.AddReservedName(ctx, "support", "role"); err != nil {
		t.Fatal(err)
	}
	newDom := env.Domain("new.test") // added with sign-up open directly in the store

	// --- before the backfill: no sign-up on the newer domain
	anon := env.Client()
	var cfg struct {
		Domains []string
		Paired  map[string]string
	}
	if anon.Get("/api/auth/signup/config", &cfg); slices.Contains(cfg.Domains, "new.test") {
		t.Fatalf("new.test offered before the backfill: %+v", cfg)
	}
	if _, status, _ := signup(t, env, signupBody{"localPart": "zed", "domain": "new.test", "password": pw, "acceptTerms": true}); status == http.StatusOK {
		t.Fatal("sign-up on new.test before the backfill")
	}
	var ae apptest.APIError
	if status := oc.Do(http.MethodPatch, "/api/admin/domains/"+itoa(newDom.ID), map[string]any{"signupOpen": true}, nil, &ae); status != http.StatusConflict || ae.Error.Code != "pair_backfill_pending" {
		t.Fatalf("open sign-up before the backfill: %d %+v", status, ae)
	}

	// --- every path that makes an address keeps "taken on one, taken on both"
	// A new account on the old domain now gets the partner as well.
	dan := env.User("dan@uplance.test", pw)
	if u, err := st.UserByEmail(ctx, "dan@new.test"); err != nil || u.ID != dan.ID {
		t.Fatalf("dan@new.test: %v", err)
	}
	// The store refuses a name whose partner belongs to someone (CLI, admin, mailboxes).
	if _, err := st.CreateUser(ctx, store.CreateUserParams{Email: "bob@new.test", PasswordHash: "x", AllowV1: true}); !errors.Is(err, store.ErrPairedTaken) {
		t.Fatalf("store CreateUser bob@new.test: %v", err)
	}
	if _, err := st.CreateAddress(ctx, store.CreateAddressParams{DomainID: newDom.ID, LocalPart: "carol", Kind: store.AddressAlias, UserID: bob.ID}); !errors.Is(err, store.ErrPairedTaken) {
		t.Fatalf("store CreateAddress carol@new.test for bob: %v", err)
	}
	if _, err := st.CreateAddress(ctx, store.CreateAddressParams{DomainID: newDom.ID, LocalPart: "*", Kind: store.AddressCatchAll, UserID: bob.ID}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("store catch-all on a paired domain: %v", err)
	}
	// A delegated administrator of new.test (mallory) cannot take alice's name in any way.
	alice := env.User("alice@uplance.test", pw)
	env.User("mallory@uplance.test", pw)
	if status := oc.Do(http.MethodPost, "/api/domains/"+itoa(newDom.ID)+"/admins", map[string]string{"email": "mallory@uplance.test"}, nil, &ae); status != http.StatusAccepted {
		t.Fatalf("invite: %d %+v", status, ae)
	}
	mc := env.Login("mallory@uplance.test", pw)
	var invites struct {
		Items []struct {
			ID int64 `json:"id"`
		} `json:"items"`
	}
	if status := mc.Get("/api/domains/invites", &invites); status != http.StatusOK || len(invites.Items) != 1 {
		t.Fatalf("invites: %d %+v", status, invites)
	}
	if status := mc.Do(http.MethodPost, "/api/domains/invites/"+itoa(invites.Items[0].ID)+"/accept", nil, nil, &ae); status != http.StatusOK {
		t.Fatalf("accept: %d %+v", status, ae)
	}
	if status := mc.Do(http.MethodPost, "/api/domains/"+itoa(newDom.ID)+"/aliases", map[string]any{"localPart": "alice", "targets": []string{"mallory@uplance.test"}}, nil, &ae); status != http.StatusUnprocessableEntity {
		t.Fatalf("delegated alias alice@new.test: %d %+v", status, ae)
	}
	if status := mc.Do(http.MethodPost, "/api/domains/"+itoa(newDom.ID)+"/mailboxes", map[string]any{"localPart": "alice", "password": "Correct-Horse-Battery-77", "displayName": "Alice"}, nil, &ae); status == http.StatusCreated {
		t.Fatal("delegated mailbox alice@new.test created")
	}
	if status := mc.Do(http.MethodPost, "/api/domains/"+itoa(newDom.ID)+"/aliases", map[string]any{"localPart": "*", "targets": []string{"mallory@uplance.test"}}, nil, &ae); status != http.StatusUnprocessableEntity {
		t.Fatalf("delegated catch-all *@new.test: %d %+v", status, ae)
	}
	// (alice was made after new.test existed: the store gave her alice@new.test.)
	if a, _, err := st.LookupAddress(ctx, "alice@new.test"); err != nil || a.Kind != store.AddressMailbox || a.UserID != alice.ID {
		t.Fatalf("alice@new.test resolves to %+v %v", a, err)
	}
	// A mailbox the delegated administrator may make gets its partner too.
	if status := mc.Do(http.MethodPost, "/api/domains/"+itoa(newDom.ID)+"/mailboxes", map[string]any{"localPart": "frank", "password": "Correct-Horse-Battery-77", "displayName": "Frank"}, nil, &ae); status != http.StatusCreated {
		t.Fatalf("delegated mailbox frank@new.test: %d %+v", status, ae)
	}
	if u, err := st.UserByEmail(ctx, "frank@uplance.test"); err != nil || u.Email != "frank@new.test" {
		t.Fatalf("frank@uplance.test: %v %+v", err, u)
	}
	// Retargeting an alias away from its partner's destination is refused.
	ga, err := st.CreateAddress(ctx, store.CreateAddressParams{DomainID: newDom.ID, LocalPart: "team", Kind: store.AddressAlias, UserID: bob.ID})
	if err != nil {
		t.Fatal(err)
	}
	oldDom, _ := st.DomainByName(ctx, "uplance.test")
	if _, err := st.CreateAddress(ctx, store.CreateAddressParams{DomainID: oldDom.ID, LocalPart: "team", Kind: store.AddressAlias, UserID: bob.ID}); err != nil {
		t.Fatalf("partner alias with the same destination: %v", err)
	}
	if err := st.Write(ctx, func(tx *store.Tx) error { return tx.SetAddressDestination(ctx, ga.ID, carol.ID, nil) }); !errors.Is(err, store.ErrPairedTaken) {
		t.Fatalf("retarget team@new.test to carol: %v", err)
	}

	// --- the backfill: owner only, dry run unless "dryRun": false
	if _, status := backfill(t, env.Login("bob@uplance.test", pw), map[string]any{"dryRun": true}); status != http.StatusForbidden {
		t.Fatalf("backfill as a user: %d", status)
	}
	env.Admin("anna2@uplance.test", pw)
	if _, status := backfill(t, env.Login("anna2@uplance.test", pw), map[string]any{"dryRun": true}); status != http.StatusForbidden {
		t.Fatalf("backfill as an administrator: %d", status)
	}
	dry, status := backfill(t, oc, map[string]any{})
	if status != http.StatusOK || !dry.DryRun {
		t.Fatalf("{} must be a dry run: %d %+v", status, dry)
	}
	if !slices.Contains(dry.Added, "bob@new.test") || !slices.Contains(dry.Added, "carol@new.test") || !slices.Contains(dry.Roles, "support@new.test") {
		t.Fatalf("dry run: %+v", dry)
	}
	if _, err := st.UserByEmail(ctx, "bob@new.test"); err == nil {
		t.Fatal("the dry run wrote")
	}
	real, status := backfill(t, oc, map[string]any{"dryRun": false})
	if status != http.StatusOK || real.DryRun || len(real.Added) != len(dry.Added) {
		t.Fatalf("backfill: %d %+v", status, real)
	}
	for addr, want := range map[string]int64{"bob@new.test": bob.ID, "carol@new.test": carol.ID, "alice@new.test": alice.ID} {
		if u, err := st.UserByEmail(ctx, addr); err != nil || u.ID != want {
			t.Fatalf("%s: %v", addr, err)
		}
	}
	if ok, _ := st.CanSendAs(ctx, bob.ID, "bob@new.test"); !ok {
		t.Fatal("bob cannot send as bob@new.test")
	}
	var ids []struct{ Email string }
	if env.Login("bob@new.test", pw).Get("/api/settings/identities", &ids); len(ids) != 2 {
		t.Fatalf("bob's identities: %+v", ids)
	}
	// support@new.test: an alias to the same account as support@uplance.test.
	if a, _, err := st.LookupAddress(ctx, "support@new.test"); err != nil || a.Kind != store.AddressAlias || a.UserID != sup.ID {
		t.Fatalf("support@new.test: %+v %v", a, err)
	}
	// postmaster@ and abuse@ without rows go where they go on the old domain.
	u1, f1, err1 := st.RoleTargets(ctx, "uplance.test")
	u2, f2, err2 := st.RoleTargets(ctx, "new.test")
	if err1 != nil || err2 != nil || !slices.Equal(u1, u2) || !slices.Equal(f1, f2) {
		t.Fatalf("role targets differ: %v %v / %v %v", u1, f1, u2, f2)
	}
	again, _ := backfill(t, oc, map[string]any{"dryRun": false})
	if len(again.Added) != 0 || len(again.Roles) != 0 {
		t.Fatalf("second run: %+v", again)
	}
	var n int
	if err := st.Reader().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action IN
		('domain.pair_backfill_dry_run', 'domain.pair_backfill_start', 'domain.pair_backfill')`).Scan(&n); err != nil || n != 5 {
		t.Fatalf("audit entries: %d %v", n, err)
	}

	// --- after the backfill sign-up may open, and checks both names
	if status := oc.Do(http.MethodPatch, "/api/admin/domains/"+itoa(newDom.ID), map[string]any{"signupOpen": true}, nil, &ae); status != http.StatusOK {
		t.Fatalf("open sign-up after the backfill: %d %+v", status, ae)
	}
	if anon.Get("/api/auth/signup/config", &cfg); len(cfg.Domains) != 2 || cfg.Domains[0] != "new.test" || cfg.Paired["new.test"] != "uplance.test" {
		t.Fatalf("signup config: %+v", cfg)
	}
	var check struct {
		Available bool
		Reason    string
	}
	if anon.Get("/api/auth/signup/check?localPart=carol&domain=new.test", &check); check.Available || check.Reason != "taken" {
		t.Fatalf("carol@new.test: %+v", check)
	}
	// The partner address belongs to the same account: never a recovery address.
	if _, status, e := signup(t, env, signupBody{"localPart": "erin", "domain": "new.test", "password": pw, "acceptTerms": true, "recoveryEmail": "erin@uplance.test"}); status != http.StatusUnprocessableEntity || e.Error.Fields["recoveryEmail"] == "" {
		t.Fatalf("partner as recovery address: %d %+v", status, e)
	}
	c, status, e := signup(t, env, signupBody{"localPart": "erin", "domain": "new.test", "password": pw, "displayName": "Erin", "acceptTerms": true})
	if status != http.StatusOK {
		t.Fatalf("signup erin@new.test: %d %+v", status, e)
	}
	ids = nil
	if c.Get("/api/settings/identities", &ids); len(ids) != 2 {
		t.Fatalf("erin's identities: %+v", ids)
	}
	if u, err := st.UserByEmail(ctx, "erin@uplance.test"); err != nil || u.Email != "erin@new.test" {
		t.Fatalf("erin@uplance.test: %v", err)
	}
}

// The cutover window: without the pairing set, nothing protects the names;
// with it (DEPLOY.md: set it before adding the domain), a squatter cannot
// take an existing account's name on the new domain.
func TestPairedCutoverWindow(t *testing.T) {
	env, oc := pairedEnv(t)
	alice := env.User("alice@uplance.test", pw)
	// The owner adds the domain as DEPLOY.md says: sign-up closed.
	var ae apptest.APIError
	if status := oc.Do(http.MethodPost, "/api/admin/domains", map[string]any{"name": "new.test", "signupOpen": true}, nil, &ae); status != http.StatusConflict || ae.Error.Code != "pair_backfill_pending" {
		t.Fatalf("add new.test with sign-up open before the backfill: %d %+v", status, ae)
	}
	if status := oc.Do(http.MethodPost, "/api/admin/domains", map[string]any{"name": "new.test"}, nil, &ae); status != http.StatusCreated {
		t.Fatalf("add new.test: %d %+v", status, ae)
	}
	if _, status, _ := signup(t, env, signupBody{"localPart": "alice", "domain": "new.test", "password": "Correct-Horse-Battery-77", "acceptTerms": true}); status == http.StatusOK {
		t.Fatal("squatter signed up alice@new.test")
	}
	if _, status := backfill(t, oc, map[string]any{"dryRun": false}); status != http.StatusOK {
		t.Fatalf("backfill: %d", status)
	}
	if u, err := env.App.Store.UserByEmail(context.Background(), "alice@new.test"); err != nil || u.ID != alice.ID {
		t.Fatalf("alice@new.test: %v", err)
	}
}

// Prelogin: both spellings of a paired name answer alike, for an existing
// account and for a name nobody has, so the pair tells nothing.
func TestPairedPreloginNoOracle(t *testing.T) {
	env, _ := pairedEnv(t)
	env.Domain("new.test")
	env.User("erin@new.test", pw)
	a, _ := prelogin(t, env, "erin@new.test")
	b, _ := prelogin(t, env, "erin@uplance.test")
	x, _ := prelogin(t, env, "nobody1@new.test")
	y, _ := prelogin(t, env, "nobody1@uplance.test")
	if string(a.Salt) != string(b.Salt) {
		t.Fatal("existing account: the two spellings answer different salts")
	}
	if string(x.Salt) != string(y.Salt) {
		t.Fatal("unknown name: the two spellings answer different salts (an oracle for paired accounts)")
	}
}
