package notices_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/notices"
	"uplancemail/internal/store"
)

type takedownResp struct {
	ID     int64  `json:"id"`
	Number string `json:"number"`
	Kind   string `json:"kind"`
}

// A moderator tells the account behind an address, a domain or an alias
// about a takedown: the statement of reasons goes to the owner, an alias's
// account stays hidden, and nobody below the rank of the account gets
// through.
func TestTakedownTellsTheOwner(t *testing.T) {
	env := apptest.Start(t)
	ctx := context.Background()
	st := env.App.Store
	env.Domain("example.test")
	alice := env.User("alice@example.test", pw)
	bob := env.User("bob@example.test", pw)
	modU := env.User("mod@example.test", pw)
	env.Admin("root@example.test", pw)
	if _, err := st.SetStaffRole(ctx, modU.ID, store.RoleModerator); err != nil {
		t.Fatal(err)
	}
	shop, err := st.CreateDomain(ctx, store.CreateDomainParams{Name: "shop.example", Kind: store.DomainUser, OwnerUserID: bob.ID, Verified: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateAddress(ctx, store.CreateAddressParams{DomainID: shop.ID, LocalPart: "info", Kind: store.AddressAlias,
		Forwards: []string{"bob@example.test"}}); err != nil {
		t.Fatal(err)
	}
	mod := env.Login("mod@example.test", pw)
	alc := env.Login("alice@example.test", pw)

	post := func(c *apptest.Client, body map[string]any, want int) (takedownResp, apptest.APIError) {
		t.Helper()
		var r takedownResp
		var e apptest.APIError
		if code := c.Do(http.MethodPost, "/api/admin/notices/takedown", body, &r, &e); code != want {
			t.Fatalf("takedown %v: %d, want %d (%+v)", body, code, want, e)
		}
		return r, e
	}
	last := func(u *store.User) (kind, body, mailTo string) {
		t.Helper()
		st.Reader().QueryRowContext(ctx, `SELECT kind, body, mail_to FROM notices_items WHERE user_id = ? ORDER BY id DESC LIMIT 1`, u.ID).
			Scan(&kind, &body, &mailTo)
		return
	}

	// A mailbox address: its account, with every part of the statement.
	r, _ := post(mod, map[string]any{"target": " Alice@Example.test ", "measure": "We disabled the address for sending.",
		"note": "It sent phishing for a bank.", "category": "fraud_phishing"}, http.StatusCreated)
	if r.Kind != "address" || !strings.HasPrefix(r.Number, "M-") {
		t.Fatalf("answer = %+v", r)
	}
	kind, body, _ := last(alice)
	for _, w := range []string{"We disabled the address for sending.", "Betrug oder Phishing", "It sent phishing for a bank.",
		"Art. 16", "Art. 17", "/nutzungsbedingungen#rechtswidrige-inhalte", "Was du tun kannst:", "{base}/settings/security", r.Number} {
		if !strings.Contains(body, w) {
			t.Errorf("takedown body lacks %q:\n%s", w, body)
		}
	}
	if kind != notices.KindTakedown {
		t.Errorf("kind = %q", kind)
	}

	// A domain and a forward-only address: the domain's owner. Outside
	// abuse falls under the abuse clause.
	r, _ = post(mod, map[string]any{"target": "shop.example", "measure": "We paused mail for the domain.", "category": "abuse",
		"duration": "permanent"}, http.StatusCreated)
	if r.Kind != "domain" {
		t.Errorf("domain answer = %+v", r)
	}
	if _, body, _ := last(bob); !strings.Contains(body, "#missbrauch") || !strings.Contains(body, "Dauerhaft") {
		t.Errorf("domain takedown body:\n%s", body)
	}
	if r, _ = post(mod, map[string]any{"target": "info@shop.example", "measure": "We removed the forward."}, http.StatusCreated); r.Kind != "address" {
		t.Errorf("forward answer = %+v", r)
	}
	if n := count(t, env, `SELECT count(*) FROM notices_items WHERE user_id = ? AND kind = 'takedown'`, bob.ID); n != 2 {
		t.Errorf("bob's takedown notices = %d, want 2", n)
	}

	// A hide-my-email alias is told through the alias, and neither the
	// answer nor the audit names its account.
	var alias struct {
		Email string `json:"email"`
	}
	if code := alc.Post("/api/aliases", map[string]any{"label": "shop"}, &alias); code != http.StatusCreated {
		t.Fatalf("alias: %d", code)
	}
	r, _ = post(mod, map[string]any{"target": alias.Email, "measure": "We blocked the alias for sending."}, http.StatusCreated)
	if r.Kind != "alias" {
		t.Errorf("alias answer = %+v", r)
	}
	if _, _, mailTo := last(alice); mailTo != alias.Email {
		t.Errorf("alias notice mail_to = %q", mailTo)
	}
	var target string
	st.Reader().QueryRowContext(ctx, `SELECT target FROM audit_log WHERE action = 'notices.takedown' ORDER BY id DESC LIMIT 1`).Scan(&target)
	if target != alias.Email {
		t.Errorf("audit target = %q, want the alias", target)
	}

	// Errors: nothing found, a platform domain, missing fields.
	if _, e := post(mod, map[string]any{"target": "nobody@nowhere.test", "measure": "x"}, http.StatusUnprocessableEntity); e.Error.Fields["target"] != "not_found" {
		t.Errorf("unknown target: %+v", e)
	}
	if _, e := post(mod, map[string]any{"target": "example.test", "measure": "x"}, http.StatusUnprocessableEntity); e.Error.Fields["target"] != "platform_domain" {
		t.Errorf("platform domain: %+v", e)
	}
	if _, e := post(mod, map[string]any{"target": "alice@example.test", "measure": " ", "category": "nope", "duration": "1y"},
		http.StatusUnprocessableEntity); len(e.Error.Fields) != 3 {
		t.Errorf("invalid fields: %+v", e)
	}
	// Customers may not, and a moderator does not reach an administrator.
	post(alc, map[string]any{"target": "bob@example.test", "measure": "x"}, http.StatusForbidden)
	post(mod, map[string]any{"target": "root@example.test", "measure": "x"}, http.StatusForbidden)
}

// The informational notices render in both languages, name their number,
// carry no formatting slips, and are not offered for an appeal; the
// statements are.
func TestInformationalNotices(t *testing.T) {
	env := apptest.Start(t)
	ctx := context.Background()
	env.Domain("example.test")
	de := env.User("alice@example.test", pw)
	en := env.User("bob@example.test", pw)
	if err := env.App.Store.SetUserSetting(ctx, en.ID, "web.language", "en"); err != nil {
		t.Fatal(err)
	}
	facts := notices.Facts{Bounces: 40, Sent: 50, Held: true, Restored: notices.RestoredSending, Domain: "shop.example",
		Since: time.Now().AddDate(-1, -1, 0), MaxAgeDays: 365, Cause: notices.CauseClaimLost, Bytes: 30 << 20, Limit: 20 << 20,
		Target: "info@shop.example", Email: "elsewhere@remote.test"}
	kinds := []string{notices.KindBounceFlagged, notices.KindRestored, notices.KindDKIMRotationDue, notices.KindDomainReleased,
		notices.KindContactsOverLimit, notices.KindForwardRemoved}
	for _, u := range []*store.User{de, en} {
		for _, k := range kinds {
			id := add(t, env, notices.Notice{UserID: u.ID, Kind: k, Facts: facts})
			var title, body string
			env.App.Store.Reader().QueryRowContext(ctx, `SELECT title, body FROM notices_items WHERE id = ?`, id).Scan(&title, &body)
			if title == "" || !strings.Contains(body, "M-") || strings.Contains(body+title, "%!") {
				t.Errorf("%s (%s): title %q body:\n%s", k, u.Email, title, body)
			}
		}
	}
	var list struct {
		Items []struct {
			Kind       string `json:"kind"`
			Appealable bool   `json:"appealable"`
		} `json:"items"`
	}
	env.Login("bob@example.test", pw).Get("/api/notices", &list)
	if len(list.Items) != len(kinds) {
		t.Fatalf("list = %+v", list)
	}
	for _, it := range list.Items {
		if it.Appealable != (it.Kind == notices.KindForwardRemoved) {
			t.Errorf("%s appealable = %v", it.Kind, it.Appealable)
		}
	}
}
