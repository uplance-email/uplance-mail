package admin_test

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/store"
)

type createdUser struct {
	ID           int64  `json:"id"`
	Email        string `json:"email"`
	SetupPending bool   `json:"setupPending"`
	SetupURL     string `json:"setupUrl"`
}

// An administrator makes no sign-in v1 account (docs/E2EE.md, "Account
// creation"): a setup link by default, or a first password the user must
// change. The link is answered once; a new one replaces it.
func TestCreateUserSetupModes(t *testing.T) {
	env, root, ann := start(t)
	ctx := context.Background()
	st := env.App.Store

	var u createdUser
	if code := root.Post("/api/admin/users", map[string]any{"email": "link@uplance.test", "displayName": "Link"}, &u); code != http.StatusCreated ||
		!u.SetupPending || !strings.Contains(u.SetupURL, "/setup#") {
		t.Fatalf("link mode: HTTP %d %+v", code, u)
	}
	nu, _ := st.UserByID(ctx, u.ID)
	if !nu.SetupPending() || nu.AuthVersion != 2 || nu.PasswordHash != "" {
		t.Fatalf("link account: %+v", nu)
	}
	// The detail page knows, and never shows the link again.
	var detail struct {
		User  createdUser
		Audit []struct {
			Action string
			Detail map[string]any
		}
	}
	root.Get("/api/admin/users/"+strconv.FormatInt(u.ID, 10), &detail)
	if !detail.User.SetupPending || detail.User.SetupURL != "" {
		t.Fatalf("detail: %+v", detail.User)
	}
	if len(detail.Audit) == 0 || detail.Audit[0].Action != "admin.user.create" || detail.Audit[0].Detail["setup"] != "link" {
		t.Fatalf("audit: %+v", detail.Audit)
	}

	// A new link: the older one stops working, the new one sets it up.
	var again struct {
		SetupURL string `json:"setupUrl"`
	}
	path := "/api/admin/users/" + strconv.FormatInt(u.ID, 10) + "/setup-link"
	if code := root.Post(path, nil, &again); code != http.StatusOK || again.SetupURL == "" || again.SetupURL == u.SetupURL {
		t.Fatalf("new link: HTTP %d %+v", code, again)
	}
	// The audit entry names who had issued the replaced link.
	root.Get("/api/admin/users/"+strconv.FormatInt(u.ID, 10), &detail)
	found := false
	for _, a := range detail.Audit {
		found = found || a.Action == "admin.user.setup_link" && a.Detail["previousIssuer"] == "root@uplance.test" && a.Detail["replaced"] == true
	}
	if !found {
		t.Fatalf("re-issue audit: %+v", detail.Audit)
	}
	var e apptest.APIError
	if code := env.Client().Do(http.MethodPost, "/api/auth/setup/check", map[string]string{"token": apptest.SetupToken(u.SetupURL)}, nil, &e); code != http.StatusBadRequest {
		t.Fatalf("older link after a new one: HTTP %d", code)
	}
	if code := ann.Do(http.MethodPost, path, nil, nil, &e); code != http.StatusForbidden {
		t.Fatalf("a customer asks for a link: HTTP %d", code)
	}
	env.Setup(again.SetupURL, pw)
	if code := root.Do(http.MethodPost, path, nil, nil, &e); code != http.StatusConflict || e.Error.Code != "already_set_up" {
		t.Fatalf("link for an account with a password: HTTP %d %+v", code, e)
	}

	// Password mode: v2, by_other, password change required.
	if code := root.Do(http.MethodPost, "/api/admin/users", map[string]any{"email": "pw@uplance.test", "setup": "password", "password": "kurz"}, nil, &e); code != http.StatusUnprocessableEntity ||
		e.Error.FieldCodes["password"] == "" {
		t.Fatalf("weak first password: HTTP %d %+v", code, e)
	}
	if code := root.Do(http.MethodPost, "/api/admin/users", map[string]any{"email": "pw@uplance.test", "setup": "magic"}, nil, &e); code != http.StatusUnprocessableEntity || e.Error.Fields["setup"] == "" {
		t.Fatalf("unknown mode: HTTP %d %+v", code, e)
	}
	u = createdUser{}
	if code := root.Post("/api/admin/users", map[string]any{"email": "pw@uplance.test", "setup": "password", "password": "given first password"}, &u); code != http.StatusCreated ||
		u.SetupPending || u.SetupURL != "" {
		t.Fatalf("password mode: HTTP %d %+v", code, u)
	}
	pu, _ := st.UserByID(ctx, u.ID)
	if pu.AuthVersion != 2 || pu.PasswordHash != "" || !pu.PasswordChangeRequired() {
		t.Fatalf("password account: %+v", pu)
	}
	if code := root.Do(http.MethodPost, "/api/admin/users/"+strconv.FormatInt(u.ID, 10)+"/setup-link", nil, nil, &e); code != http.StatusConflict {
		t.Fatalf("link for a password account: HTTP %d", code)
	}
	if us, _ := st.ListUsers(ctx); len(us) != 4 {
		t.Fatalf("%d accounts: a refused one was left behind", len(us))
	}
}

// Only the owner creates administrators, in both modes; a link for an
// account of the same or a higher rank is refused.
func TestCreateUserSetupRanks(t *testing.T) {
	env, root, _ := start(t)
	var e apptest.APIError
	for _, body := range []map[string]any{
		{"email": "a1@uplance.test", "isAdmin": true},
		{"email": "a2@uplance.test", "isAdmin": true, "setup": "password", "password": "given first password"},
	} {
		if code := root.Do(http.MethodPost, "/api/admin/users", body, nil, &e); code != http.StatusForbidden || e.Error.Code != "owner_only" {
			t.Fatalf("admin creates an admin: HTTP %d %+v", code, e)
		}
	}
	// A pending account of another administrator: not root's to hand a link for.
	ctx := context.Background()
	other, err := env.App.Store.CreateUser(ctx, store.CreateUserParams{Email: "colleague@uplance.test", PendingSetup: true, IsAdmin: true})
	if err != nil {
		t.Fatal(err)
	}
	if code := root.Do(http.MethodPost, "/api/admin/users/"+strconv.FormatInt(other.ID, 10)+"/setup-link", nil, nil, &e); code != http.StatusForbidden {
		t.Fatalf("link for a fellow admin: HTTP %d %+v", code, e)
	}
}

// While documents are required before a team role, the owner cannot create
// an account with the admin role: a new account has signed nothing (409
// signature_required, naming the documents). Without the role it is made.
func TestCreateUserSignatureGate(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("uplance.test")
	owner := env.Admin("owner@uplance.test", pw)
	setRole(t, env, owner, store.RoleOwner)
	asOwner := env.Login("owner@uplance.test", pw)
	ctx := context.Background()

	var u createdUser
	if code := asOwner.Post("/api/admin/users", map[string]any{"email": "first@uplance.test", "isAdmin": true}, &u); code != http.StatusCreated {
		t.Fatalf("admin without required documents: HTTP %d", code)
	}
	if _, err := env.App.Store.SaveSignDocument(ctx, "", "Verpflichtung", "Text", true, owner.ID); err != nil {
		t.Fatal(err)
	}
	var e apptest.APIError
	if code := asOwner.Do(http.MethodPost, "/api/admin/users", map[string]any{"email": "second@uplance.test", "isAdmin": true}, nil, &e); code != http.StatusConflict ||
		e.Error.Code != "signature_required" || e.Error.Fields["documents"] != "Verpflichtung (v1)" {
		t.Fatalf("admin with a required document: HTTP %d %+v", code, e)
	}
	if _, err := env.App.Store.UserByEmail(ctx, "second@uplance.test"); err == nil {
		t.Fatal("the refused account was created")
	}
	if code := asOwner.Post("/api/admin/users", map[string]any{"email": "third@uplance.test"}, &u); code != http.StatusCreated {
		t.Fatalf("plain account with a required document: HTTP %d", code)
	}
}
