package e2e_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/auth"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// Several accounts in one browser (internal/httpapi/accounts.go): one
// cookie per slot in one cookie jar, the slot named per request.

type slotSession struct {
	User      struct{ ID int64 } `json:"user"`
	CSRFToken string             `json:"csrfToken"`
}

// inSlot is a copy of the browser c that names slot on every request and
// sends csrf on unsafe ones. slot < 0 names none.
func inSlot(c *apptest.Client, slot int, csrf string) *apptest.Client {
	cc := *c
	cc.Header = http.Header{}
	if slot >= 0 {
		cc.Header.Set(httpapi.AccountHeader, strconv.Itoa(slot))
	}
	cc.CSRF = csrf
	return &cc
}

// signInSlot signs the browser c in to email in slot and returns the CSRF token.
func signInSlot(t *testing.T, c *apptest.Client, slot int, email string) string {
	t.Helper()
	var s slotSession
	var e apptest.APIError
	if st := inSlot(c, slot, "").Do(http.MethodPost, "/api/auth/login", map[string]string{"email": email, "password": password}, &s, &e); st != http.StatusOK {
		t.Fatalf("sign-in of %s in slot %d: HTTP %d %s", email, slot, st, e.Error.Code)
	}
	return s.CSRFToken
}

func meID(t *testing.T, c *apptest.Client) (int64, int) {
	t.Helper()
	var s slotSession
	st := c.Get("/api/me", &s)
	return s.User.ID, st
}

type multiEnv struct {
	env              *apptest.Env
	alice, bob, carl *store.User
	browser          *apptest.Client
	csrfA, csrfB     string
}

func newMultiEnv(t *testing.T) *multiEnv {
	t.Helper()
	env := apptest.Start(t)
	env.Domain("uplance.test")
	m := &multiEnv{env: env, alice: env.Admin("alice@uplance.test", password), bob: env.User("bob@uplance.test", password),
		carl: env.User("carl@uplance.test", password), browser: env.Client()}
	m.csrfA = signInSlot(t, m.browser, 0, "alice@uplance.test")
	m.csrfB = signInSlot(t, m.browser, 1, "bob@uplance.test")
	return m
}

func TestMultiAccountSlotSelection(t *testing.T) {
	m := newMultiEnv(t)
	cases := []struct {
		name string
		c    *apptest.Client
		want int64
	}{
		{"no header (slot 0)", inSlot(m.browser, -1, ""), m.alice.ID},
		{"slot 0", inSlot(m.browser, 0, ""), m.alice.ID},
		{"slot 1", inSlot(m.browser, 1, ""), m.bob.ID},
	}
	for _, tc := range cases {
		if id, st := meID(t, tc.c); st != http.StatusOK || id != tc.want {
			t.Errorf("%s: /api/me = %d (HTTP %d), want user %d", tc.name, id, st, tc.want)
		}
	}
	// The query parameter does the same where no header can be sent.
	if id, st := meID(t, inSlot(m.browser, -1, "")); st != http.StatusOK || id != m.alice.ID {
		t.Fatalf("no selection: %d", id)
	}
	var s slotSession
	if st := inSlot(m.browser, -1, "").Get("/api/me?"+httpapi.AccountQuery+"=1", &s); st != http.StatusOK || s.User.ID != m.bob.ID {
		t.Errorf("?_acct=1: user %d (HTTP %d), want bob", s.User.ID, st)
	}
	// An empty slot is signed out, whatever the other slots hold.
	if _, st := meID(t, inSlot(m.browser, 3, "")); st != http.StatusUnauthorized {
		t.Errorf("empty slot: HTTP %d, want 401", st)
	}
	// The answer names the slot it used.
	req, _ := http.NewRequest(http.MethodGet, m.env.URL+"/api/session", nil)
	req.Header.Set(httpapi.AccountHeader, "1")
	res, err := m.browser.HTTP.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if got := res.Header.Get(httpapi.AccountHeader); got != "1" {
		t.Errorf("echoed slot %q, want 1", got)
	}
}

func TestMultiAccountBadSelection(t *testing.T) {
	m := newMultiEnv(t)
	for _, v := range []string{"5", "-1", "01", "a", "1x", "9"} {
		c := inSlot(m.browser, -1, "")
		c.Header.Set(httpapi.AccountHeader, v)
		var e apptest.APIError
		if st := c.Do(http.MethodGet, "/api/me", nil, nil, &e); st != http.StatusBadRequest || e.Error.Code != "invalid_account" {
			t.Errorf("header %q: HTTP %d %q, want 400 invalid_account", v, st, e.Error.Code)
		}
	}
	// Two values, or a header and a query that disagree: refused, never one of them.
	c := inSlot(m.browser, 0, "")
	c.Header.Add(httpapi.AccountHeader, "1")
	if st := c.Do(http.MethodGet, "/api/me", nil, nil, nil); st != http.StatusBadRequest {
		t.Errorf("two headers: HTTP %d, want 400", st)
	}
	if st := inSlot(m.browser, 0, "").Get("/api/me?_acct=1", nil); st != http.StatusBadRequest {
		t.Errorf("header 0 with ?_acct=1: HTTP %d, want 400", st)
	}
	if st := inSlot(m.browser, 1, "").Get("/api/me?_acct=1", nil); st != http.StatusOK {
		t.Errorf("header and query agreeing: HTTP %d, want 200", st)
	}
	// Signing in to a slot out of range sets nothing.
	c = inSlot(m.env.Client(), -1, "")
	c.Header.Set(httpapi.AccountHeader, "5")
	if st := c.Post("/api/auth/login", map[string]string{"email": "carl@uplance.test", "password": password}, nil); st != http.StatusBadRequest {
		t.Errorf("sign-in into slot 5: HTTP %d, want 400", st)
	}
}

// The CSRF token is the selected slot's: another account's token never
// passes, so a request cannot borrow one account's token for another.
func TestMultiAccountCSRFPerSlot(t *testing.T) {
	m := newMultiEnv(t)
	body := map[string]string{"displayName": "Bob"}
	for _, tc := range []struct {
		name  string
		c     *apptest.Client
		code  int
		check bool
	}{
		{"slot 1 with alice's token", inSlot(m.browser, 1, m.csrfA), http.StatusForbidden, false},
		{"slot 0 with bob's token", inSlot(m.browser, 0, m.csrfB), http.StatusForbidden, false},
		{"no header with bob's token", inSlot(m.browser, -1, m.csrfB), http.StatusForbidden, false},
		{"slot 1 with bob's token", inSlot(m.browser, 1, m.csrfB), http.StatusOK, true},
	} {
		var e apptest.APIError
		st := tc.c.Do(http.MethodPatch, "/api/account", body, nil, &e)
		if st != tc.code && !(tc.code == http.StatusOK && st == http.StatusNoContent) {
			t.Errorf("%s: HTTP %d %q, want %d", tc.name, st, e.Error.Code, tc.code)
		}
		if tc.code == http.StatusForbidden && e.Error.Code != "csrf" {
			t.Errorf("%s: code %q, want csrf", tc.name, e.Error.Code)
		}
	}
	ctx := context.Background()
	a, _ := m.env.App.Store.UserByID(ctx, m.alice.ID)
	b, _ := m.env.App.Store.UserByID(ctx, m.bob.ID)
	if a.DisplayName == "Bob" || b.DisplayName != "Bob" {
		t.Errorf("display names: alice %q, bob %q", a.DisplayName, b.DisplayName)
	}
}

func TestMultiAccountSignOut(t *testing.T) {
	m := newMultiEnv(t)
	signInSlot(t, m.browser, 2, "carl@uplance.test")
	// Signing out of one account leaves the others.
	if st := inSlot(m.browser, 1, "").Post("/api/auth/logout", nil, nil); st != http.StatusNoContent {
		t.Fatalf("logout slot 1: HTTP %d", st)
	}
	if _, st := meID(t, inSlot(m.browser, 1, "")); st != http.StatusUnauthorized {
		t.Errorf("slot 1 after its sign-out: HTTP %d, want 401", st)
	}
	for slot, want := range map[int]int64{0: m.alice.ID, 2: m.carl.ID} {
		if id, st := meID(t, inSlot(m.browser, slot, "")); st != http.StatusOK || id != want {
			t.Errorf("slot %d after signing out slot 1: user %d HTTP %d", slot, id, st)
		}
	}
	// Bob's session is gone on the server, not only the cookie.
	if n := sessionCount(t, m.env, m.bob.ID); n != 0 {
		t.Errorf("bob has %d sessions left", n)
	}
	// Signing out of all.
	if st := inSlot(m.browser, 0, "").Post("/api/auth/logout-all", nil, nil); st != http.StatusNoContent {
		t.Fatalf("logout-all: HTTP %d", st)
	}
	for _, slot := range []int{0, 1, 2} {
		if _, st := meID(t, inSlot(m.browser, slot, "")); st != http.StatusUnauthorized {
			t.Errorf("slot %d after logout-all: HTTP %d", slot, st)
		}
	}
	if n := sessionCount(t, m.env, m.alice.ID) + sessionCount(t, m.env, m.carl.ID); n != 0 {
		t.Errorf("%d sessions left after logout-all", n)
	}
}

func sessionCount(t *testing.T, env *apptest.Env, userID int64) int {
	t.Helper()
	var n int
	if err := env.App.Store.Reader().QueryRowContext(context.Background(), `SELECT COUNT(*) FROM sessions WHERE user_id = ?`, userID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

type accountsAnswer struct {
	Accounts []httpapi.AccountSlotDTO `json:"accounts"`
	Max      int                      `json:"max"`
}

// A slot whose session ended elsewhere (revoked, "sign out everywhere",
// expired) is signed out alone; the list leaves it out.
func TestMultiAccountExpiredSlot(t *testing.T) {
	m := newMultiEnv(t)
	ctx := context.Background()
	// "Sign out everywhere" of bob, from another device: per account.
	if err := m.env.App.Store.DeleteUserSessions(ctx, m.bob.ID, ""); err != nil {
		t.Fatal(err)
	}
	if _, st := meID(t, inSlot(m.browser, 1, "")); st != http.StatusUnauthorized {
		t.Errorf("revoked slot: HTTP %d, want 401", st)
	}
	if id, st := meID(t, inSlot(m.browser, 0, "")); st != http.StatusOK || id != m.alice.ID {
		t.Errorf("slot 0 after bob's revoke: user %d HTTP %d", id, st)
	}
	var list accountsAnswer
	if st := inSlot(m.browser, 0, "").Get("/api/auth/accounts", &list); st != http.StatusOK {
		t.Fatalf("accounts: HTTP %d", st)
	}
	if len(list.Accounts) != 1 || list.Accounts[0].ID != m.alice.ID || list.Max != httpapi.MaxAccountSlots {
		t.Errorf("accounts after revoke: %+v", list)
	}
}

func TestMultiAccountList(t *testing.T) {
	m := newMultiEnv(t)
	if err := m.env.SMTPSend("someone@example.org", []string{"bob@uplance.test"}, "Subject: hi\r\n\r\nhello\r\n"); err != nil {
		t.Fatal(err)
	}
	var list accountsAnswer
	deadline := time.Now().Add(5 * time.Second)
	for {
		if st := inSlot(m.browser, 0, "").Get("/api/auth/accounts", &list); st != http.StatusOK {
			t.Fatalf("accounts: HTTP %d", st)
		}
		if len(list.Accounts) == 2 && list.Accounts[1].Unread == 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(list.Accounts) != 2 {
		t.Fatalf("accounts: %+v", list)
	}
	a, b := list.Accounts[0], list.Accounts[1]
	if a.Slot != 0 || a.ID != m.alice.ID || !a.Staff || b.Slot != 1 || b.ID != m.bob.ID || b.Staff || b.Unread != 1 || b.Email != "bob@uplance.test" {
		t.Errorf("accounts: %+v", list.Accounts)
	}
	// Looking does not keep a background session alive.
	var before int64
	q := `SELECT last_seen_at FROM sessions WHERE user_id = ?`
	if err := m.env.App.Store.Reader().QueryRowContext(context.Background(), q, m.bob.ID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	m.env.App.Auth.SetClock(func() time.Time { return time.Now().Add(time.Hour) })
	inSlot(m.browser, 0, "").Get("/api/auth/accounts", &list)
	var after int64
	if err := m.env.App.Store.Reader().QueryRowContext(context.Background(), q, m.bob.ID).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Errorf("listing touched bob's session: last_seen %d -> %d", before, after)
	}
}

// An account is signed in in one slot at most; a new sign-in in an
// occupied slot ends the session it replaces.
func TestMultiAccountDuplicateAndReplace(t *testing.T) {
	m := newMultiEnv(t)
	req, _ := http.NewRequest(http.MethodPost, m.env.URL+"/api/auth/login", strings.NewReader(`{"email":"bob@uplance.test","password":"`+password+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(httpapi.AccountHeader, "2")
	res, err := m.browser.HTTP.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var e apptest.APIError
	_ = json.NewDecoder(res.Body).Decode(&e)
	res.Body.Close()
	if res.StatusCode != http.StatusConflict || e.Error.Code != "account_signed_in" || len(e.Error.Fields) != 0 ||
		res.Header.Get(httpapi.AccountSignedInHeader) != "1" {
		t.Errorf("bob again in slot 2: HTTP %d %q fields %v header %q, want 409 account_signed_in, header 1",
			res.StatusCode, e.Error.Code, e.Error.Fields, res.Header.Get(httpapi.AccountSignedInHeader))
	}
	if _, st := meID(t, inSlot(m.browser, 2, "")); st != http.StatusUnauthorized {
		t.Errorf("slot 2 after the refused duplicate: HTTP %d", st)
	}
	if n := sessionCount(t, m.env, m.bob.ID); n != 1 {
		t.Errorf("bob has %d sessions, want 1 (the duplicate ended)", n)
	}
	// Carl into bob's slot: bob's session ends.
	signInSlot(t, m.browser, 1, "carl@uplance.test")
	if id, _ := meID(t, inSlot(m.browser, 1, "")); id != m.carl.ID {
		t.Errorf("slot 1 = user %d, want carl", id)
	}
	if n := sessionCount(t, m.env, m.bob.ID); n != 0 {
		t.Errorf("bob's replaced session is still there (%d)", n)
	}
}

// Staff routes act only as the slot the request names: a request that names
// another slot acts as that account (no rights of the administrator in the
// browser's other slot), and one that names none is refused while several
// accounts are signed in.
func TestMultiAccountStaffNeedsExplicitSlot(t *testing.T) {
	m := newMultiEnv(t) // alice (administrator) in slot 0, bob in slot 1
	const route = "/api/admin/users"
	wantStatus(t, "admin slot named", inSlot(m.browser, 0, ""), http.MethodGet, route, nil, http.StatusOK, "")
	wantStatus(t, "customer slot named", inSlot(m.browser, 1, ""), http.MethodGet, route, nil, http.StatusForbidden, "forbidden")
	wantStatus(t, "empty slot named", inSlot(m.browser, 4, ""), http.MethodGet, route, nil, http.StatusUnauthorized, "unauthorized")
	wantStatus(t, "no slot named", inSlot(m.browser, -1, ""), http.MethodGet, route, nil, http.StatusBadRequest, "account_not_selected")
	// Unsafe: bob's slot with alice's CSRF token is refused (CSRF), alice's slot
	// with bob's token too.
	body := map[string]any{"suspended": true}
	wantStatus(t, "slot 1, alice's token", inSlot(m.browser, 1, m.csrfA), http.MethodPatch, userPath(m.carl, ""), body, http.StatusForbidden, "csrf")
	wantStatus(t, "slot 0, bob's token", inSlot(m.browser, 0, m.csrfB), http.MethodPatch, userPath(m.carl, ""), body, http.StatusForbidden, "csrf")
	wantStatus(t, "slot 1, bob's token", inSlot(m.browser, 1, m.csrfB), http.MethodPatch, userPath(m.carl, ""), body, http.StatusForbidden, "forbidden")
	// One account only: the old behaviour, no header needed.
	single := m.env.Client()
	signInSlot(t, single, -1, "alice@uplance.test")
	wantStatus(t, "single account, no slot named", inSlot(single, -1, ""), http.MethodGet, route, nil, http.StatusOK, "")
}

// Review L3: User routes that give staff more (here the diagnostics of any
// domain) treat an administrator as an ordinary user when several accounts
// are signed in and the request names no slot.
func TestMultiAccountStaffPowersNeedExplicitSlot(t *testing.T) {
	m := newMultiEnv(t)                                   // alice (administrator) in slot 0, bob in slot 1
	const route = "/api/diagnostics/domains/uplance.test" // no owner: only an administrator sees it
	if st := inSlot(m.browser, 0, "").Get(route, nil); st != http.StatusOK {
		t.Fatalf("admin slot named: HTTP %d, want 200", st)
	}
	if st := inSlot(m.browser, -1, "").Get(route, nil); st != http.StatusNotFound {
		t.Errorf("no slot named: HTTP %d, want 404 (no admin powers)", st)
	}
	if st := inSlot(m.browser, 1, "").Get(route, nil); st != http.StatusNotFound {
		t.Errorf("customer slot: HTTP %d, want 404", st)
	}
	// One account only: unchanged.
	single := m.env.Client()
	signInSlot(t, single, -1, "alice@uplance.test")
	if st := inSlot(single, -1, "").Get(route, nil); st != http.StatusOK {
		t.Errorf("single account, no slot named: HTTP %d, want 200", st)
	}
}

// Review M1: an account without a key is signed in in slot 0 by a sign-in
// that makes no key (a passkey; here a session made directly). "Add
// account" with its password in slot 1 is refused as a duplicate before
// anything is unlocked or made: no key generation whose recovery key the
// 409 would never show.
func TestMultiAccountDuplicateMakesNoKey(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("uplance.test")
	u := env.User("dana@uplance.test", password)
	keys := func() int {
		var n int
		if err := env.App.Store.Reader().QueryRowContext(context.Background(), `SELECT COUNT(*) FROM user_keys WHERE user_id = ?`, u.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if keys() != 0 {
		t.Fatal("the test account must start without a key")
	}
	token, _, _, err := env.App.Auth.Login(context.Background(), "dana@uplance.test", password, auth.Client{UserAgent: "test"})
	if err != nil {
		t.Fatal(err)
	}
	browser := env.Client()
	base, _ := url.Parse(env.URL)
	name := httpapi.SessionCookie
	if env.App.Cfg.CookieSecure {
		name = httpapi.SessionCookieSecure
	}
	browser.HTTP.Jar.SetCookies(base, []*http.Cookie{{Name: name, Value: token, Path: "/"}})
	if id, st := meID(t, inSlot(browser, 0, "")); st != http.StatusOK || id != u.ID {
		t.Fatalf("slot 0: user %d HTTP %d", id, st)
	}
	var e apptest.APIError
	if st := inSlot(browser, 1, "").Do(http.MethodPost, "/api/auth/login", map[string]string{"email": "dana@uplance.test", "password": password}, nil, &e); st != http.StatusConflict || e.Error.Code != "account_signed_in" {
		t.Fatalf("password sign-in in slot 1: HTTP %d %q, want 409 account_signed_in", st, e.Error.Code)
	}
	if n := keys(); n != 0 {
		t.Errorf("the refused duplicate made %d key generation(s)", n)
	}
	if _, st := meID(t, inSlot(browser, 1, "")); st != http.StatusUnauthorized {
		t.Errorf("slot 1 after the refusal: HTTP %d", st)
	}
	// Signed in once only, the same password sign-in makes the key as before.
	fresh := env.Client()
	signInSlot(t, fresh, 0, "dana@uplance.test")
	if keys() == 0 {
		t.Error("a normal sign-in made no key")
	}
}
