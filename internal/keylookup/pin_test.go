package keylookup_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	_ "uplancemail/internal/admin" // POST /api/admin/users/{id}/password
	"uplancemail/internal/apptest"
	"uplancemail/internal/crypt"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/keylookup"
)

// loginV2 signs in as a sign-in v2 browser does (prelogin, then the auth key).
func loginV2(t *testing.T, env *apptest.Env, login, password string) *apptest.Client {
	t.Helper()
	c := env.Client()
	var pre struct {
		Salt []byte          `json:"salt"`
		KDF  json.RawMessage `json:"kdf"`
	}
	if code := c.Post("/api/auth/prelogin", map[string]string{"login": login}, &pre); code != http.StatusOK {
		t.Fatalf("prelogin: HTTP %d", code)
	}
	k, err := crypt.ParseKDF(string(pre.KDF))
	if err != nil {
		t.Fatal(err)
	}
	master, err := crypt.DeriveMaster(password, pre.Salt, k)
	if err != nil {
		t.Fatal(err)
	}
	var sess httpapi.SessionDTO
	if code := c.Post("/api/auth/login", map[string]any{"login": login, "authKey": crypt.AuthKey(master, pre.Salt)}, &sess); code != http.StatusOK {
		t.Fatalf("v2 login as %s: HTTP %d", login, code)
	}
	c.CSRF = sess.CSRFToken
	return c
}

// M3: Bob pins Alice's key; an administrator resets Alice's password (a new
// key generation) and Alice signs in. Bob's next lookup must name the new
// key as a mismatch, not answer the old one silently.
func TestPinnedKeyMismatchAfterAdminReset(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	env.Admin("root@example.test", pw)
	alice := env.User("alice@example.test", pw)
	env.User("bob@example.test", pw)
	env.Login("alice@example.test", pw) // makes alice's key
	bob := env.Login("bob@example.test", pw)
	root := env.Login("root@example.test", pw)
	ctx := context.Background()

	var first keylookup.Result
	if st := bob.Get("/api/keys/lookup?email=alice@example.test", &first); st != http.StatusOK || !first.Usable || first.Source != keylookup.SourceUser {
		t.Fatalf("lookup: HTTP %d %+v", st, first)
	}
	if st := bob.Post("/api/keys/contacts", map[string]string{"publicKey": first.PublicKey, "email": "alice@example.test", "source": "pinned"}, nil); st != http.StatusCreated {
		t.Fatalf("pin: HTTP %d", st)
	}

	if st := root.Post("/api/admin/users/"+strconv.FormatInt(alice.ID, 10)+"/password", map[string]string{"password": "brand new secret"}, nil); st != http.StatusNoContent {
		t.Fatalf("admin reset: HTTP %d", st)
	}
	loginV2(t, env, "alice@example.test", "brand new secret")
	pk, err := env.App.Store.ActivePublicKey(ctx, alice.ID)
	if err != nil || strings.EqualFold(pk.Fingerprint, first.Fingerprint) {
		t.Fatalf("no new key generation: %v %v", pk, err)
	}

	var res keylookup.Result
	if st := bob.Get("/api/keys/lookup?email=alice@example.test", &res); st != http.StatusOK {
		t.Fatalf("lookup after the reset: HTTP %d", st)
	}
	if !res.Pinned || !strings.EqualFold(res.Fingerprint, first.Fingerprint) || res.Mismatch == nil ||
		res.Mismatch.Source != keylookup.SourceUser || !strings.EqualFold(res.Mismatch.Fingerprint, pk.Fingerprint) {
		t.Fatalf("no mismatch after the reset: %+v", res)
	}
}

// One key per address: a different key is refused until replace is
// confirmed; the replacement keeps a pin, and re-importing a pinned key
// does not unpin it.
func TestContactKeyReplace(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	env.User("alice@example.test", pw)
	alice := env.Login("alice@example.test", pw)
	one, _ := armoredKey(t, "carl@remote.example")
	two, _ := armoredKey(t, "carl@remote.example")

	var rows contacts
	if st := alice.Post("/api/keys/contacts", map[string]string{"publicKey": one, "source": "pinned"}, &rows); st != http.StatusCreated {
		t.Fatalf("pin: HTTP %d", st)
	}
	oldFP := rows.Items[0].Fingerprint
	// Re-imported as "imported": still pinned.
	if st := alice.Post("/api/keys/contacts", map[string]string{"publicKey": one}, &rows); st != http.StatusCreated || rows.Items[0].Source != "pinned" {
		t.Fatalf("re-import: HTTP %d %+v", st, rows.Items)
	}
	var e apptest.APIError
	if st := alice.Do(http.MethodPost, "/api/keys/contacts", map[string]string{"publicKey": two}, nil, &e); st != http.StatusConflict ||
		e.Error.Code != "key_exists" || !strings.EqualFold(e.Error.Fields["carl@remote.example"], oldFP) {
		t.Fatalf("second key: HTTP %d %+v", st, e)
	}
	var mine contacts
	if alice.Get("/api/keys/contacts", &mine); len(mine.Items) != 1 || mine.Items[0].Fingerprint != oldFP {
		t.Fatalf("refused import changed the keys: %+v", mine.Items)
	}
	if st := alice.Post("/api/keys/contacts", map[string]any{"publicKey": two, "replace": true}, &rows); st != http.StatusCreated {
		t.Fatalf("replace: HTTP %d", st)
	}
	if alice.Get("/api/keys/contacts", &mine); len(mine.Items) != 1 || mine.Items[0].Fingerprint == oldFP || mine.Items[0].Source != "pinned" {
		t.Fatalf("after replace: %+v", mine.Items)
	}
}
