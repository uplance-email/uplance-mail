package admin_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/crypt"
	"uplancemail/internal/httpapi"
)

// loginV2 signs in as a sign-in v2 browser does (docs/E2EE.md): prelogin,
// then the auth key derived from the password.
func loginV2(t *testing.T, env *apptest.Env, login, password string) (*apptest.Client, httpapi.SessionDTO, []byte) {
	t.Helper()
	c := env.Client()
	var pre struct {
		Version int             `json:"version"`
		Salt    []byte          `json:"salt"`
		KDF     json.RawMessage `json:"kdf"`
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
	return c, sess, crypt.KEKv2(master, pre.Salt)
}

// An admin password reset never shows the administrator a recovery key, and
// new mail stays sealed: the reset makes key generation 2 under the new
// password at once, and the user is asked to make a new recovery key.
func TestAdminResetMakesNewGeneration(t *testing.T) {
	env, root, _ := start(t)
	ctx := context.Background()
	ann, err := env.App.Store.UserByEmail(ctx, "ann@uplance.test")
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Items []struct {
			Email     string `json:"email"`
			Encrypted bool   `json:"encrypted"`
		} `json:"items"`
	}
	if root.Get("/api/admin/users?q=ann", &list); len(list.Items) != 1 || !list.Items[0].Encrypted {
		t.Fatalf("user list: %+v", list)
	}
	var body map[string]any
	if code := root.Post("/api/admin/users/"+strconv.FormatInt(ann.ID, 10)+"/password", map[string]string{"password": "brand new secret"}, &body); code != http.StatusNoContent || body != nil {
		t.Fatalf("password: HTTP %d %v", code, body)
	}
	st, err := env.App.Keys.StatusOf(ctx, ann.ID)
	if err != nil || !st.Enabled || st.Generations != 2 || st.RecoveryConfirmed {
		t.Fatalf("status after the reset: %+v %v", st, err)
	}
	var detail struct {
		User struct {
			Encrypted bool `json:"encrypted"`
		} `json:"user"`
	}
	if root.Get("/api/admin/users/"+strconv.FormatInt(ann.ID, 10), &detail); !detail.User.Encrypted {
		t.Fatal("detail says not encrypted after the reset")
	}

	// The account is on sign-in v2 now: the browser opens the new generation.
	_, sess, kek := loginV2(t, env, ann.AccountNumber, "brand new secret")
	if sess.RecoveryKey != "" || sess.Keys == nil || sess.Keys.Version != 2 || sess.Keys.NeedsSetup {
		t.Fatalf("login after the reset: %+v", sess.Keys)
	}
	opened := 0
	for _, sl := range sess.Keys.Slots {
		if _, err := crypt.UnwrapAK(kek, sl.Wrapped, crypt.SlotAAD(ann.ID, sl.Generation, crypt.SlotPassword, "")); err == nil {
			if sl.Generation != 2 {
				t.Fatalf("opened generation %d", sl.Generation)
			}
			opened++
		}
	}
	if opened != 1 {
		t.Fatal("the new password does not open generation 2")
	}
	if sess.User.AuthVersion != 2 {
		t.Fatalf("user DTO: %+v", sess.User)
	}
}
