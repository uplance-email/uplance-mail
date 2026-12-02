package accounts_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"uplancemail/internal/apptest"
	"uplancemail/internal/auth"
	"uplancemail/internal/crypt"
	"uplancemail/internal/store"
)

type createdAppPassword struct {
	AppPassword struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	} `json:"appPassword"`
	Password string `json:"password"`
}

func mailsTo(out *fakeOutbound, to string) []sentMail {
	out.mu.Lock()
	defer out.mu.Unlock()
	var got []sentMail
	for _, m := range out.sent {
		if m.To == to {
			got = append(got, m)
		}
	}
	return got
}

// appGone checks that an app password no longer signs in and that it and
// its key slots are gone.
func appGone(t *testing.T, env *apptest.Env, u *store.User, ap createdAppPassword, when string) {
	t.Helper()
	ctx := context.Background()
	if _, err := env.App.Auth.AuthenticateProtocol(ctx, "imap", u.Email, ap.Password, "192.0.2.9"); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("app password %s: %v", when, err)
	}
	if aps, _ := env.App.Store.ListAppPasswords(ctx, u.ID); len(aps) != 0 {
		t.Fatalf("%d app passwords %s", len(aps), when)
	}
	if slots, _ := env.App.Store.KeySlots(ctx, u.ID, crypt.SlotApp, ""); len(slots) != 0 {
		t.Fatalf("%d app slots %s", len(slots), when)
	}
}

// The user's own password change revokes every app password with its key
// slot (audit: one made by whoever knew the old password kept reading the
// mailbox after the change), and making one is announced by mail.
func TestPasswordChangeRevokesAppPasswords(t *testing.T) {
	env, out := start(t)
	ctx := context.Background()
	u := env.User("fritz@uplance.test", pw)
	recovery := "fritz@elsewhere.test"
	if err := env.App.Store.UpdateUser(ctx, u.ID, store.UserUpdate{RecoveryEmail: &recovery}); err != nil {
		t.Fatal(err)
	}
	c, _ := login(t, env, u.AccountNumber, pw)
	box := sealed(t, env, u.ID, "for the phone")

	var ap createdAppPassword
	if code := c.Post("/api/account/app-passwords", map[string]string{"name": "Phone", "password": pw}, &ap); code != http.StatusCreated {
		t.Fatalf("app password: HTTP %d", code)
	}
	if !opens(t, env, u, ap.Password, box, "for the phone") {
		t.Fatal("the app password does not open the mailbox")
	}

	// The notice: to the account and to its recovery address, with the
	// name and nothing secret.
	for _, to := range []string{u.Email, recovery} {
		got := mailsTo(out, to)
		if len(got) != 1 {
			t.Fatalf("%d notices to %s", len(got), to)
		}
		m := got[0]
		if s := subjectOf(m); s != "Neues App-Passwort für "+u.Email || !strings.Contains(m.Body, "„Phone“") ||
			!strings.Contains(m.Body, "/settings/security") || strings.Contains(m.Body, ap.Password) {
			t.Fatalf("notice to %s: %q %q", to, s, m.Body)
		}
	}

	if code := c.Post("/api/auth/password", map[string]string{"currentPassword": pw, "newPassword": "a changed password"}, nil); code != http.StatusNoContent {
		t.Fatalf("change: HTTP %d", code)
	}
	appGone(t, env, u, ap, "after the password change")
	if !opens(t, env, u, "a changed password", box, "for the phone") {
		t.Fatal("the new password does not open the mailbox")
	}
	// A new one works again.
	var ap2 createdAppPassword
	if code := c.Post("/api/account/app-passwords", map[string]string{"name": "Phone 2", "password": "a changed password"}, &ap2); code != http.StatusCreated {
		t.Fatalf("app password after the change: HTTP %d", code)
	}
	if _, err := env.App.Auth.AuthenticateProtocol(ctx, "imap", u.Email, ap2.Password, "192.0.2.9"); err != nil {
		t.Fatalf("new app password: %v", err)
	}
}

// The one-time switch to sign-in v2 at a sign-in is no password change:
// app passwords and their slots stay. The v2 password change then revokes
// them like the v1 one.
func TestSwitchToV2KeepsAppPasswordsV2ChangeRevokes(t *testing.T) {
	env, _ := start(t)
	ctx := context.Background()
	u := env.User("greta@uplance.test", pw)
	c, _ := login(t, env, u.AccountNumber, pw) // v1: makes the key
	box := sealed(t, env, u.ID, "hello greta")
	var ap createdAppPassword
	if code := c.Post("/api/account/app-passwords", map[string]string{"name": "Phone", "password": pw}, &ap); code != http.StatusCreated {
		t.Fatalf("app password: HTTP %d", code)
	}

	c2, sess, bk := signInV2(t, env, u.AccountNumber, pw)
	if n, _ := env.App.Store.UserByID(ctx, u.ID); n.AuthVersion != 2 {
		t.Fatalf("not switched: v%d", n.AuthVersion)
	}
	if aps, _ := env.App.Store.ListAppPasswords(ctx, u.ID); len(aps) != 1 {
		t.Fatalf("%d app passwords after the switch", len(aps))
	}
	au, err := env.App.Auth.AuthenticateProtocol(ctx, "imap", u.Email, ap.Password, "192.0.2.9")
	if err != nil {
		t.Fatalf("app password after the switch: %v", err)
	}
	if !opens(t, env, au, ap.Password, box, "hello greta") {
		t.Fatal("the app password no longer opens the mailbox after the switch")
	}

	// Password change v2: the browser re-wraps the generations it opened.
	un, _ := openAll(t, sess.Keys, bk.kek)
	newSalt := crypt.NewSalt()
	nk := deriveKeys(t, "a new password", newSalt, sess.Keys.KDF)
	var slots []map[string]any
	for _, x := range un {
		w, err := crypt.WrapAK(nk.kek, x.AK, crypt.SlotAAD(u.ID, x.Generation, crypt.SlotPassword, ""))
		if err != nil {
			t.Fatal(err)
		}
		slots = append(slots, map[string]any{"generation": x.Generation, "wrapped": w})
	}
	change := map[string]any{"oldAuthKey": bk.authKey, "newAuthKey": nk.authKey, "newSalt": newSalt, "slots": slots}
	if code := c2.Post("/api/auth/password", change, nil); code != http.StatusNoContent {
		t.Fatalf("v2 change: HTTP %d", code)
	}
	appGone(t, env, u, ap, "after the v2 password change")
}

// Turning mail apps off deletes the app passwords and moves the auth epoch
// in one transaction (audit: the bump ran separately and could fail after
// the delete, leaving connected mail apps running).
func TestMailAppsOffBumpsEpochInTheSameWrite(t *testing.T) {
	env, _ := start(t)
	ctx := context.Background()
	u := env.User("hanna@uplance.test", pw)
	if _, _, err := env.App.Auth.CreateAppPassword(ctx, u.ID, "Phone"); err != nil {
		t.Fatal(err)
	}
	e0, _, err := env.App.Store.AuthState(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.App.Store.SetMailApps(ctx, u.ID, false); err != nil {
		t.Fatal(err)
	}
	if e1, _, _ := env.App.Store.AuthState(ctx, u.ID); e1 != e0+1 {
		t.Fatalf("epoch %d -> %d", e0, e1)
	}
	if aps, _ := env.App.Store.ListAppPasswords(ctx, u.ID); len(aps) != 0 {
		t.Fatalf("%d app passwords with mail apps off", len(aps))
	}
	// Turning them on changes no credential and ends nothing.
	if err := env.App.Store.SetMailApps(ctx, u.ID, true); err != nil {
		t.Fatal(err)
	}
	if e2, _, _ := env.App.Store.AuthState(ctx, u.ID); e2 != e0+1 {
		t.Fatalf("mail apps on moved the epoch: %d -> %d", e0+1, e2)
	}
}
