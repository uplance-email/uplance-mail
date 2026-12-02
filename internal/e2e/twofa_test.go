package e2e_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
	"github.com/pquerna/otp/totp"

	"uplancemail/internal/app"
	"uplancemail/internal/apptest"
	"uplancemail/internal/auth"
)

// imapLogin opens an IMAPS connection, sends LOGIN and returns the tagged reply.
func imapLogin(t *testing.T, env *apptest.Env, user, password string) string {
	t.Helper()
	c, err := tls.Dial("tcp", env.App.Addr(app.ListenIMAPS), env.TLSClientConfig())
	if err != nil {
		t.Fatalf("dial imaps: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	rd := bufio.NewReader(c)
	if _, err := rd.ReadString('\n'); err != nil { // greeting
		t.Fatal(err)
	}
	if _, err := c.Write([]byte(`a1 LOGIN "` + user + `" "` + password + "\"\r\n")); err != nil {
		t.Fatal(err)
	}
	for {
		line, err := rd.ReadString('\n')
		if err != nil {
			t.Fatalf("imap login reply: %v", err)
		}
		if strings.HasPrefix(line, "a1 ") {
			return strings.TrimSpace(line)
		}
	}
}

// smtpAuth tries AUTH PLAIN on the implicit-TLS submission port.
func smtpAuth(t *testing.T, env *apptest.Env, user, password string) error {
	t.Helper()
	c, err := smtp.DialTLS(env.App.Addr(app.ListenSubmissions), env.TLSClientConfig())
	if err != nil {
		t.Fatalf("dial submissions: %v", err)
	}
	defer c.Close()
	return c.Auth(sasl.NewPlainClient("", user, password))
}

// Two-factor authentication through the complete server: web sign-in in two
// steps, mail clients need an app password (and are told so), the admin
// module's routes obey auth.require_2fa_admins.
func TestTwoFactorEndToEnd(t *testing.T) {
	env := apptest.Start(t)
	env.Domain("example.test")
	ctx := context.Background()
	u := env.User("alice@example.test", password)
	env.Admin("root@example.test", password)
	env.Admin("second@example.test", password)
	now := time.Now()
	env.App.Auth.SetClock(func() time.Time { return now })

	// enroll turns the authenticator app on and returns its secret.
	enroll := func(c *apptest.Client) string {
		t.Helper()
		var ra struct{ ReauthToken string }
		if s := c.Post("/api/account/2fa/reauth", map[string]string{"password": password}, &ra); s != http.StatusOK {
			t.Fatalf("reauth: %d", s)
		}
		var setup struct{ Secret string }
		if s := c.Post("/api/account/2fa/totp/begin", map[string]string{"reauthToken": ra.ReauthToken}, &setup); s != http.StatusOK {
			t.Fatalf("totp begin: %d", s)
		}
		code, _ := totp.GenerateCode(setup.Secret, now)
		var res struct {
			Status        struct{ Enabled bool }
			RecoveryCodes []string
		}
		if s := c.Post("/api/account/2fa/totp/confirm", map[string]string{"code": code}, &res); s != http.StatusOK || !res.Status.Enabled || len(res.RecoveryCodes) != auth.RecoveryCodeCount {
			t.Fatalf("totp confirm: %d %+v", s, res)
		}
		now = now.Add(30 * time.Second)
		return setup.Secret
	}

	// --- before 2FA: the account password works for mail clients
	if reply := imapLogin(t, env, "alice@example.test", password); !strings.HasPrefix(reply, "a1 OK") {
		t.Fatalf("imap before 2FA: %s", reply)
	}
	alice := env.Login("alice@example.test", password)
	secret := enroll(alice)
	appPw, ap, err := env.App.Auth.CreateAppPassword(ctx, u.ID, "phone")
	if err != nil {
		t.Fatal(err)
	}
	// The web login gave alice a key: the app password needs its key slot,
	// as the app-password API makes it (docs/E2EE.md).
	un, err := env.App.Keys.UnlockPassword(ctx, u.ID, password)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.App.Keys.AddAppSlot(ctx, u.ID, ap.ID, appPw, un); err != nil {
		t.Fatal(err)
	}

	// --- mail clients: refused with a clear text, app password works
	reply := imapLogin(t, env, "alice@example.test", password)
	if !strings.HasPrefix(reply, "a1 NO") || !strings.Contains(reply, "AUTHENTICATIONFAILED") || !strings.Contains(reply, auth.AppPasswordRequiredMessage) {
		t.Fatalf("imap with the account password: %s", reply)
	}
	if reply := imapLogin(t, env, "alice@example.test", "not the password"); !strings.HasPrefix(reply, "a1 NO") || strings.Contains(reply, auth.AppPasswordRequiredMessage) || !strings.Contains(reply, auth.InvalidCredentialsMessage) {
		t.Fatalf("imap with a wrong password: %s", reply)
	}
	if reply := imapLogin(t, env, "alice@example.test", appPw); !strings.HasPrefix(reply, "a1 OK") {
		t.Fatalf("imap with an app password: %s", reply)
	}
	var se *smtp.SMTPError
	if err := smtpAuth(t, env, "alice@example.test", password); !errors.As(err, &se) || se.Code != 535 || !strings.Contains(se.Message, auth.AppPasswordRequiredMessage) {
		t.Fatalf("smtp with the account password: %v", err)
	}
	if err := smtpAuth(t, env, "alice@example.test", appPw); err != nil {
		t.Fatalf("smtp with an app password: %v", err)
	}

	// --- web: two steps
	c := env.Client()
	var step struct {
		MFARequired bool
		MFAToken    string
		CSRFToken   string
	}
	if s := c.Post("/api/auth/login", map[string]string{"email": "alice@example.test", "password": password}, &step); s != http.StatusOK || !step.MFARequired || step.CSRFToken != "" {
		t.Fatalf("password step: %d %+v", s, step)
	}
	if s := c.Get("/api/mailboxes", nil); s != http.StatusUnauthorized {
		t.Fatalf("mail readable with the password alone: %d", s)
	}
	code, _ := totp.GenerateCode(secret, now)
	if s := c.Post("/api/auth/mfa/verify", map[string]string{"mfaToken": step.MFAToken, "code": code}, &step); s != http.StatusOK || step.CSRFToken == "" {
		t.Fatalf("second step: %d", s)
	}
	if s := c.Get("/api/mailboxes", nil); s != http.StatusOK {
		t.Fatalf("mailboxes after the second step: %d", s)
	}

	// --- administrators
	root := env.Login("root@example.test", password)
	var detail struct {
		Enabled bool
		TOTP    bool
	}
	if s := root.Get("/api/admin/users/"+itoa(u.ID)+"/2fa", &detail); s != http.StatusOK || !detail.Enabled || !detail.TOTP {
		t.Fatalf("admin 2FA status: %d %+v", s, detail)
	}
	enroll(root)
	if s := root.Put("/api/admin/2fa/settings", map[string]bool{"requireAdmins": true}, nil); s != http.StatusOK {
		t.Fatalf("require 2FA for admins: %d", s)
	}
	second := env.Login("second@example.test", password)
	var e apptest.APIError
	for _, path := range []string{"/api/admin/users", "/api/admin/stats", "/api/admin/audit"} {
		if s := second.Do("GET", path, nil, nil, &e); s != http.StatusForbidden || e.Error.Code != "admin_2fa_required" {
			t.Fatalf("%s for an admin without 2FA: %d %+v", path, s, e)
		}
		if s := root.Get(path, nil); s != http.StatusOK {
			t.Fatalf("%s for an admin with 2FA: %d", path, s)
		}
	}
	if s := second.Get("/api/mailboxes", nil); s != http.StatusOK {
		t.Fatalf("ordinary routes for the blocked admin: %d", s)
	}
	enroll(second)
	if s := second.Get("/api/admin/users", nil); s != http.StatusOK {
		t.Fatalf("admin routes after enrolling: %d", s)
	}

	// --- admin reset: 2FA off, sessions gone, password login works again
	if s := root.Post("/api/admin/users/"+itoa(u.ID)+"/2fa/reset", map[string]any{}, &detail); s != http.StatusOK || detail.Enabled {
		t.Fatalf("admin reset: %d %+v", s, detail)
	}
	if s := c.Get("/api/me", nil); s != http.StatusUnauthorized {
		t.Fatalf("session survived the admin reset: %d", s)
	}
	if reply := imapLogin(t, env, "alice@example.test", password); !strings.HasPrefix(reply, "a1 OK") {
		t.Fatalf("imap after the reset: %s", reply)
	}
	env.Login("alice@example.test", password)
}

// auth.require_2fa_admins holds on every route, not only the Admin ones:
// many User routes give administrators more by looking at the user's
// IsAdmin (every domain and its mailboxes, ...). An administrator without
// 2FA used to be refused on /api/admin/* and still could set any user's
// password through /api/domains/{id}/mailboxes/{uid}/password.
func TestAdminWithoutTwoFactorIsAnOrdinaryUser(t *testing.T) {
	env := apptest.Start(t)
	ctx := context.Background()
	env.Domain("example.test")
	env.Admin("root@example.test", password)
	victim := env.User("victim@example.test", password)
	d, err := env.App.Store.DomainByName(ctx, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	mailboxes := "/api/domains/" + itoa(d.ID) + "/mailboxes"
	setPassword := mailboxes + "/" + itoa(victim.ID) + "/password"
	c := env.Login("root@example.test", password)
	if s := c.Get(mailboxes, nil); s != http.StatusOK {
		t.Fatalf("mailboxes of a platform domain, requirement off: %d", s)
	}

	if err := env.App.Store.SetSetting(ctx, auth.SettingRequireAdminMFA, "1"); err != nil {
		t.Fatal(err)
	}
	var e apptest.APIError
	if s := c.Do(http.MethodGet, "/api/admin/users", nil, nil, &e); s != http.StatusForbidden || e.Error.Code != "admin_2fa_required" {
		t.Fatalf("admin route: %d %+v", s, e)
	}
	if s := c.Get(mailboxes, nil); s != http.StatusNotFound {
		t.Fatalf("mailboxes of a platform domain without 2FA: %d", s)
	}
	if s := c.Post(setPassword, map[string]string{"password": "chosen by the intruder 1"}, nil); s != http.StatusNotFound {
		t.Fatalf("setting a user's password without 2FA: %d", s)
	}
	if s := env.Client().Post("/api/auth/login", map[string]string{"email": "victim@example.test", "password": "chosen by the intruder 1"}, nil); s != http.StatusUnauthorized {
		t.Fatalf("the user's password was changed (login: %d)", s)
	}
	// They are still told that they are an administrator (the app then asks
	// for 2FA), and the rules for administrators still bind them.
	var me struct{ User struct{ IsAdmin bool } }
	if s := c.Get("/api/me", &me); s != http.StatusOK || !me.User.IsAdmin {
		t.Fatalf("/api/me: %d %+v", s, me)
	}
	var twoFA struct{ RequiredForAdmins bool }
	if s := c.Get("/api/account/2fa", &twoFA); s != http.StatusOK || !twoFA.RequiredForAdmins {
		t.Fatalf("/api/account/2fa: %d %+v", s, twoFA)
	}
	e = apptest.APIError{}
	if s := c.Do(http.MethodPost, "/api/account/delete", map[string]string{"password": password}, nil, &e); s != http.StatusBadRequest || e.Error.Code != "admin_account" {
		t.Fatalf("deleting the administrator account: %d %+v", s, e)
	}
}
