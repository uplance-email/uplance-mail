package accounts_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/apptest"
	"uplancemail/internal/auth"
	"uplancemail/internal/store"
)

const (
	tfaUser  = "alice@uplance.test"
	hostMain = "mail.test"
	hostAlt  = "alt.test"
)

func startTwoFA(t *testing.T) (*apptest.Env, *fakeOutbound, *clock) {
	t.Helper()
	env, out := start(t, apptest.WithEnv("UPLANCEMAIL_AUTH_WEB_HOSTS", hostMain+", "+hostAlt))
	return env, out, newClock(env)
}

// signIn opens a session for a user without 2FA.
func signIn(t *testing.T, env *apptest.Env, host, email, password string) *web {
	t.Helper()
	w := newWeb(t, env, host)
	if r, status, e := w.password(email, password); status != http.StatusOK || r.MFARequired {
		t.Fatalf("login %s: %d %+v %+v", email, status, r, e)
	}
	return w
}

// signInTOTP signs in with password + authenticator code.
func signInTOTP(t *testing.T, env *apptest.Env, clk *clock, host, email, password, secret string) *web {
	t.Helper()
	w := newWeb(t, env, host)
	r, status, e := w.password(email, password)
	if status != http.StatusOK || !r.MFARequired {
		t.Fatalf("password step for %s: %d %+v %+v", email, status, r, e)
	}
	if status, e := w.finish("/api/auth/mfa/verify", map[string]string{"mfaToken": r.MFAToken, "code": clk.code(t, secret)}); status != http.StatusOK {
		t.Fatalf("second step for %s: %d %+v", email, status, e)
	}
	clk.step()
	return w
}

func TestTOTPEnrollmentAndLogin(t *testing.T) {
	env, _, clk := startTwoFA(t)
	ctx := context.Background()
	u := env.User(tfaUser, pw)
	w := signIn(t, env, hostMain, tfaUser, pw)
	other := signIn(t, env, hostMain, tfaUser, pw) // a second browser

	var st twoFAStatus
	if status, _ := w.get("/api/account/2fa", &st); status != http.StatusOK || st.Enabled || st.TOTP || !st.PasskeysAvailable {
		t.Fatalf("initial status: %d %+v", status, st)
	}

	// Changes need the password.
	if status, e := w.post("/api/account/2fa/totp/begin", map[string]string{"reauthToken": ""}, nil); status != http.StatusForbidden || e.Error.Code != "reauth_required" {
		t.Fatalf("begin without confirmation: %d %+v", status, e)
	}
	if status, e := w.post("/api/account/2fa/reauth", map[string]string{"password": "not the password"}, nil); status != http.StatusUnprocessableEntity || e.Error.Fields["password"] == "" ||
		e.Error.FieldCodes["password"] != "current_password_wrong" {
		t.Fatalf("reauth with a wrong password: %d %+v", status, e)
	}
	token := w.reauth(pw, "")
	if status, e := other.post("/api/account/2fa/totp/begin", map[string]string{"reauthToken": token}, nil); status != http.StatusForbidden {
		t.Fatalf("reauth token accepted from another session: %d %+v", status, e)
	}
	var setup struct{ Secret, URL, QR string }
	if status, e := w.post("/api/account/2fa/totp/begin", map[string]string{"reauthToken": token}, &setup); status != http.StatusOK {
		t.Fatalf("begin: %d %+v", status, e)
	}
	if len(setup.Secret) != 32 || !strings.HasPrefix(setup.URL, "otpauth://totp/") || !strings.Contains(setup.URL, "alice@uplance.test") ||
		!strings.HasPrefix(setup.QR, "data:image/png;base64,iVBOR") {
		t.Fatalf("setup: secret %q url %q qr %.40q", setup.Secret, setup.URL, setup.QR)
	}
	// The token paid for one change.
	if status, e := w.post("/api/account/2fa/totp/begin", map[string]string{"reauthToken": token}, nil); status != http.StatusForbidden || e.Error.Code != "reauth_required" {
		t.Fatalf("reauth token reused: %d %+v", status, e)
	}
	// Not active until a code is confirmed.
	if on, _ := env.App.Auth.MFAEnabled(ctx, u.ID); on {
		t.Fatal("2FA on before the code was confirmed")
	}
	if status, e := w.post("/api/account/2fa/totp/confirm", map[string]string{"code": "000000"}, nil); status != http.StatusUnprocessableEntity || e.Error.Fields["code"] == "" ||
		e.Error.FieldCodes["code"] != "totp_mismatch" {
		t.Fatalf("confirm with a wrong code: %d %+v", status, e)
	}
	confirmCode := clk.code(t, setup.Secret)
	var res changeResult
	if status, e := w.post("/api/account/2fa/totp/confirm", map[string]string{"code": confirmCode}, &res); status != http.StatusOK {
		t.Fatalf("confirm: %d %+v", status, e)
	}
	if !res.Status.Enabled || !res.Status.TOTP || len(res.RecoveryCodes) != auth.RecoveryCodeCount || res.Status.RecoveryCodesLeft != auth.RecoveryCodeCount {
		t.Fatalf("after confirm: %+v", res)
	}
	for _, c := range res.RecoveryCodes {
		if len(c) != 19 || strings.Count(c, "-") != 3 {
			t.Fatalf("recovery code format %q", c)
		}
	}

	// Turning 2FA on bumps the auth epoch and ends the other sessions, not this one.
	if after, _ := env.App.Store.UserByID(ctx, u.ID); after.AuthEpoch == u.AuthEpoch {
		t.Fatal("auth epoch not bumped when 2FA was turned on")
	}
	if !w.signedIn() || other.signedIn() {
		t.Fatalf("sessions after enabling: this=%v other=%v, want true/false", w.signedIn(), other.signedIn())
	}
	// The change is audited.
	audited := false
	entries, _ := env.App.Store.ListAudit(ctx, 0, 50)
	for _, e := range entries {
		if e.Action == "auth.2fa.totp_enabled" && e.UserID == u.ID {
			audited = true
		}
	}
	if !audited {
		t.Fatal("enabling 2FA was not audited")
	}

	// --- signing in
	b := newWeb(t, env, hostMain)
	// A wrong password looks the same as for any account, with or without 2FA.
	if _, status, e := b.password(tfaUser, "wrong password"); status != http.StatusUnauthorized || e.Error.Code != "invalid_credentials" {
		t.Fatalf("wrong password: %d %+v", status, e)
	}
	if _, status, e := b.password("nobody@uplance.test", "wrong password"); status != http.StatusUnauthorized || e.Error.Code != "invalid_credentials" {
		t.Fatalf("unknown account: %d %+v", status, e)
	}
	r, status, e := b.password(tfaUser, pw)
	if status != http.StatusOK || !r.MFARequired || r.MFAToken == "" || r.CSRFToken != "" {
		t.Fatalf("password step: %d %+v %+v", status, r, e)
	}
	if len(r.Methods) != 2 || r.Methods[0] != "totp" || r.Methods[1] != "recovery" {
		t.Fatalf("methods: %v", r.Methods)
	}
	if b.signedIn() {
		t.Fatal("the password alone opened a session")
	}
	if status, e := b.finish("/api/auth/mfa/verify", map[string]string{"mfaToken": r.MFAToken, "code": "123456"}); status != http.StatusUnauthorized || e.Error.Code != "invalid_code" {
		t.Fatalf("wrong code: %d %+v", status, e)
	}
	// The code that confirmed the enrollment was used: it is refused now.
	if status, e := b.finish("/api/auth/mfa/verify", map[string]string{"mfaToken": r.MFAToken, "code": confirmCode}); status != http.StatusUnauthorized {
		t.Fatalf("replayed code: %d %+v", status, e)
	}
	if status, e := b.finish("/api/auth/mfa/verify", map[string]string{"mfaToken": "no-such-token", "code": "123456"}); status != http.StatusBadRequest || e.Error.Code != "mfa_expired" {
		t.Fatalf("unknown token: %d %+v", status, e)
	}
	clk.step()
	code := clk.code(t, setup.Secret)
	if status, e := b.finish("/api/auth/mfa/verify", map[string]string{"mfaToken": r.MFAToken, "code": code[:3] + " " + code[3:]}); status != http.StatusOK {
		t.Fatalf("right code: %d %+v", status, e)
	}
	if !b.signedIn() {
		t.Fatal("no session after the second step")
	}
	// The pending token is single-use, and so is the code.
	c := newWeb(t, env, hostMain)
	if status, e := c.finish("/api/auth/mfa/verify", map[string]string{"mfaToken": r.MFAToken, "code": code}); status != http.StatusBadRequest || e.Error.Code != "mfa_expired" {
		t.Fatalf("pending token reused: %d %+v", status, e)
	}
	r2, _, _ := c.password(tfaUser, pw)
	if status, e := c.finish("/api/auth/mfa/verify", map[string]string{"mfaToken": r2.MFAToken, "code": code}); status != http.StatusUnauthorized || c.signedIn() {
		t.Fatalf("code accepted twice: %d %+v", status, e)
	}
	// One step of clock drift either way is fine; two are not.
	clk.step()
	clk.step()
	drift := clk.code(t, setup.Secret)
	clk.now = clk.now.Add(-30 * time.Second) // the server is one step behind the phone
	if status, e := c.finish("/api/auth/mfa/verify", map[string]string{"mfaToken": r2.MFAToken, "code": drift}); status != http.StatusOK {
		t.Fatalf("code one step ahead: %d %+v", status, e)
	}
	clk.now = clk.now.Add(5 * time.Minute)
	stale := clk.code(t, setup.Secret)
	clk.now = clk.now.Add(90 * time.Second)
	d := newWeb(t, env, hostMain)
	r3, _, _ := d.password(tfaUser, pw)
	if status, _ := d.finish("/api/auth/mfa/verify", map[string]string{"mfaToken": r3.MFAToken, "code": stale}); status != http.StatusUnauthorized {
		t.Fatalf("code three steps old accepted: %d", status)
	}
	// A pending token expires after five minutes.
	clk.now = clk.now.Add(6 * time.Minute)
	if status, e := d.finish("/api/auth/mfa/verify", map[string]string{"mfaToken": r3.MFAToken, "code": clk.code(t, setup.Secret)}); status != http.StatusBadRequest || e.Error.Code != "mfa_expired" {
		t.Fatalf("expired pending token: %d %+v", status, e)
	}

	// A second authenticator cannot be added on top.
	clk.now = clk.now.Add(16 * time.Minute) // past the window of the wrong codes above
	if status, e := b.post("/api/account/2fa/totp/begin", map[string]string{"reauthToken": b.reauth(pw, clk.code(t, setup.Secret))}, nil); status != http.StatusConflict {
		t.Fatalf("second authenticator: %d %+v", status, e)
	}
}

func TestRecoveryCodes(t *testing.T) {
	env, _, clk := startTwoFA(t)
	env.User(tfaUser, pw)
	w := signIn(t, env, hostMain, tfaUser, pw)
	secret, codes := enrollTOTP(t, w, clk, pw, "")

	// A recovery code signs in once.
	b := newWeb(t, env, hostMain)
	r, _, _ := b.password(tfaUser, pw)
	if status, e := b.finish("/api/auth/mfa/verify", map[string]string{"mfaToken": r.MFAToken, "code": strings.ToUpper(codes[0])}); status != http.StatusOK || !b.signedIn() {
		t.Fatalf("recovery code: %d %+v", status, e)
	}
	c := newWeb(t, env, hostMain)
	r, _, _ = c.password(tfaUser, pw)
	if status, e := c.finish("/api/auth/mfa/verify", map[string]string{"mfaToken": r.MFAToken, "code": codes[0]}); status != http.StatusUnauthorized || c.signedIn() {
		t.Fatalf("recovery code accepted twice: %d %+v", status, e)
	}
	var st twoFAStatus
	if _, _ = b.get("/api/account/2fa", &st); st.RecoveryCodesLeft != auth.RecoveryCodeCount-1 {
		t.Fatalf("codes left: %d", st.RecoveryCodesLeft)
	}

	// New codes need password + second factor, and replace the old ones.
	if status, e := b.post("/api/account/2fa/reauth", map[string]string{"password": pw}, nil); status != http.StatusUnprocessableEntity || e.Error.Fields["code"] == "" ||
		e.Error.FieldCodes["code"] != "second_factor_required" {
		t.Fatalf("reauth without a second factor while 2FA is on: %d %+v", status, e)
	}
	if status, e := b.post("/api/account/2fa/reauth", map[string]string{"password": pw, "code": "000000"}, nil); status != http.StatusUnprocessableEntity || e.Error.Fields["code"] == "" ||
		e.Error.FieldCodes["code"] != "code_not_accepted" {
		t.Fatalf("reauth with a wrong code: %d %+v", status, e)
	}
	var res changeResult
	if status, e := b.post("/api/account/2fa/recovery-codes", map[string]string{"reauthToken": b.reauth(pw, clk.code(t, secret))}, &res); status != http.StatusOK {
		t.Fatalf("regenerate: %d %+v", status, e)
	}
	clk.step()
	if len(res.RecoveryCodes) != auth.RecoveryCodeCount || res.Status.RecoveryCodesLeft != auth.RecoveryCodeCount || res.RecoveryCodes[0] == codes[1] {
		t.Fatalf("regenerated: %+v", res)
	}
	if !b.signedIn() {
		t.Fatal("regenerating codes ended the session")
	}
	d := newWeb(t, env, hostMain)
	r, _, _ = d.password(tfaUser, pw)
	if status, _ := d.finish("/api/auth/mfa/verify", map[string]string{"mfaToken": r.MFAToken, "code": codes[1]}); status != http.StatusUnauthorized {
		t.Fatalf("old recovery code still works: %d", status)
	}
	if status, e := d.finish("/api/auth/mfa/verify", map[string]string{"mfaToken": r.MFAToken, "code": res.RecoveryCodes[3]}); status != http.StatusOK {
		t.Fatalf("new recovery code: %d %+v", status, e)
	}
	// A recovery code also confirms a change (and is spent by it).
	if status, e := d.post("/api/account/2fa/disable", map[string]string{"reauthToken": d.reauth(pw, res.RecoveryCodes[4])}, &st); status != http.StatusOK || st.Enabled || st.RecoveryCodesLeft != 0 {
		t.Fatalf("disable with a recovery code: %d %+v %+v", status, e, st)
	}
}

func TestSecondFactorRateLimit(t *testing.T) {
	env, _, clk := startTwoFA(t)
	env.User(tfaUser, pw)
	env.User("bob@uplance.test", pw)
	secret, _ := enrollTOTP(t, signIn(t, env, hostMain, tfaUser, pw), clk, pw, "")
	bobSecret, _ := enrollTOTP(t, signIn(t, env, hostMain, "bob@uplance.test", pw), clk, pw, "")

	b := newWeb(t, env, hostMain)
	r, _, _ := b.password(tfaUser, pw)
	for i := 0; i < 5; i++ {
		if status, e := b.finish("/api/auth/mfa/verify", map[string]string{"mfaToken": r.MFAToken, "code": "000000"}); status != http.StatusUnauthorized {
			t.Fatalf("wrong code %d: %d %+v", i, status, e)
		}
	}
	// Five wrong codes burn the pending token ...
	if status, e := b.finish("/api/auth/mfa/verify", map[string]string{"mfaToken": r.MFAToken, "code": clk.code(t, secret)}); status != http.StatusBadRequest || e.Error.Code != "mfa_expired" {
		t.Fatalf("pending token after five failures: %d %+v", status, e)
	}
	// ... and lock the account's second step for a while, even for the right code.
	r, status, _ := b.password(tfaUser, pw)
	if status != http.StatusOK || !r.MFARequired {
		t.Fatalf("password step while locked: %d", status)
	}
	if status, e := b.finish("/api/auth/mfa/verify", map[string]string{"mfaToken": r.MFAToken, "code": clk.code(t, secret)}); status != http.StatusTooManyRequests || e.Error.Code != "rate_limited" {
		t.Fatalf("right code while locked: %d %+v", status, e)
	}
	if b.signedIn() {
		t.Fatal("signed in despite the lock")
	}
	// Another account from the same address is unaffected.
	signInTOTP(t, env, clk, hostMain, "bob@uplance.test", pw, bobSecret)

	// The limit is a window: later the right code works again.
	clk.now = clk.now.Add(16 * time.Minute)
	r, _, _ = b.password(tfaUser, pw)
	if status, e := b.finish("/api/auth/mfa/verify", map[string]string{"mfaToken": r.MFAToken, "code": clk.code(t, secret)}); status != http.StatusOK {
		t.Fatalf("after the window: %d %+v", status, e)
	}
}

func TestProtocolLoginWithTwoFA(t *testing.T) {
	env, _, clk := startTwoFA(t)
	ctx := context.Background()
	u := env.User(tfaUser, pw)
	a := env.App.Auth
	for _, proto := range []string{"imap", "smtp", "dav"} {
		if _, err := a.AuthenticateProtocol(ctx, proto, tfaUser, pw, "192.0.2.7"); err != nil {
			t.Fatalf("%s with the account password before 2FA: %v", proto, err)
		}
	}
	w := signIn(t, env, hostMain, tfaUser, pw)
	secret, _ := enrollTOTP(t, w, clk, pw, "")
	appPw, _, err := a.CreateAppPassword(ctx, u.ID, "phone")
	if err != nil {
		t.Fatal(err)
	}
	for _, proto := range []string{"imap", "smtp", "dav"} {
		// Many tries: a retrying mail client must not run into the rate limit
		// and lock out the app password.
		for i := 0; i < 12; i++ {
			_, err := a.AuthenticateProtocol(ctx, proto, tfaUser, pw, "192.0.2.7")
			if !errors.Is(err, auth.ErrAppPasswordRequired) || !errors.Is(err, auth.ErrInvalidCredentials) {
				t.Fatalf("%s with the account password, try %d: %v", proto, i, err)
			}
		}
		if got, err := a.AuthenticateProtocol(ctx, proto, tfaUser, appPw, "192.0.2.7"); err != nil || got.ID != u.ID {
			t.Fatalf("%s with an app password: %v", proto, err)
		}
		// A wrong password learns nothing about 2FA.
		if _, err := a.AuthenticateProtocol(ctx, proto, tfaUser, "wrong password", "192.0.2.8"); !errors.Is(err, auth.ErrInvalidCredentials) || errors.Is(err, auth.ErrAppPasswordRequired) {
			t.Fatalf("%s with a wrong password: %v", proto, err)
		}
	}
	if !strings.Contains(auth.AppPasswordRequiredMessage, "use an app password") {
		t.Fatal("message")
	}

	// Turning 2FA off needs password + second factor; then the password works again.
	if status, e := w.post("/api/account/2fa/disable", map[string]string{"reauthToken": ""}, nil); status != http.StatusForbidden {
		t.Fatalf("disable without confirmation: %d %+v", status, e)
	}
	if status, e := w.post("/api/account/2fa/reauth", map[string]string{"password": pw}, nil); status != http.StatusUnprocessableEntity || e.Error.Fields["code"] == "" {
		t.Fatalf("password alone accepted for turning 2FA off: %d %+v", status, e)
	}
	if status, e := w.post("/api/account/2fa/reauth", map[string]string{"password": "wrong password", "code": clk.code(t, secret)}, nil); status != http.StatusUnprocessableEntity || e.Error.Fields["password"] == "" {
		t.Fatalf("second factor alone accepted for turning 2FA off: %d %+v", status, e)
	}
	before, _ := env.App.Store.UserByID(ctx, u.ID)
	other := signInTOTP(t, env, clk, hostMain, tfaUser, pw, secret)
	var st twoFAStatus
	if status, e := w.post("/api/account/2fa/disable", map[string]string{"reauthToken": w.reauth(pw, clk.code(t, secret))}, &st); status != http.StatusOK || st.Enabled || st.TOTP {
		t.Fatalf("disable: %d %+v %+v", status, e, st)
	}
	after, _ := env.App.Store.UserByID(ctx, u.ID)
	if after.AuthEpoch == before.AuthEpoch || other.signedIn() || !w.signedIn() {
		t.Fatalf("turning 2FA off: epoch %d -> %d, other session %v, this session %v", before.AuthEpoch, after.AuthEpoch, other.signedIn(), w.signedIn())
	}
	if _, err := a.AuthenticateProtocol(ctx, "imap", tfaUser, pw, "192.0.2.7"); err != nil {
		t.Fatalf("account password after turning 2FA off: %v", err)
	}
	if _, err := a.AuthenticateProtocol(ctx, "imap", tfaUser, appPw, "192.0.2.7"); err != nil {
		t.Fatalf("app password after turning 2FA off: %v", err)
	}
	if r, status, _ := newWeb(t, env, hostMain).password(tfaUser, pw); status != http.StatusOK || r.MFARequired {
		t.Fatalf("login after turning 2FA off: %d %+v", status, r)
	}
}

// fresh empties the options before they are decoded into again.
func fresh(o *requestOptions) *requestOptions {
	*o = requestOptions{}
	return o
}

func TestPasskeys(t *testing.T) {
	env, _, clk := startTwoFA(t)
	ctx := context.Background()
	u := env.User(tfaUser, pw)
	w := signIn(t, env, hostMain, tfaUser, pw)

	var methods struct{ Passkeys bool }
	if _, _ = w.get("/api/auth/methods", &methods); !methods.Passkeys {
		t.Fatal("passkeys not offered on a configured host")
	}
	if _, _ = w.on("evil.test").get("/api/auth/methods", &methods); methods.Passkeys {
		t.Fatal("passkeys offered on a foreign host")
	}
	evil := signIn(t, env, "evil.test", tfaUser, pw) // the password works under any name; passkeys do not
	if status, e := evil.post("/api/account/2fa/passkeys/begin", map[string]string{"reauthToken": evil.reauth(pw, ""), "name": "x"}, nil); status != http.StatusBadRequest || e.Error.Code != "passkeys_unavailable" {
		t.Fatalf("registration on a foreign host: %d %+v", status, e)
	}

	// --- registration (the first method: turns 2FA on, hands out recovery codes)
	if status, e := w.post("/api/account/2fa/passkeys/begin", map[string]string{"reauthToken": "", "name": "Laptop"}, nil); status != http.StatusForbidden {
		t.Fatalf("registration without confirmation: %d %+v", status, e)
	}
	// An answer collected on another origin (phishing) is refused.
	var opts creationOptions
	if status, e := w.post("/api/account/2fa/passkeys/begin", map[string]string{"reauthToken": w.reauth(pw, ""), "name": "Laptop"}, &opts); status != http.StatusOK {
		t.Fatalf("begin: %d %+v", status, e)
	}
	if status, e := w.post("/api/account/2fa/passkeys/finish", map[string]any{"token": opts.Token, "credential": newPasskey(t).create(opts, "http://evil.test")}, nil); status != http.StatusUnauthorized || e.Error.Code != "passkey_failed" {
		t.Fatalf("registration from a foreign origin: %d %+v", status, e)
	}
	// ... and that ceremony is over: its token cannot be answered again.
	if status, e := w.post("/api/account/2fa/passkeys/finish", map[string]any{"token": opts.Token, "credential": newPasskey(t).create(opts, w.origin())}, nil); status != http.StatusBadRequest || e.Error.Code != "mfa_expired" {
		t.Fatalf("ceremony answered twice: %d %+v", status, e)
	}
	pk, res := registerPasskey(t, w, "Laptop", w.reauth(pw, ""))
	if !res.Status.Enabled || len(res.Status.Passkeys) != 1 || len(res.RecoveryCodes) != auth.RecoveryCodeCount {
		t.Fatalf("after registration: %+v", res)
	}
	if p := res.Status.Passkeys[0]; p.Name != "Laptop" || p.Host != hostMain || !p.UsableHere || p.LastUsedAt != nil {
		t.Fatalf("passkey: %+v", p)
	}
	if _, err := env.App.Auth.AuthenticateProtocol(ctx, "imap", tfaUser, pw, "192.0.2.7"); !errors.Is(err, auth.ErrAppPasswordRequired) {
		t.Fatalf("a passkey alone must turn 2FA on for mail clients too: %v", err)
	}

	// --- second step with the passkey
	b := newWeb(t, env, hostMain)
	r, _, _ := b.password(tfaUser, pw)
	if len(r.Methods) != 2 || r.Methods[0] != "passkey" || r.Methods[1] != "recovery" {
		t.Fatalf("methods: %v", r.Methods)
	}
	var req requestOptions
	if status, e := b.post("/api/auth/mfa/passkey/begin", map[string]string{"mfaToken": r.MFAToken}, fresh(&req)); status != http.StatusOK {
		t.Fatalf("mfa passkey begin: %d %+v", status, e)
	}
	if req.PublicKey.RPID != hostMain || len(req.PublicKey.AllowCredentials) != 1 || req.PublicKey.AllowCredentials[0].ID != b64.EncodeToString(pk.id) {
		t.Fatalf("request options: %+v", req.PublicKey)
	}
	// Somebody else's key does not pass.
	stranger := newPasskey(t)
	stranger.rpID, stranger.userHandle, stranger.id = pk.rpID, pk.userHandle, pk.id
	if status, e := b.finish("/api/auth/mfa/passkey/finish", map[string]any{"mfaToken": r.MFAToken, "credential": stranger.get(req, b.origin())}); status != http.StatusUnauthorized {
		t.Fatalf("assertion with a foreign key: %d %+v", status, e)
	}
	// The failed attempt used the challenge up: even the right key needs a new one.
	good := pk.get(req, b.origin())
	if status, _ := b.finish("/api/auth/mfa/passkey/finish", map[string]any{"mfaToken": r.MFAToken, "credential": good}); status != http.StatusUnauthorized || b.signedIn() {
		t.Fatalf("stale challenge accepted: %d", status)
	}
	if status, e := b.post("/api/auth/mfa/passkey/begin", map[string]string{"mfaToken": r.MFAToken}, fresh(&req)); status != http.StatusOK {
		t.Fatalf("second begin: %d %+v", status, e)
	}
	answer := pk.get(req, b.origin())
	if status, e := b.finish("/api/auth/mfa/passkey/finish", map[string]any{"mfaToken": r.MFAToken, "credential": answer}); status != http.StatusOK || !b.signedIn() {
		t.Fatalf("passkey second step: %d %+v", status, e)
	}
	// Replaying the captured answer does nothing.
	c := newWeb(t, env, hostMain)
	if status, _ := c.finish("/api/auth/mfa/passkey/finish", map[string]any{"mfaToken": r.MFAToken, "credential": answer}); status == http.StatusOK || c.signedIn() {
		t.Fatalf("replayed assertion: %d", status)
	}
	var st twoFAStatus
	if _, _ = b.get("/api/account/2fa", &st); len(st.Passkeys) != 1 || st.Passkeys[0].LastUsedAt == nil {
		t.Fatalf("last use not recorded: %+v", st.Passkeys)
	}

	// --- passkey-first sign-in (usernameless)
	p := newWeb(t, env, hostMain)
	if status, e := p.post("/api/auth/passkey/begin", nil, fresh(&req)); status != http.StatusOK || req.Token == "" {
		t.Fatalf("passkey begin: %d %+v", status, e)
	}
	if req.PublicKey.UserVerification != "required" || len(req.PublicKey.AllowCredentials) != 0 {
		t.Fatalf("usernameless options: %+v", req.PublicKey)
	}
	// Without user verification the passkey is one factor only: refused.
	pk.uv = false
	if status, e := p.finish("/api/auth/passkey/finish", map[string]any{"token": req.Token, "credential": pk.get(req, p.origin())}); status != http.StatusUnauthorized || e.Error.Code != "passkey_failed" || p.signedIn() {
		t.Fatalf("passkey sign-in without user verification: %d %+v", status, e)
	}
	pk.uv = true
	_, _ = p.post("/api/auth/passkey/begin", nil, fresh(&req))
	// An unknown passkey gets the same answer.
	unknown := newPasskey(t)
	unknown.rpID, unknown.userHandle = hostMain, []byte("0123456789abcdef0123456789abcdef")
	if status, e := p.finish("/api/auth/passkey/finish", map[string]any{"token": req.Token, "credential": unknown.get(req, p.origin())}); status != http.StatusUnauthorized || e.Error.Code != "passkey_failed" {
		t.Fatalf("unknown passkey: %d %+v", status, e)
	}
	_, _ = p.post("/api/auth/passkey/begin", nil, fresh(&req))
	answer = pk.get(req, p.origin())
	if status, e := p.finish("/api/auth/passkey/finish", map[string]any{"token": req.Token, "credential": answer}); status != http.StatusOK || !p.signedIn() {
		t.Fatalf("passkey sign-in: %d %+v", status, e)
	}
	var me struct {
		User struct{ Email string }
	}
	if _, _ = p.get("/api/me", &me); me.User.Email != tfaUser {
		t.Fatalf("signed in as %q", me.User.Email)
	}
	q := newWeb(t, env, hostMain)
	if status, _ := q.finish("/api/auth/passkey/finish", map[string]any{"token": req.Token, "credential": answer}); status == http.StatusOK || q.signedIn() {
		t.Fatalf("usernameless ceremony answered twice: %d", status)
	}

	// --- the other host: the passkey does not exist there
	alt := newWeb(t, env, hostAlt)
	r, _, _ = alt.password(tfaUser, pw)
	if len(r.Methods) != 1 || r.Methods[0] != "recovery" || len(r.PasskeyHosts) != 1 || r.PasskeyHosts[0] != hostMain {
		t.Fatalf("challenge on the other host: %+v", r)
	}
	if status, e := alt.post("/api/auth/mfa/passkey/begin", map[string]string{"mfaToken": r.MFAToken}, nil); status != http.StatusBadRequest || e.Error.Code != "no_passkey" {
		t.Fatalf("passkey offered on the other host: %d %+v", status, e)
	}
	// A browser would refuse; an attacker replaying a mail.test assertion to alt.test gets nowhere.
	_, _ = alt.post("/api/auth/passkey/begin", nil, fresh(&req))
	if status, _ := alt.finish("/api/auth/passkey/finish", map[string]any{"token": req.Token, "credential": pk.get(req, alt.origin())}); status != http.StatusUnauthorized || alt.signedIn() {
		t.Fatalf("mail.test passkey accepted on alt.test: %d", status)
	}
	if status, _ := alt.finish("/api/auth/passkey/finish", map[string]any{"token": req.Token, "credential": pk.get(req, "http://"+hostMain)}); status == http.StatusOK || alt.signedIn() {
		t.Fatalf("assertion for another origin accepted: %d", status)
	}
	// With a recovery code the user gets in on the other host and registers a passkey there.
	if status, e := alt.finish("/api/auth/mfa/verify", map[string]string{"mfaToken": r.MFAToken, "code": res.RecoveryCodes[0]}); status != http.StatusOK {
		t.Fatalf("recovery code on the other host: %d %+v", status, e)
	}
	pk2, res2 := registerPasskey(t, alt, "Phone", alt.reauth(pw, res.RecoveryCodes[1]))
	if len(res2.Status.Passkeys) != 2 || len(res2.RecoveryCodes) != 0 {
		t.Fatalf("second passkey: %+v", res2)
	}
	for _, x := range res2.Status.Passkeys {
		if x.UsableHere != (x.Host == hostAlt) {
			t.Fatalf("usableHere on %s: %+v", hostAlt, x)
		}
	}
	if !p.signedIn() {
		t.Fatal("adding a second method ended other sessions")
	}
	// Confirming a change with a passkey instead of a code.
	if status, e := alt.post("/api/account/2fa/reauth/passkey", nil, fresh(&req)); status != http.StatusOK {
		t.Fatalf("reauth passkey begin: %d %+v", status, e)
	}
	if len(req.PublicKey.AllowCredentials) != 1 || req.PublicKey.AllowCredentials[0].ID != b64.EncodeToString(pk2.id) {
		t.Fatalf("reauth offers credentials of another host: %+v", req.PublicKey.AllowCredentials)
	}
	var ra struct{ ReauthToken string }
	if status, e := alt.post("/api/account/2fa/reauth", map[string]any{"password": pw, "passkeyToken": req.Token, "credential": pk2.get(req, alt.origin())}, &ra); status != http.StatusOK || ra.ReauthToken == "" {
		t.Fatalf("reauth with a passkey: %d %+v", status, e)
	}
	// Rename, then remove the first passkey: 2FA stays on (one method left), other sessions end.
	id1, id2 := res2.Status.Passkeys[0].ID, res2.Status.Passkeys[1].ID
	if status, e := alt.do(http.MethodPatch, "/api/account/2fa/passkeys/"+itoa(id1), map[string]string{"name": "Old laptop"}, &st); status != http.StatusOK || st.Passkeys[0].Name != "Old laptop" {
		t.Fatalf("rename: %d %+v", status, e)
	}
	if status, e := alt.post("/api/account/2fa/passkeys/"+itoa(id1)+"/remove", map[string]string{"reauthToken": ra.ReauthToken}, &st); status != http.StatusOK || !st.Enabled || len(st.Passkeys) != 1 {
		t.Fatalf("remove: %d %+v %+v", status, e, st)
	}
	if p.signedIn() || !alt.signedIn() {
		t.Fatal("removing a passkey must end the other sessions and keep this one")
	}
	// The removed passkey is gone for good.
	_, _ = p.post("/api/auth/passkey/begin", nil, fresh(&req))
	if status, _ := p.finish("/api/auth/passkey/finish", map[string]any{"token": req.Token, "credential": pk.get(req, p.origin())}); status != http.StatusUnauthorized {
		t.Fatalf("removed passkey still signs in: %d", status)
	}
	// Removing the last one turns 2FA off.
	_, _ = alt.post("/api/account/2fa/reauth/passkey", nil, fresh(&req))
	_, _ = alt.post("/api/account/2fa/reauth", map[string]any{"password": pw, "passkeyToken": req.Token, "credential": pk2.get(req, alt.origin())}, &ra)
	if status, e := alt.post("/api/account/2fa/passkeys/"+itoa(id2)+"/remove", map[string]string{"reauthToken": ra.ReauthToken}, &st); status != http.StatusOK || st.Enabled || st.RecoveryCodesLeft != 0 {
		t.Fatalf("remove the last passkey: %d %+v %+v", status, e, st)
	}
	if on, _ := env.App.Auth.MFAEnabled(ctx, u.ID); on {
		t.Fatal("2FA still on without any method")
	}
	_ = clk
}

func TestAdminTwoFA(t *testing.T) {
	env, _, clk := startTwoFA(t)
	ctx := context.Background()
	u := env.User(tfaUser, pw)
	admin := env.Admin("root@uplance.test", pw)
	env.Admin("second@uplance.test", pw)
	uw := signIn(t, env, hostMain, tfaUser, pw)
	secret, _ := enrollTOTP(t, uw, clk, pw, "")
	aw := signIn(t, env, hostMain, "root@uplance.test", pw)
	path := "/api/admin/users/" + itoa(u.ID) + "/2fa"

	// --- status and reset
	if status, _ := uw.get(path, nil); status != http.StatusForbidden {
		t.Fatalf("user reads admin 2FA status: %d", status)
	}
	var st twoFAStatus
	if status, e := aw.get(path, &st); status != http.StatusOK || !st.Enabled || !st.TOTP || st.RecoveryCodesLeft != auth.RecoveryCodeCount {
		t.Fatalf("admin status: %d %+v %+v", status, e, st)
	}
	if status, e := aw.post("/api/admin/users/"+itoa(admin.ID)+"/2fa/reset", nil, nil); status != http.StatusBadRequest || e.Error.Code != "self" {
		t.Fatalf("admin resets own 2FA through the admin path: %d %+v", status, e)
	}
	before, _ := env.App.Store.UserByID(ctx, u.ID)
	if status, e := aw.post(path+"/reset", nil, &st); status != http.StatusOK || st.Enabled || st.TOTP || st.RecoveryCodesLeft != 0 {
		t.Fatalf("reset: %d %+v %+v", status, e, st)
	}
	after, _ := env.App.Store.UserByID(ctx, u.ID)
	if after.AuthEpoch == before.AuthEpoch || uw.signedIn() {
		t.Fatalf("reset: epoch %d -> %d, user session alive %v", before.AuthEpoch, after.AuthEpoch, uw.signedIn())
	}
	if after.PasswordHash != before.PasswordHash {
		t.Fatal("reset touched the password")
	}
	audited := false
	entries, _ := env.App.Store.ListAudit(ctx, 0, 50)
	for _, e := range entries {
		if e.Action == "admin.user.2fa_reset" && e.UserID == admin.ID && e.Target == tfaUser {
			audited = true
		}
	}
	if !audited {
		t.Fatal("reset not audited")
	}
	uw = signIn(t, env, hostMain, tfaUser, pw) // the password alone is enough again
	_ = secret

	// --- auth.require_2fa_admins
	var set struct{ RequireAdmins bool }
	if status, _ := aw.get("/api/admin/2fa/settings", &set); status != http.StatusOK || set.RequireAdmins {
		t.Fatalf("default setting: %d %+v", status, set)
	}
	if status, _ := uw.do(http.MethodPut, "/api/admin/2fa/settings", map[string]bool{"requireAdmins": true}, nil); status != http.StatusForbidden {
		t.Fatalf("user changes the admin policy: %d", status)
	}
	// An administrator without 2FA cannot switch it on (they would lock themselves out).
	if status, e := aw.do(http.MethodPut, "/api/admin/2fa/settings", map[string]bool{"requireAdmins": true}, nil); status != http.StatusConflict || e.Error.Code != "admin_2fa_required" {
		t.Fatalf("switch on without own 2FA: %d %+v", status, e)
	}
	adminSecret, _ := enrollTOTP(t, aw, clk, pw, "")
	if status, e := aw.do(http.MethodPut, "/api/admin/2fa/settings", map[string]bool{"requireAdmins": true}, &set); status != http.StatusOK || !set.RequireAdmins {
		t.Fatalf("switch on: %d %+v", status, e)
	}
	if v, _, _ := env.App.Store.GetSetting(ctx, auth.SettingRequireAdminMFA); v != "1" {
		t.Fatalf("setting %s = %q", auth.SettingRequireAdminMFA, v)
	}
	if status, _ := aw.get("/api/admin/2fa/settings", nil); status != http.StatusOK {
		t.Fatalf("admin with 2FA is kept out: %d", status)
	}
	// The second administrator has no 2FA: admin routes are closed, the rest is open.
	sw := signIn(t, env, hostMain, "second@uplance.test", pw)
	for _, p := range []string{"/api/admin/2fa/settings", path} {
		if status, e := sw.get(p, nil); status != http.StatusForbidden || e.Error.Code != "admin_2fa_required" {
			t.Fatalf("admin without 2FA on %s: %d %+v", p, status, e)
		}
	}
	if status, e := sw.do(http.MethodPut, "/api/admin/2fa/settings", map[string]bool{"requireAdmins": false}, nil); status != http.StatusForbidden || e.Error.Code != "admin_2fa_required" {
		t.Fatalf("admin without 2FA switches the policy off: %d %+v", status, e)
	}
	if status, _ := sw.get("/api/account/2fa", &st); status != http.StatusOK || !st.RequiredForAdmins || st.Enabled {
		t.Fatalf("own status for the blocked admin: %d %+v", status, st)
	}
	if status, _ := sw.get("/api/account", nil); status != http.StatusOK {
		t.Fatalf("ordinary routes closed for the blocked admin: %d", status)
	}
	enrollTOTP(t, sw, clk, pw, "")
	if status, _ := sw.get("/api/admin/2fa/settings", nil); status != http.StatusOK {
		t.Fatalf("admin routes after enrolling: %d", status)
	}
	// Ordinary users never see the policy and are not affected.
	if status, _ := uw.get("/api/account/2fa", &st); status != http.StatusOK || st.RequiredForAdmins {
		t.Fatalf("policy shown to a user: %d %+v", status, st)
	}
	// Turning own 2FA off closes the admin routes again until re-enrolled.
	if status, e := aw.post("/api/account/2fa/disable", map[string]string{"reauthToken": aw.reauth(pw, clk.code(t, adminSecret))}, nil); status != http.StatusOK {
		t.Fatalf("admin turns own 2FA off: %d %+v", status, e)
	}
	if status, e := aw.get("/api/admin/2fa/settings", nil); status != http.StatusForbidden || e.Error.Code != "admin_2fa_required" {
		t.Fatalf("admin routes after turning own 2FA off: %d %+v", status, e)
	}
}

// Resetting the password through the recovery mail must not get around 2FA.
func TestPasswordRecoveryKeepsTwoFA(t *testing.T) {
	env, out, clk := startTwoFA(t)
	ctx := context.Background()
	// An account still on sign-in v1 (the password reset below is the v1
	// form; sign-up makes v2 accounts only).
	u := env.User(tfaUser, pw)
	addr := "alice@elsewhere.test"
	if err := env.App.Store.UpdateUser(ctx, u.ID, store.UserUpdate{RecoveryEmail: &addr}); err != nil {
		t.Fatal(err)
	}
	direct := strings.TrimPrefix(env.URL, "http://") // cookies are per host
	w := signIn(t, env, direct, tfaUser, pw)
	secret, codes := enrollTOTP(t, w, clk, pw, "")

	anon := newWeb(t, env, direct)
	if status, _ := anon.post("/api/auth/recover", map[string]string{"email": tfaUser}, nil); status != http.StatusNoContent {
		t.Fatalf("recover: %d", status)
	}
	_, token := out.waitToken(t, "alice@elsewhere.test", 1)
	const newPw = "a recovered password"
	var r loginResult
	if status, e := anon.post("/api/auth/recover/reset", map[string]string{"token": token, "password": newPw}, &r); status != http.StatusOK {
		t.Fatalf("reset: %d %+v", status, e)
	}
	if !r.MFARequired || r.MFAToken == "" || r.CSRFToken != "" || anon.signedIn() {
		t.Fatalf("the reset signed the user in without the second factor: %+v", r)
	}
	if on, _ := env.App.Auth.MFAEnabled(ctx, u.ID); !on {
		t.Fatal("the password reset turned 2FA off")
	}
	if w.signedIn() {
		t.Fatal("old session survived the reset")
	}
	// The new password still needs the second factor, here and in mail clients.
	if _, err := env.App.Auth.AuthenticateProtocol(ctx, "imap", tfaUser, newPw, "192.0.2.7"); !errors.Is(err, auth.ErrAppPasswordRequired) {
		t.Fatalf("imap with the new password: %v", err)
	}
	if status, _ := anon.finish("/api/auth/mfa/verify", map[string]string{"mfaToken": r.MFAToken, "code": "000000"}); status != http.StatusUnauthorized {
		t.Fatalf("wrong code after reset: %d", status)
	}
	if status, e := anon.finish("/api/auth/mfa/verify", map[string]string{"mfaToken": r.MFAToken, "code": clk.code(t, secret)}); status != http.StatusOK || !anon.signedIn() {
		t.Fatalf("second step after reset: %d %+v", status, e)
	}
	// Recovery codes are the fallback and survived the reset.
	other := newWeb(t, env, hostMain)
	r2, _, _ := other.password(tfaUser, newPw)
	if status, e := other.finish("/api/auth/mfa/verify", map[string]string{"mfaToken": r2.MFAToken, "code": codes[0]}); status != http.StatusOK {
		t.Fatalf("recovery code after reset: %d %+v", status, e)
	}
	// An administrator setting a new password does not remove 2FA either.
	if err := env.App.Auth.SetPassword(ctx, u.ID, "set by an administrator", ""); err != nil {
		t.Fatal(err)
	}
	if r, status, _ := newWeb(t, env, hostMain).password(tfaUser, "set by an administrator"); status != http.StatusOK || !r.MFARequired {
		t.Fatalf("after an admin password reset: %d %+v", status, r)
	}
	// A pending login from before a password change is void.
	stale, _, _ := newWeb(t, env, hostMain).password(tfaUser, "set by an administrator")
	if err := env.App.Auth.SetPassword(ctx, u.ID, "changed once more!", ""); err != nil {
		t.Fatal(err)
	}
	clk.step()
	if status, e := newWeb(t, env, hostMain).finish("/api/auth/mfa/verify", map[string]string{"mfaToken": stale.MFAToken, "code": clk.code(t, secret)}); status != http.StatusBadRequest || e.Error.Code != "mfa_expired" {
		t.Fatalf("pending login survived a password change: %d %+v", status, e)
	}
}

// Every change reaches the user's event stream as auth.2fa_changed.
func TestTwoFAChangeEvent(t *testing.T) {
	env, _, clk := startTwoFA(t)
	env.User(tfaUser, pw)
	w := signIn(t, env, strings.TrimPrefix(env.URL, "http://"), tfaUser, pw)
	events := w.c.Events()
	waitFor := func(name string) {
		t.Helper()
		deadline := time.After(5 * time.Second)
		for {
			select {
			case ev := <-events:
				if ev == name {
					return
				}
			case <-deadline:
				t.Fatalf("no %s event", name)
			}
		}
	}
	waitFor("ready")
	enrollTOTP(t, w, clk, pw, "")
	waitFor(string(auth.EventMFAChanged))
}

// TestSwitchWaitsForSecondFactor (L1): with 2FA on, a sign-in that brings
// the password and the auth key switches the account to v2 only after the
// second factor; the password step alone changes nothing.
func TestSwitchWaitsForSecondFactor(t *testing.T) {
	env, _, clk := startTwoFA(t)
	ctx := context.Background()
	u := env.User(tfaUser, pw)
	w := signIn(t, env, hostMain, tfaUser, pw)
	secret, _ := enrollTOTP(t, w, clk, pw, "")
	clk.step()

	p, _ := prelogin(t, env, tfaUser)
	bk := deriveKeys(t, pw, p.Salt, p.KDF)
	b := newWeb(t, env, hostMain)
	var r loginResult
	if status, e := b.post("/api/auth/login", map[string]any{"email": tfaUser, "password": pw, "authKey": bk.authKey}, &r); status != http.StatusOK || !r.MFARequired {
		t.Fatalf("password step: %d %+v %+v", status, r, e)
	}
	if status, _ := b.finish("/api/auth/mfa/verify", map[string]string{"mfaToken": r.MFAToken, "code": "000000"}); status != http.StatusUnauthorized {
		t.Fatalf("wrong code: %d", status)
	}
	if n, _ := env.App.Store.UserByID(ctx, u.ID); n.AuthVersion != 1 || n.PasswordHash == "" {
		t.Fatalf("switched before the second factor: v%d", n.AuthVersion)
	}
	if status, e := b.finish("/api/auth/mfa/verify", map[string]string{"mfaToken": r.MFAToken, "code": clk.code(t, secret)}); status != http.StatusOK || !b.signedIn() {
		t.Fatalf("second step: %d %+v", status, e)
	}
	if n, _ := env.App.Store.UserByID(ctx, u.ID); n.AuthVersion != 2 || n.PasswordHash != "" {
		t.Fatalf("not switched after the second factor: v%d", n.AuthVersion)
	}
}
