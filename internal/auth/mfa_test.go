package auth

import (
	"context"
	"encoding/base32"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"uplancemail/internal/store"
)

// RFC 6238 appendix B (SHA-1, secret "12345678901234567890"), truncated to six digits.
func TestTOTPStepVectors(t *testing.T) {
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	for unix, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 2000000000: "279037"} {
		at := time.Unix(unix, 0)
		step, ok := totpStep(secret, want, at)
		if !ok || step != unix/30 {
			t.Fatalf("T=%d: step %d ok=%v", unix, step, ok)
		}
		// One step of drift either way, not two.
		for _, d := range []time.Duration{-30 * time.Second, 30 * time.Second} {
			if step, ok := totpStep(secret, want, at.Add(d)); !ok || step != unix/30 {
				t.Fatalf("T=%d drift %s: step %d ok=%v", unix, d, step, ok)
			}
		}
		for _, d := range []time.Duration{-60 * time.Second, 60 * time.Second} {
			if unix < 60 {
				continue // would be before 1970
			}
			if _, ok := totpStep(secret, want, at.Add(d)); ok {
				t.Fatalf("T=%d: accepted %s away", unix, d)
			}
		}
	}
	if _, ok := totpStep(secret, "000000", time.Unix(59, 0)); ok {
		t.Fatal("wrong code accepted")
	}
	if !isTOTPCode("012345") || isTOTPCode("12345") || isTOTPCode("12345a") || isTOTPCode("1234567") {
		t.Fatal("code shape")
	}
	if normalizeCode(" 123 456\t") != "123456" || normalizeCode("ABCD-efgh ijkl-MNOP") != "abcdefghijklmnop" {
		t.Fatal("normalization")
	}
}

func TestRecoveryCodeFormat(t *testing.T) {
	seen := map[string]bool{}
	for range 50 {
		plain, hash, err := newRecoveryCode()
		if err != nil || len(plain) != 19 || len(hash) != 64 || seen[plain] {
			t.Fatalf("code %q hash %q: %v", plain, hash, err)
		}
		seen[plain] = true
		if hashRecoveryCode(normalizeCode(strings.ToUpper(plain))) != hash {
			t.Fatal("hash does not survive retyping")
		}
		if isTOTPCode(normalizeCode(plain)) {
			t.Fatal("a recovery code can be mistaken for an authenticator code")
		}
	}
}

func TestMemLimiter(t *testing.T) {
	var ml memLimiter
	now := time.Now()
	l := Limit{Max: 3, Window: time.Minute}
	var undo func()
	for i := range 3 {
		var ok bool
		if undo, ok = ml.take("a", l, now.Add(time.Duration(i)*time.Second)); !ok {
			t.Fatalf("attempt %d refused", i)
		}
	}
	if _, ok := ml.take("a", l, now.Add(5*time.Second)); ok {
		t.Fatal("fourth attempt allowed")
	}
	if _, ok := ml.take("b", l, now); !ok {
		t.Fatal("another key is limited too")
	}
	undo() // the third attempt succeeded after all
	if _, ok := ml.take("a", l, now.Add(6*time.Second)); !ok {
		t.Fatal("undo did not free a slot")
	}
	if _, ok := ml.take("a", l, now.Add(61*time.Second)); !ok {
		t.Fatal("window did not slide")
	}
}

// enableTOTP turns the authenticator app on through the service API.
func enableTOTP(t *testing.T, svc *Service, u *store.User, password string, clk *time.Time) (secret string, sess *store.Session) {
	t.Helper()
	ctx := context.Background()
	_, sess, _, err := svc.Login(ctx, u.Email, password, Client{IP: "198.51.100.4"})
	if err != nil {
		t.Fatal(err)
	}
	token, err := svc.Reauthenticate(ctx, u, sess, Reauth{Password: password}, Client{})
	if err != nil {
		t.Fatal(err)
	}
	setup, err := svc.BeginTOTP(ctx, u, sess, token, "Test Mail")
	if err != nil {
		t.Fatal(err)
	}
	code, _ := totp.GenerateCode(setup.Secret, *clk)
	codes, err := svc.ConfirmTOTP(ctx, u, sess, code)
	if err != nil || len(codes) != RecoveryCodeCount {
		t.Fatalf("confirm: %d codes, %v", len(codes), err)
	}
	*clk = clk.Add(30 * time.Second)
	return setup.Secret, sess
}

// The per-client limit on second factors lives in memory and holds across
// accounts and pending logins; nothing about the client reaches the database.
func TestSecondFactorClientLimitInMemory(t *testing.T) {
	svc, st, u := setup(t)
	ctx := context.Background()
	const password = "Hello world!"
	clk := time.Now()
	svc.now = func() time.Time { return clk }
	svc.opts.MFAPerClient = Limit{Max: 4, Window: 15 * time.Minute}
	svc.opts.MFAPerAccount = Limit{Max: 100, Window: 15 * time.Minute}
	u, _ = st.UserByID(ctx, u.ID)
	secret, _ := enableTOTP(t, svc, u, password, &clk)

	const ip = "203.0.113.77"
	pending := func() string {
		_, _, _, err := svc.Login(ctx, u.Email, password, Client{IP: ip})
		var mfa *MFARequiredError
		if !errors.As(err, &mfa) || mfa.Challenge.Token == "" {
			t.Fatalf("login with 2FA on: %v", err)
		}
		return mfa.Challenge.Token
	}
	tok := pending()
	for i := range 4 {
		if _, _, _, err := svc.CompleteMFA(ctx, tok, "000000", Client{IP: ip}); !errors.Is(err, ErrMFAFailed) {
			t.Fatalf("wrong code %d: %v", i, err)
		}
	}
	code, _ := totp.GenerateCode(secret, clk)
	var rl *RateLimitedError
	if _, _, _, err := svc.CompleteMFA(ctx, pending(), code, Client{IP: ip}); !errors.As(err, &rl) {
		t.Fatalf("client over its limit: %v", err)
	}
	// Another client is not affected, and a success does not use up the budget.
	for range 6 {
		code, _ := totp.GenerateCode(secret, clk)
		if _, _, _, err := svc.CompleteMFA(ctx, pending(), code, Client{IP: "203.0.113.78"}); err != nil {
			t.Fatalf("other client: %v", err)
		}
		clk = clk.Add(30 * time.Second)
	}

	// No client address in the 2FA tables, the rate-limit buckets of the
	// second step, or the audit entries written by it.
	for _, q := range []string{
		`SELECT count(*) FROM rate_limit_events WHERE bucket LIKE 'auth:mfa:%' AND bucket LIKE '%203.0.113.%'`,
		`SELECT count(*) FROM auth_challenges WHERE data LIKE '%203.0.113.%' OR session_id LIKE '%203.0.113.%'`,
		`SELECT count(*) FROM audit_log WHERE action LIKE 'auth.2fa.%' AND (target LIKE '%203.0.113.%' OR detail LIKE '%203.0.113.%')`,
	} {
		var n int
		if err := st.Reader().QueryRowContext(ctx, q).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s: %d rows, %v", q, n, err)
		}
	}
	var n int
	if err := st.Reader().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action = 'auth.2fa.failed'`).Scan(&n); err != nil || n != 4 {
		t.Fatalf("failed second factors audited: %d, %v", n, err)
	}
}

// The password alone never opens a session once 2FA is on, through any entry
// of the service; a pending login is not a session.
func TestPendingLoginIsNotASession(t *testing.T) {
	svc, st, u := setup(t)
	ctx := context.Background()
	const password = "Hello world!"
	clk := time.Now()
	svc.now = func() time.Time { return clk }
	u, _ = st.UserByID(ctx, u.ID)
	secret, sess := enableTOTP(t, svc, u, password, &clk)

	token, s2, u2, err := svc.Login(ctx, u.Email, password, Client{IP: "198.51.100.4"})
	var mfa *MFARequiredError
	if !errors.As(err, &mfa) || token != "" || s2 != nil || u2 != nil {
		t.Fatalf("login: token %q sess %v user %v err %v", token, s2, u2, err)
	}
	if _, _, err := svc.Session(ctx, mfa.Challenge.Token); !errors.Is(err, ErrNoSession) {
		t.Fatalf("pending token used as a session cookie: %v", err)
	}
	// It is good for a second factor only, not for confirming changes.
	fresh, _ := st.UserByID(ctx, u.ID)
	if err := svc.DisableMFA(ctx, fresh, sess, mfa.Challenge.Token); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("pending token accepted as reauth token: %v", err)
	}
	// A reauth token from before 2FA was on (password only) is void afterwards.
	if _, err := svc.Reauthenticate(ctx, fresh, sess, Reauth{Password: password}, Client{}); !errors.Is(err, ErrSecondFactorRequired) {
		t.Fatalf("password-only reauth while 2FA is on: %v", err)
	}
	code, _ := totp.GenerateCode(secret, clk)
	rt, err := svc.Reauthenticate(ctx, fresh, sess, Reauth{Password: password, Code: code}, Client{})
	if err != nil {
		t.Fatal(err)
	}
	// ... and it is bound to its web session.
	if err := svc.DisableMFA(ctx, fresh, &store.Session{ID: "another-session"}, rt); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("reauth token accepted from another session: %v", err)
	}
	// The code that bought the token is spent.
	if _, err := svc.Reauthenticate(ctx, fresh, sess, Reauth{Password: password, Code: code}, Client{}); !errors.Is(err, ErrMFAFailed) {
		t.Fatalf("code reused for a second reauth: %v", err)
	}
	if err := svc.DisableMFA(ctx, fresh, sess, rt); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if on, _ := svc.MFAEnabled(ctx, u.ID); on {
		t.Fatal("still on")
	}
	var rows int
	_ = st.Reader().QueryRowContext(ctx, `SELECT (SELECT count(*) FROM auth_totp) + (SELECT count(*) FROM auth_recovery_codes) + (SELECT count(*) FROM auth_challenges)`).Scan(&rows)
	if rows != 0 {
		t.Fatalf("%d rows left after turning 2FA off", rows)
	}
}
