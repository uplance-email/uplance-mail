package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"uplancemail/internal/auth"
	"uplancemail/internal/crypt"
	"uplancemail/internal/delivery"
	"uplancemail/internal/keyring"
	"uplancemail/internal/store"
)

func TestAdminCLI(t *testing.T) {
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "UPLANCEMAIL_DATA_DIR" {
			return dir
		}
		return ""
	}
	cmd := func(wantCode int, stdin string, args ...string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := run(context.Background(), args, strings.NewReader(stdin), &out, &errOut, getenv); code != wantCode {
			t.Fatalf("uplancemail %s: exit %d, want %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), code, wantCode, &out, &errOut)
		}
		return out.String() + errOut.String()
	}

	if out := cmd(0, "", "domain", "add", "Example.TEST", "-signup-open"); !strings.Contains(out, "example.test") || !strings.Contains(out, "v=DKIM1; k=rsa; p=") {
		t.Fatalf("domain add: %s", out)
	}
	cmd(1, "", "domain", "add", "example.test") // duplicate
	if out := cmd(0, "", "domain", "list"); !strings.Contains(out, "example.test") || !strings.Contains(out, "uplance1") {
		t.Fatalf("domain list: %s", out)
	}

	// Flags after the positional argument, password from the flag.
	cmd(0, "", "user", "add", "alice@example.test", "-password", "fluffy cloud ladder 42", "-admin", "-name", "Alice")
	// Without a password: a setup link (docs/E2EE.md, "Account creation").
	if out := cmd(0, "", "user", "add", "bob@example.test"); !strings.Contains(out, "/setup#") || strings.Contains(out, "Password: ") {
		t.Fatalf("setup link not shown: %s", out)
	}
	// An imported legacy hash is stored verbatim (well-formed, not a real
	// password): the one v1 account the CLI makes, with a warning.
	legacy := "$6$rounds=5000$saltsaltsaltsalt$" + strings.Repeat("x", 86)
	if out := cmd(0, "", "user", "add", "-password-hash", legacy, "old@example.test"); !strings.Contains(out, "legacy sign-in v1") {
		t.Fatalf("no legacy warning: %s", out)
	}
	cmd(1, "", "user", "add", "both@example.test", "-password-hash", legacy, "-password", "fluffy cloud ladder 43")
	cmd(1, "", "user", "add", "weak@example.test", "-password", "short")
	cmd(1, "", "user", "add", "x@unknown.test", "-password", "long enough password")
	cmd(2, "", "user", "add")
	// "+" is subaddressing: "alice+x" would catch mail meant for alice's tagged address.
	if out := cmd(1, "", "user", "add", "alice+x@example.test", "-password", "long enough password"); !strings.Contains(out, "subaddressing") {
		t.Fatalf("user add with plus: %s", out)
	}
	cmd(2, "", "frobnicate")
	if out := cmd(0, "", "user", "list"); !strings.Contains(out, "alice@example.test") || !strings.Contains(out, "bob@example.test") {
		t.Fatalf("user list: %s", out)
	}
	// The legacy account is the one still to switch to sign-in v2.
	if out := cmd(0, "", "user", "v1"); !strings.Contains(out, "old@example.test") || strings.Contains(out, "alice@example.test") ||
		strings.Contains(out, "bob@example.test") || !strings.Contains(out, "1 account(s)") {
		t.Fatalf("user v1: %s", out)
	}
	cmd(0, "new password from stdin\n", "user", "passwd", "bob@example.test", "-password-stdin")
	cmd(1, "", "user", "passwd", "nobody@example.test", "-password", "long enough password")
	// alice has a mailbox key: passwd makes the next generation under the
	// new password, like an admin reset on the web (keyring.ResetByOther).
	func() {
		ctx := context.Background()
		st, err := store.Open(ctx, store.Options{Dir: dir})
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		a, _ := st.UserByEmail(ctx, "alice@example.test")
		ks := keyring.New(st, nil)
		ks.SetKDF(crypt.KDF{Alg: "argon2id", Time: 1, MemoryKiB: 8 * 1024, Threads: 1})
		if _, err := ks.Login(ctx, a, "fluffy cloud ladder 42"); err != nil {
			t.Fatal(err)
		}
	}()
	cmd(0, "", "user", "passwd", "alice@example.test", "-password", "brand new secret phrase")

	cmd(0, "", "alias", "add", "team@example.test", "alice@example.test", "bob@example.test", "ext@elsewhere.test")
	cmd(0, "", "alias", "add", "*@example.test", "alice@example.test")
	cmd(2, "", "alias", "add", "lonely@example.test")
	if out := cmd(1, "", "alias", "add", "team+x@example.test", "alice@example.test"); !strings.Contains(out, "subaddressing") {
		t.Fatalf("alias add with plus: %s", out)
	}

	// Verify the result through the store.
	ctx := context.Background()
	st, err := store.Open(ctx, store.Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	alice, err := st.UserByEmail(ctx, "alice@example.test")
	if err != nil || !alice.IsAdmin || alice.DisplayName != "Alice" {
		t.Fatalf("alice: %+v %v", alice, err)
	}
	// passwd puts the account on sign-in v2 (docs/E2EE.md): the browser's
	// derivation opens the new generation, and no password hash is left.
	checkV2 := func(u *store.User, pw string) []byte {
		t.Helper()
		k, err := crypt.ParseKDF(u.AuthKDF)
		if u.AuthVersion != 2 || u.PasswordHash != "" || err != nil {
			t.Fatalf("%s not on sign-in v2: %d %q %v", u.Email, u.AuthVersion, u.PasswordHash, err)
		}
		master, err := crypt.DeriveMaster(pw, u.AuthSalt, k)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(crypt.Verifier(crypt.AuthKey(master, u.AuthSalt)), u.AuthVerifier) {
			t.Fatalf("%s: the new password does not verify", u.Email)
		}
		return crypt.KEKv2(master, u.AuthSalt)
	}
	kek := checkV2(alice, "brand new secret phrase")
	keys, _ := st.UserKeys(ctx, alice.ID)
	if len(keys) != 2 || !keys[0].Active || !keys[0].ByOther || keys[0].Generation != 2 {
		t.Fatalf("alice's keys after passwd: %+v", keys)
	}
	slots, _ := st.KeySlots(ctx, alice.ID, crypt.SlotPassword, "")
	opened := false
	for _, sl := range slots {
		if _, err := crypt.UnwrapAK(kek, sl.Wrapped, crypt.SlotAAD(alice.ID, sl.Generation, crypt.SlotPassword, "")); err == nil && sl.Generation == 2 {
			opened = true
		}
	}
	if !opened {
		t.Fatal("new password does not open the active key")
	}
	bob, _ := st.UserByEmail(ctx, "bob@example.test")
	checkV2(bob, "new password from stdin")
	if old, err := st.UserByEmail(ctx, "old@example.test"); err != nil || old.PasswordHash != legacy {
		t.Errorf("imported hash not stored verbatim: %v", err)
	}
	dl := delivery.New(st, nil, nil)
	r, err := dl.Resolve(ctx, "team@example.test")
	if err != nil || len(r.Users) != 2 || len(r.External) != 1 || r.External[0] != "ext@elsewhere.test" {
		t.Fatalf("team alias route: %+v %v", r, err)
	}
	if r, err = dl.Resolve(ctx, "whatever@example.test"); err != nil || len(r.Users) != 1 || r.Users[0] != alice.ID {
		t.Fatalf("catch-all route: %+v %v", r, err)
	}
	if n, _ := st.ListAudit(ctx, 0, 100); len(n) < 6 {
		t.Errorf("CLI actions must be audited, got %d entries", len(n))
	}
}

// user 2fa-reset turns 2FA off like the admin route and audits it as "cli".
func TestUserTwoFAReset(t *testing.T) {
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "UPLANCEMAIL_DATA_DIR" {
			return dir
		}
		return ""
	}
	cmd := func(wantCode int, args ...string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := run(context.Background(), args, strings.NewReader(""), &out, &errOut, getenv); code != wantCode {
			t.Fatalf("uplancemail %s: exit %d, want %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), code, wantCode, &out, &errOut)
		}
		return out.String() + errOut.String()
	}
	cmd(0, "domain", "add", "example.test")
	cmd(0, "user", "add", "root@example.test", "-password", "quiet river lantern 7", "-admin")

	ctx := context.Background()
	st, err := store.Open(ctx, store.Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	root, err := st.UserByEmail(ctx, "root@example.test")
	if err != nil {
		t.Fatal(err)
	}
	err = st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO auth_totp (user_id, secret, confirmed_at, created_at) VALUES (?, 'JBSWY3DPEHPK3PXP', ?, ?)`,
			root.ID, tx.Now(), tx.Now())
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	a := auth.New(st, auth.Options{})
	if on, err := a.MFAEnabled(ctx, root.ID); err != nil || !on {
		t.Fatalf("setup: 2FA on = %v, %v", on, err)
	}
	st.Close()

	if out := cmd(0, "user", "2fa-reset", "root@example.test"); !strings.Contains(out, "is off") {
		t.Fatalf("2fa-reset: %s", out)
	}
	cmd(1, "user", "2fa-reset", "nobody@example.test")
	cmd(2, "user", "2fa-reset")

	st, err = store.Open(ctx, store.Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if on, err := auth.New(st, auth.Options{}).MFAEnabled(ctx, root.ID); err != nil || on {
		t.Fatalf("after reset: 2FA on = %v, %v", on, err)
	}
	log, err := st.ListAudit(ctx, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range log {
		if e.Action == "admin.user.2fa_reset" {
			found = true
			if e.Actor != "cli" || e.Target != "root@example.test" || e.Detail["had2fa"] != true {
				t.Errorf("audit entry: %+v", e)
			}
		}
	}
	if !found {
		t.Error("2fa-reset not audited")
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// serve refuses to start while UPLANCEMAIL_ENV is unset, before it opens a
// listener: a bare binary must not come up with the dev defaults.
func TestServeRefusesUnsetEnv(t *testing.T) {
	env := map[string]string{"UPLANCEMAIL_DATA_DIR": t.TempDir(), "UPLANCEMAIL_OFFLINE": "1"}
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{"serve"}, strings.NewReader(""), &out, &errOut, func(k string) string { return env[k] })
	if code != 1 || !strings.Contains(errOut.String(), "UPLANCEMAIL_ENV is not set") {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
}

// serve starts, answers HTTP, and exits cleanly when its context is
// cancelled (what SIGTERM does in production).
//
// The HTTP listener binds port 0 and the test reads the port from the
// "listening" log line. Picking a free port first and handing it to serve
// raced every other process of a parallel test run: between the probe's
// Close and serve's bind another test's server could take the port, and
// serve failed to bind or the health check reached the wrong server.
func TestServeStartsAndStops(t *testing.T) {
	dir := t.TempDir()
	env := map[string]string{"UPLANCEMAIL_DATA_DIR": dir, "UPLANCEMAIL_HTTP_ADDR": "127.0.0.1:0", "UPLANCEMAIL_SMTP_ADDR": "127.0.0.1:0",
		"UPLANCEMAIL_SUBMISSION_ADDR": "off", "UPLANCEMAIL_SUBMISSIONS_ADDR": "off", "UPLANCEMAIL_IMAP_ADDR": "off", "UPLANCEMAIL_IMAPS_ADDR": "off",
		"UPLANCEMAIL_OFFLINE": "1", "UPLANCEMAIL_ENV": "dev"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out, errOut syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"serve", "-log-level", "info"}, strings.NewReader(""), &out, &errOut, func(k string) string { return env[k] })
	}()
	// The log masks the address but keeps the port (internal/logip).
	listening := regexp.MustCompile(`msg=listening proto=http addr=\S*:(\d+)`)
	deadline := time.Now().Add(15 * time.Second)
	for {
		var err error
		var resp *http.Response
		if m := listening.FindStringSubmatch(errOut.String()); m == nil {
			err = errors.New("not listening yet")
		} else {
			resp, err = http.Get("http://127.0.0.1:" + m[1] + "/api/health")
		}
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		select {
		case code := <-done:
			t.Fatalf("serve exited early with %d: %s", code, errOut.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("server did not come up: %s", errOut.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("serve exited with %d: %s", code, errOut.String())
		}
	case <-time.After(20 * time.Second):
		t.Fatal("serve did not stop after its context was cancelled")
	}
	if log := errOut.String(); !strings.Contains(log, "shutting down") || !strings.Contains(log, "stopped") {
		t.Errorf("shutdown not logged: %s", log)
	}
}

func TestAliasListSetRm(t *testing.T) {
	dir := t.TempDir()
	getenv := func(k string) string {
		if k == "UPLANCEMAIL_DATA_DIR" {
			return dir
		}
		return ""
	}
	cmd := func(wantCode int, args ...string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := run(context.Background(), args, strings.NewReader(""), &out, &errOut, getenv); code != wantCode {
			t.Fatalf("uplancemail %s: exit %d, want %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), code, wantCode, &out, &errOut)
		}
		return out.String() + errOut.String()
	}
	cmd(0, "domain", "add", "example.test")
	cmd(0, "user", "add", "alice@example.test", "-password", "fluffy cloud ladder 42")
	cmd(0, "user", "add", "bob@example.test", "-password", "fluffy cloud ladder 43")
	cmd(0, "alias", "add", "team@example.test", "alice@example.test", "ext@elsewhere.test")

	out := cmd(0, "alias", "list")
	if !strings.Contains(out, "team@example.test") || !strings.Contains(out, "alice@example.test") ||
		!strings.Contains(out, "ext@elsewhere.test") || !strings.Contains(out, "true") || strings.Contains(out, "bob@example.test") {
		t.Fatalf("alias list: %s", out)
	}
	if out := cmd(0, "alias", "list", "example.test"); !strings.Contains(out, "team@example.test") {
		t.Fatalf("alias list domain: %s", out)
	}
	cmd(1, "alias", "list", "nope.test")

	idOf := func() int64 {
		t.Helper()
		ctx := context.Background()
		st, err := store.Open(ctx, store.Options{Dir: dir})
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		d, _ := st.DomainByName(ctx, "example.test")
		as, _ := st.ListAddresses(ctx, store.AddressFilter{DomainID: d.ID})
		for _, a := range as {
			if a.LocalPart == "team" {
				return a.ID
			}
		}
		return 0
	}
	before := idOf()
	if before == 0 {
		t.Fatal("alias not found")
	}
	cmd(0, "alias", "set", "team@example.test", "bob@example.test", "other@elsewhere.test")
	if idOf() != before {
		t.Fatal("alias set changed the address id")
	}
	out = cmd(0, "alias", "list")
	if !strings.Contains(out, "bob@example.test") || !strings.Contains(out, "other@elsewhere.test") ||
		strings.Contains(out, "alice@example.test") || strings.Contains(out, "ext@elsewhere.test") {
		t.Fatalf("alias set result: %s", out)
	}
	cmd(1, "alias", "set", "missing@example.test", "bob@example.test")
	cmd(1, "alias", "set", "alice@example.test", "bob@example.test") // a mailbox
	cmd(2, "alias", "set", "team@example.test")

	cmd(1, "alias", "rm", "alice@example.test") // a mailbox
	cmd(0, "alias", "rm", "team@example.test")
	if out := cmd(0, "alias", "list"); strings.Contains(out, "team@example.test") {
		t.Fatalf("alias rm: %s", out)
	}
	cmd(1, "alias", "rm", "team@example.test")
	if out := cmd(0, "user", "list"); !strings.Contains(out, "alice@example.test") {
		t.Fatalf("mailbox gone: %s", out)
	}
}
