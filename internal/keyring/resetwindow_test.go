package keyring

import (
	"context"
	"errors"
	"testing"
	"time"

	"uplancemail/internal/auth"
	"uplancemail/internal/crypt"
	"uplancemail/internal/store"
)

// Verification audit of the reset by someone else: whoever knows the
// password set by someone else must not keep the account through settings
// that outlive "revoke all" and the user's own password change (a recovery
// email of theirs, forwarding, filters that forward, an authenticator app,
// pending emailed links), nor through what they made before the first key
// of a keyless account, nor through a reset by email link.

// accountsTokens is internal/accounts' table of emailed links (that package
// cannot be imported here).
const accountsTokens = `CREATE TABLE IF NOT EXISTS accounts_tokens (
    id TEXT PRIMARY KEY, kind TEXT NOT NULL, user_id INTEGER NOT NULL, data TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID`

// window is what someone does with the account (all of it, or only what
// was not there before the reset).
type window struct {
	recoveryEmail, forwardTarget string
	filter, totp, passkey        bool
	tokens                       bool
}

func exec(t *testing.T, st *store.Store, q string, args ...any) {
	t.Helper()
	if err := st.Write(context.Background(), func(tx *store.Tx) error {
		_, err := tx.ExecContext(context.Background(), q, args...)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func count(t *testing.T, st *store.Store, q string, args ...any) int {
	t.Helper()
	var n int
	if err := st.Write(context.Background(), func(tx *store.Tx) error {
		return tx.QueryRowContext(context.Background(), q, args...).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

// act makes the changes of w for u, as the web app would store them.
func act(t *testing.T, st *store.Store, u *store.User, w window, tag string) {
	t.Helper()
	ctx := context.Background()
	if w.recoveryEmail != "" {
		addr := w.recoveryEmail
		if err := st.UpdateUser(ctx, u.ID, store.UserUpdate{RecoveryEmail: &addr}); err != nil {
			t.Fatal(err)
		}
	}
	if w.forwardTarget != "" {
		f, err := st.GetForwarding(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		targets := []string{w.forwardTarget}
		for _, x := range f.Targets {
			targets = append(targets, x.Address)
		}
		if err := st.SetForwarding(ctx, u.ID, true, false, targets); err != nil {
			t.Fatal(err)
		}
		if err := st.SetForwardTargetVerified(ctx, u.ID, w.forwardTarget, true); err != nil {
			t.Fatal(err)
		}
	}
	if w.filter {
		if err := st.SaveFilter(ctx, &store.Filter{UserID: u.ID, Name: "fwd " + tag, Enabled: true, MatchAll: true,
			Conditions: []store.FilterCondition{{Field: store.FilterFieldSubject, Op: store.FilterOpContains, Value: "x"}},
			Actions:    []store.FilterAction{{Type: store.FilterActionForward, Value: "fwd-" + tag + "@elsewhere.test"}}}); err != nil {
			t.Fatal(err)
		}
	}
	if w.totp {
		now := time.Now().UnixMilli()
		exec(t, st, `INSERT OR REPLACE INTO auth_totp (user_id, secret, confirmed_at, created_at) VALUES (?, 'JBSWY3DPEHPK3PXP', ?, ?)`, u.ID, now, now)
		exec(t, st, `INSERT INTO auth_recovery_codes (user_id, code_hash, created_at) VALUES (?, ?, ?)`, u.ID, "code-"+tag, now)
	}
	if w.passkey {
		exec(t, st, `INSERT INTO auth_passkeys (user_id, rp_id, credential_id, name, data, created_at) VALUES (?, 'mail.example.org', ?, ?, '{}', ?)`,
			u.ID, []byte("cred-"+tag), "key "+tag, time.Now().UnixMilli())
	}
	if w.tokens {
		exec(t, st, accountsTokens)
		for _, kind := range []string{"recovery", "forward", "reset"} {
			exec(t, st, `INSERT INTO accounts_tokens (id, kind, user_id, data, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)`,
				kind+"-"+tag, kind, u.ID, kind+"-"+tag+"@elsewhere.test", time.Now().UnixMilli(), time.Now().Add(time.Hour).UnixMilli())
		}
	}
}

func totpOn(t *testing.T, st *store.Store, u *store.User) bool {
	return count(t, st, `SELECT COUNT(*) FROM auth_totp WHERE user_id = ? AND confirmed_at > 0`, u.ID) == 1
}

func enabledFilters(t *testing.T, st *store.Store, u *store.User) map[string]bool {
	t.Helper()
	list, err := st.ListFilters(context.Background(), u.ID)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, f := range list {
		out[f.Name] = f.Enabled
	}
	return out
}

func targets(t *testing.T, st *store.Store, u *store.User) map[string]bool {
	t.Helper()
	f, err := st.GetForwarding(context.Background(), u.ID)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, x := range f.Targets {
		out[x.Address] = true
	}
	return out
}

// Finding 0: everything changed in the window is listed by the notice and
// undone by "revoke all", with every pending emailed link; what was there
// before the reset stays.
func TestRevokeUndoesAccountChangesSinceReset(t *testing.T) {
	ctx := context.Background()
	s, st, _ := setup(t)
	u := v2User(t, st, "gina@example.org", "pw 17 lang genug", s)
	setupKey(t, s, st, u, "pw 17 lang genug")
	act(t, st, u, window{forwardTarget: "own@elsewhere.test", filter: true}, "before")
	time.Sleep(5 * time.Millisecond)
	if err := s.ResetByOther(ctx, u, "pw 18 lang genug", ""); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	act(t, st, u, window{recoveryEmail: "taker@elsewhere.test", forwardTarget: "taker@elsewhere.test", filter: true, totp: true, tokens: true}, "window")

	n, err := s.ResetNoticeOf(ctx, u.ID)
	if err != nil || n == nil {
		t.Fatalf("notice: %v", err)
	}
	a := n.Added
	if len(a.RecoveryEmail) != 2 || a.RecoveryEmail[0].Name != "taker@elsewhere.test" || a.RecoveryEmail[0].Pending || !a.RecoveryEmail[1].Pending {
		t.Errorf("recovery email listed: %+v", a.RecoveryEmail)
	}
	if len(a.Forwarding) != 1 || a.Forwarding[0].Name != "taker@elsewhere.test" {
		t.Errorf("forwarding listed: %+v", a.Forwarding)
	}
	if len(a.Filters) != 1 || a.Filters[0].Name != "fwd window" {
		t.Errorf("filters listed: %+v", a.Filters)
	}
	if len(a.TwoFactor) != 1 {
		t.Errorf("authenticator app listed: %+v", a.TwoFactor)
	}

	// Only once the user set their own password (the window holder can no
	// longer answer it for them).
	refusedWhileRequired(t, s, u)
	ownPasswordSet(t, st, u)
	if ok, err := s.AnswerResetNotice(ctx, u.ID, true, ""); err != nil || !ok {
		t.Fatalf("revoke: %v %v", ok, err)
	}
	if u := reload(t, st, u); u.RecoveryEmail != "" {
		t.Errorf("recovery email after revoke: %q", u.RecoveryEmail)
	}
	if got := targets(t, st, u); len(got) != 1 || !got["own@elsewhere.test"] {
		t.Errorf("forwarding targets after revoke: %v", got)
	}
	if f, _ := st.GetForwarding(ctx, u.ID); !f.Enabled {
		t.Error("forwarding to the user's own target was turned off")
	}
	if got := enabledFilters(t, st, u); !got["fwd before"] || got["fwd window"] {
		t.Errorf("filters after revoke (enabled): %v", got)
	}
	if totpOn(t, st, u) || count(t, st, `SELECT COUNT(*) FROM auth_recovery_codes WHERE user_id = ?`, u.ID) != 0 {
		t.Error("the authenticator app set up in the window survived")
	}
	if n := count(t, st, `SELECT COUNT(*) FROM accounts_tokens WHERE user_id = ?`, u.ID); n != 0 {
		t.Errorf("%d pending links survived", n)
	}
	if ok, _ := s.TOTPRemoved(ctx, u.ID); !ok {
		t.Error("the user is not asked to set up the authenticator app again")
	}
	if err := s.TOTPRemovedSeen(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.TOTPRemoved(ctx, u.ID); ok {
		t.Error("still asked after seeing it")
	}
}

// What the user set up before the reset survives "revoke all".
func TestRevokeKeepsAccountSettingsFromBeforeReset(t *testing.T) {
	ctx := context.Background()
	s, st, _ := setup(t)
	u := v2User(t, st, "hugo@example.org", "pw 20 lang genug", s)
	setupKey(t, s, st, u, "pw 20 lang genug")
	act(t, st, u, window{recoveryEmail: "hugo@elsewhere.test", forwardTarget: "hugo@elsewhere.test", filter: true, totp: true, passkey: true}, "before")
	time.Sleep(5 * time.Millisecond)
	if err := s.ResetByOther(ctx, u, "pw 18 lang genug", ""); err != nil {
		t.Fatal(err)
	}
	n, err := s.ResetNoticeOf(ctx, u.ID)
	if err != nil || n == nil {
		t.Fatalf("notice: %v", err)
	}
	if a := n.Added; len(a.RecoveryEmail)+len(a.Forwarding)+len(a.Filters)+len(a.TwoFactor)+len(a.Passkeys) != 0 {
		t.Errorf("settings from before the reset listed: %+v", a)
	}
	refusedWhileRequired(t, s, u)
	ownPasswordSet(t, st, u)
	if ok, err := s.AnswerResetNotice(ctx, u.ID, true, ""); err != nil || !ok {
		t.Fatalf("revoke: %v %v", ok, err)
	}
	if u := reload(t, st, u); u.RecoveryEmail != "hugo@elsewhere.test" {
		t.Errorf("recovery email: %q", u.RecoveryEmail)
	}
	if got := targets(t, st, u); !got["hugo@elsewhere.test"] {
		t.Errorf("forwarding targets: %v", got)
	}
	if got := enabledFilters(t, st, u); !got["fwd before"] {
		t.Errorf("filters: %v", got)
	}
	if !totpOn(t, st, u) || count(t, st, `SELECT COUNT(*) FROM auth_passkeys WHERE user_id = ?`, u.ID) != 1 {
		t.Error("two-factor sign-in from before the reset was removed")
	}
	if ok, _ := s.TOTPRemoved(ctx, u.ID); ok {
		t.Error("asked to set up an app that was not removed")
	}
}

// Finding 0 at the user's own change: "got it" first, then the change
// drops what was changed in the window.
func TestOwnChangeUndoesAccountChangesSinceReset(t *testing.T) {
	ctx := context.Background()
	s, st, _ := setup(t)
	u := v2User(t, st, "ines@example.org", "pw 21 lang genug", s)
	setupKey(t, s, st, u, "pw 21 lang genug")
	act(t, st, u, window{filter: true}, "before")
	time.Sleep(5 * time.Millisecond)
	if err := s.ResetByOther(ctx, u, "pw 18 lang genug", ""); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	act(t, st, u, window{recoveryEmail: "taker@elsewhere.test", forwardTarget: "taker@elsewhere.test", filter: true, totp: true, tokens: true}, "window")
	// "Got it" from the window holder is no longer possible.
	refusedWhileRequired(t, s, u)
	u = reload(t, st, u)
	changeV2(t, s, st, u, browserUnlock(t, s, st, u, "pw 18 lang genug"), "pw 22 lang genug")
	if u := reload(t, st, u); u.RecoveryEmail != "" {
		t.Errorf("recovery email after the change: %q", u.RecoveryEmail)
	}
	if got := targets(t, st, u); len(got) != 0 {
		t.Errorf("forwarding targets after the change: %v", got)
	}
	if f, _ := st.GetForwarding(ctx, u.ID); f.Enabled {
		t.Error("forwarding still on without a target")
	}
	if got := enabledFilters(t, st, u); !got["fwd before"] || got["fwd window"] {
		t.Errorf("filters after the change (enabled): %v", got)
	}
	if totpOn(t, st, u) {
		t.Error("the authenticator app set up in the window survived")
	}
	if n := count(t, st, `SELECT COUNT(*) FROM accounts_tokens WHERE user_id = ?`, u.ID); n != 0 {
		t.Errorf("%d pending links survived", n)
	}
	if ok, _ := s.TOTPRemoved(ctx, u.ID); !ok {
		t.Error("the user is not asked to set up the authenticator app again")
	}
}

// Finding 6 (the auditor's TestZZKeylessWindowAfterAck): a keyless account
// reset by someone else; that person makes an app password before the
// first key exists, then the key (by_other), then answers "got it". The
// user's own change counts from the reset, not from the key's creation.
func TestKeylessWindowAfterAck(t *testing.T) {
	ctx := context.Background()
	s, st, _ := setup(t)
	u := v2User(t, st, "zed@example.org", "pw 36 lang genug", s)
	if err := s.ResetByOther(ctx, u, "pw 18 lang genug", ""); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	secret := "aaaa-bbbb-cccc-dddd"
	if _, err := st.CreateAppPassword(ctx, u.ID, "resetter's", auth.HashAppPassword(secret)); err != nil {
		t.Fatal(err)
	}
	act(t, st, u, window{forwardTarget: "taker@elsewhere.test"}, "window")
	time.Sleep(5 * time.Millisecond)
	un := setupKey(t, s, st, u, "pw 18 lang genug")
	if m, _ := s.MaterialOf(ctx, reload(t, st, u)); !m.ActiveByOther {
		t.Fatal("setup: key not by_other")
	}
	refusedWhileRequired(t, s, u)
	u = reload(t, st, u)
	changeV2(t, s, st, u, un, "pw 37 lang genug")
	if _, err := st.AppPasswordByHash(ctx, u.ID, auth.HashAppPassword(secret)); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("app password made between the reset and the first key survived the user's change: %v", err)
	}
	if got := targets(t, st, u); len(got) != 0 {
		t.Errorf("forwarding made between the reset and the first key survived: %v", got)
	}
}

// resetByLink is the reset by email link of a v2 account that opened
// nothing with the recovery key (keyring.ResetSlots, then
// auth.Service.ResetAuthV2).
func resetByLink(t *testing.T, s *Service, st *store.Store, u *store.User, password string) {
	t.Helper()
	ctx := context.Background()
	salt := crypt.NewSalt()
	authKey, _ := derive(t, s, u, password, salt)
	put, err := s.ResetSlots(ctx, u, salt, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Write(ctx, func(tx *store.Tx) error {
		if err := tx.SetAuthV2(ctx, u.ID, salt, s.UserKDF(u).String(), crypt.Verifier(authKey), ""); err != nil {
			return err
		}
		return put(tx)
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeAllCredentials(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	s.ForgetUser(u.ID)
}

// Finding 8: the reset by email link of an account whose active key is
// by_other drops what was made since the reset (passkeys, recovery keys,
// account changes), as the user's own change does; older ones stay.
func TestResetByLinkDropsWhatWasMadeSinceReset(t *testing.T) {
	ctx := context.Background()
	s, st, _ := setup(t)
	u := v2User(t, st, "jana@example.org", "pw 23 lang genug", s)
	setupKey(t, s, st, u, "pw 23 lang genug")
	act(t, st, u, window{passkey: true, filter: true}, "before")
	time.Sleep(5 * time.Millisecond)
	if err := s.ResetByOther(ctx, u, "pw 18 lang genug", ""); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	u = reload(t, st, u)
	un := browserUnlock(t, s, st, u, "pw 18 lang genug")
	rk := crypt.NewRecoveryKey()
	if err := s.PutRecoverySlots(ctx, u.ID, browserSlots(t, u.ID, un, crypt.SlotRecovery, "", normRK(rk))); err != nil {
		t.Fatal(err)
	}
	act(t, st, u, window{passkey: true, forwardTarget: "taker@elsewhere.test", filter: true, totp: true, tokens: true}, "window")

	resetByLink(t, s, st, reload(t, st, u), "pw 24 lang genug")
	if un, err := s.UnlockRecovery(ctx, u.ID, rk); len(un) != 0 {
		t.Errorf("the recovery key made since the reset still opens: %v %v", generations(un), err)
	}
	if n := count(t, st, `SELECT COUNT(*) FROM auth_passkeys WHERE user_id = ?`, u.ID); n != 1 {
		t.Errorf("%d passkeys after the reset by link, want the one from before", n)
	}
	if got := targets(t, st, u); len(got) != 0 {
		t.Errorf("forwarding targets: %v", got)
	}
	if got := enabledFilters(t, st, u); !got["fwd before"] || got["fwd window"] {
		t.Errorf("filters (enabled): %v", got)
	}
	if totpOn(t, st, u) {
		t.Error("the authenticator app set up in the window survived")
	}
	if n := count(t, st, `SELECT COUNT(*) FROM accounts_tokens WHERE user_id = ?`, u.ID); n != 0 {
		t.Errorf("%d pending links survived", n)
	}
}

// Finding 4a: a password change prepared before someone else reset the
// password must not be written after it (it would re-wrap the old key and
// skip the new one the reset requires).
func TestPasswordSlotsCheckByOtherInTransaction(t *testing.T) {
	ctx := context.Background()
	s, st, _ := setup(t)
	u := v2User(t, st, "kai@example.org", "pw 25 lang genug", s)
	un := setupKey(t, s, st, u, "pw 25 lang genug")
	u = reload(t, st, u)
	salt := crypt.NewSalt()
	_, kek := derive(t, s, u, "pw 26 lang genug", salt)
	w, _ := crypt.WrapAK(kek, un[0].AK, crypt.SlotAAD(u.ID, un[0].Generation, crypt.SlotPassword, ""))
	put, err := s.PasswordSlots(ctx, u, salt, []SlotInput{{Generation: un[0].Generation, Wrapped: w}}, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ResetByOther(ctx, u, "pw 18 lang genug", ""); err != nil {
		t.Fatal(err)
	}
	if err := st.Write(ctx, put); !errors.Is(err, ErrGenerationChanged) {
		t.Fatalf("change prepared before the reset, written after it: %v", err)
	}
}
