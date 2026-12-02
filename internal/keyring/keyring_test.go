package keyring

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"uplancemail/internal/auth"
	"uplancemail/internal/crypt"
	"uplancemail/internal/store"
)

func setup(t *testing.T) (*Service, *store.Store, *store.User) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, store.Options{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if _, err := st.CreateDomain(ctx, store.CreateDomainParams{Name: "example.org", Kind: store.DomainPlatform, Verified: true}); err != nil {
		t.Fatal(err)
	}
	u, err := st.CreateUser(ctx, store.CreateUserParams{Email: "anna@example.org", PasswordHash: "$argon2id$x", AllowV1: true})
	if err != nil {
		t.Fatal(err)
	}
	s := New(st, nil)
	s.SetKDF(crypt.KDF{Alg: "argon2id", Time: 1, MemoryKiB: 8 * 1024, Threads: 1})
	return s, st, u
}

func sealTo(t *testing.T, st *store.Store, userID int64, msg string) []byte {
	t.Helper()
	pk, err := st.ActivePublicKey(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	b, err := pk.SealBytes([]byte(msg))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLifecycle(t *testing.T) {
	ctx := context.Background()
	s, st, u := setup(t)

	// First login creates the key and returns the recovery key once.
	res, err := s.Login(ctx, u, "pw 30 lang genug")
	if err != nil || res.RecoveryKey == "" || len(res.Unlocked) != 1 {
		t.Fatalf("login: %+v %v", res, err)
	}
	sealed := sealTo(t, st, u.ID, "hello")

	// Second login unlocks, no new key.
	res2, err := s.Login(ctx, u, "pw 30 lang genug")
	if err != nil || res2.RecoveryKey != "" || len(res2.Unlocked) != 1 {
		t.Fatalf("relogin: %+v %v", res2, err)
	}
	if _, err := s.UnlockPassword(ctx, u.ID, "wrong"); !errors.Is(err, ErrNoSlot) {
		t.Fatalf("wrong password: %v", err)
	}

	// Session binding: only the cookie token opens it.
	sess := &store.Session{ID: "sid1", UserID: u.ID, CSRFToken: "c", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), LastSeenAt: time.Now()}
	if err := st.CreateSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	if err := s.BindSession(ctx, u.ID, "sid1", "cookie", res2.Unlocked); err != nil {
		t.Fatal(err)
	}
	s.Forget("sid1")
	kr, err := s.Session(ctx, u.ID, "sid1", "cookie")
	if err != nil || kr == nil {
		t.Fatalf("session: %v", err)
	}
	if got, err := kr.Open(bytes.NewReader(sealed), 0); err != nil || string(got) != "hello" {
		t.Fatalf("open: %q %v", got, err)
	}
	s.Forget("sid1")
	if kr, _ := s.Session(ctx, u.ID, "sid1", "other-cookie"); kr != nil {
		t.Fatal("other cookie unlocked the session")
	}

	// App password slot; protocol unlock with it and with the account password.
	secret := "abcd-efgh-ijkl-mnop"
	ap, err := st.CreateAppPassword(ctx, u.ID, "phone", auth.HashAppPassword(secret))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddAppSlot(ctx, u.ID, ap.ID, secret, res2.Unlocked); err != nil {
		t.Fatal(err)
	}
	if kr, err := s.Protocol(ctx, u, "ABCD EFGH IJKL MNOP"); err != nil || kr == nil {
		t.Fatalf("protocol app: %v", err)
	}
	if kr, err := s.Protocol(ctx, u, "pw 30 lang genug"); err != nil || kr == nil {
		t.Fatalf("protocol password: %v", err)
	}
	// Deleting the app password deletes its slot (trigger).
	if err := st.DeleteAppPassword(ctx, u.ID, ap.ID); err != nil {
		t.Fatal(err)
	}
	if slots, _ := st.KeySlots(ctx, u.ID, crypt.SlotApp, ""); len(slots) != 0 {
		t.Fatalf("app slot survived: %d", len(slots))
	}

	// Password change re-wraps.
	if err := s.ChangePassword(ctx, u.ID, res2.Unlocked, "pw 34 lang genug"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UnlockPassword(ctx, u.ID, "pw 30 lang genug"); !errors.Is(err, ErrNoSlot) {
		t.Fatalf("old password still opens: %v", err)
	}
	if un, err := s.UnlockPassword(ctx, u.ID, "pw 34 lang genug"); err != nil || len(un) != 1 {
		t.Fatalf("new password: %v", err)
	}

	// Recovery key opens; reset with it keeps the generation.
	un, err := s.UnlockRecovery(ctx, u.ID, res.RecoveryKey)
	if err != nil || len(un) != 1 {
		t.Fatalf("recovery: %v", err)
	}
	if rk, err := s.Reset(ctx, u, "pw 33 lang genug", un); err != nil || rk != "" {
		t.Fatalf("reset with recovery: %q %v", rk, err)
	}
	un3, _ := s.UnlockPassword(ctx, u.ID, "pw 33 lang genug")
	kr3, _ := s.Keyring(ctx, u.ID, un3)
	if _, err := kr3.Open(bytes.NewReader(sealed), 0); err != nil {
		t.Fatalf("mail after recovery reset: %v", err)
	}

	// Reset without recovery: a new generation; old mail stays locked.
	rk, err := s.Reset(ctx, u, "pw 16 lang genug", nil)
	if err != nil || rk == "" {
		t.Fatalf("reset: %q %v", rk, err)
	}
	un4, err := s.UnlockPassword(ctx, u.ID, "pw 16 lang genug")
	if err != nil || len(un4) != 1 || un4[0].Generation != 2 {
		t.Fatalf("gen 2: %+v %v", un4, err)
	}
	kr4, _ := s.Keyring(ctx, u.ID, un4)
	if _, err := kr4.Open(bytes.NewReader(sealed), 0); !errors.Is(err, crypt.ErrLocked) {
		t.Fatalf("old mail with new key: %v", err)
	}
	// The old password still opens generation 1 (reactivation later).
	if un, err := s.UnlockPassword(ctx, u.ID, "pw 33 lang genug"); err != nil || len(un) != 1 || un[0].Generation != 1 {
		t.Fatalf("old generation: %+v %v", un, err)
	}

	st2, err := s.StatusOf(ctx, u.ID)
	if err != nil || !st2.Enabled || st2.Generations != 2 || !st2.MailApps {
		t.Fatalf("status %+v %v", st2, err)
	}
}

func TestExempt(t *testing.T) {
	ctx := context.Background()
	s, st, u := setup(t)
	s.SetExempt(func(context.Context, *store.User) bool { return true })
	res, err := s.Login(ctx, u, "pw")
	if err != nil || res.RecoveryKey != "" || len(res.Unlocked) != 0 {
		t.Fatalf("exempt login: %+v %v", res, err)
	}
	if has, _ := st.HasKey(ctx, u.ID); has {
		t.Fatal("exempt account got a key")
	}
	if kr, err := s.Protocol(ctx, u, "pw"); kr != nil || err != nil {
		t.Fatalf("protocol: %v", err)
	}
}

// After Retire there is no active key: the next login makes the next
// generation and keeps the unlocks of the older ones.
func TestRetire(t *testing.T) {
	ctx := context.Background()
	s, st, u := setup(t)
	if _, err := s.Login(ctx, u, "pw 30 lang genug"); err != nil {
		t.Fatal(err)
	}
	old := sealTo(t, st, u.ID, "old")
	if err := s.Retire(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if has, _ := st.HasKey(ctx, u.ID); has {
		t.Fatal("active key after Retire")
	}
	res, err := s.Login(ctx, u, "pw 30 lang genug")
	if err != nil || res.RecoveryKey == "" || len(res.Unlocked) != 2 {
		t.Fatalf("login after Retire: %+v %v", res, err)
	}
	kr, err := s.Keyring(ctx, u.ID, res.Unlocked)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := kr.Open(bytes.NewReader(old), 1<<20); err != nil || string(got) != "old" {
		t.Fatalf("old mail after the new generation: %q %v", got, err)
	}
	if stt, _ := s.StatusOf(ctx, u.ID); stt.Generations != 2 || !stt.Enabled {
		t.Fatalf("status: %+v", stt)
	}
	// A different password after Retire (an admin reset) also makes it.
	if err := s.Retire(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	res, err = s.Login(ctx, u, "pw 05 lang genug")
	if err != nil || res.RecoveryKey == "" || len(res.Unlocked) != 1 || res.Unlocked[0].Generation != 3 {
		t.Fatalf("login with a new password after Retire: %+v %v", res, err)
	}
}

func TestHoldMFA(t *testing.T) {
	s, _, _ := setup(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	s.HoldMFA("tok", &PendingLogin{RecoveryKey: "x"}, time.Minute)
	if s.TakeMFA("other") != nil {
		t.Fatal("wrong token")
	}
	if r := s.TakeMFA("tok"); r == nil || r.RecoveryKey != "x" {
		t.Fatal("held result lost")
	}
	if s.TakeMFA("tok") != nil {
		t.Fatal("taken twice")
	}
	s.HoldMFA("tok2", &PendingLogin{}, time.Minute)
	now = now.Add(2 * time.Minute)
	if s.TakeMFA("tok2") != nil {
		t.Fatal("expired result returned")
	}
}

func generations(un []crypt.Unlocked) []int {
	var g []int
	for _, u := range un {
		g = append(g, u.Generation)
	}
	return g
}

// The active generation always opens with the current password: a reset
// without the recovery key (generation 2) followed by a reset with the old
// recovery key (which opens generation 1 only) makes generation 3.
func TestResetWithOldRecoveryKey(t *testing.T) {
	ctx := context.Background()
	s, st, u := setup(t)
	res, err := s.Login(ctx, u, "pw 30 lang genug")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reset(ctx, u, "pw 34 lang genug", nil); err != nil {
		t.Fatal(err)
	}
	un, err := s.UnlockRecovery(ctx, u.ID, res.RecoveryKey)
	if err != nil || len(un) != 1 || un[0].Generation != 1 {
		t.Fatalf("recovery: %v %v", generations(un), err)
	}
	rk, err := s.Reset(ctx, u, "pw 33 lang genug", un)
	if err != nil || rk == "" {
		t.Fatalf("reset with an old recovery key: %q %v", rk, err)
	}
	newMail := sealTo(t, st, u.ID, "new mail after reset")
	res3, err := s.Login(ctx, u, "pw 33 lang genug")
	if err != nil || res3.RecoveryKey != "" {
		t.Fatalf("login: %+v %v", res3, err)
	}
	kr, err := s.Keyring(ctx, u.ID, res3.Unlocked)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kr.Open(bytes.NewReader(newMail), 1<<20); err != nil {
		t.Fatalf("new mail with the current password: %v (unlocked %v)", err, generations(res3.Unlocked))
	}
}

// A password that auth accepts but that opens no slot of the active key
// (a hash synced from another system) makes the next generation at login.
func TestLoginStalePasswordSlot(t *testing.T) {
	ctx := context.Background()
	s, st, u := setup(t)
	if _, err := s.Login(ctx, u, "pw 29 lang genug"); err != nil {
		t.Fatal(err)
	}
	res, err := s.Login(ctx, u, "pw 32 lang genug")
	if err != nil || res.RecoveryKey == "" || len(res.Unlocked) != 1 || res.Unlocked[0].Generation != 2 {
		t.Fatalf("login: %+v %v", res, err)
	}
	kr, _ := s.Keyring(ctx, u.ID, res.Unlocked)
	if _, err := kr.Open(bytes.NewReader(sealTo(t, st, u.ID, "new")), 1<<20); err != nil {
		t.Fatalf("new mail: %v", err)
	}
}

// Concurrent first sign-ins make one generation and hand out one recovery
// key; the others unlock it.
func TestConcurrentFirstLogin(t *testing.T) {
	ctx := context.Background()
	s, st, u := setup(t)
	const n = 4
	type result struct {
		res *LoginResult
		err error
	}
	ch := make(chan result, n)
	for range n {
		go func() { res, err := s.Login(ctx, u, "pw"); ch <- result{res, err} }()
	}
	recs := 0
	for range n {
		r := <-ch
		if r.err != nil {
			t.Fatal(r.err)
		}
		if r.res.RecoveryKey != "" {
			recs++
		}
		if g := generations(r.res.Unlocked); len(g) != 1 || g[0] != 1 {
			t.Errorf("unlocked %v", g)
		}
	}
	keys, _ := st.UserKeys(ctx, u.ID)
	if recs != 1 || len(keys) != 1 {
		t.Fatalf("recovery keys %d, generations %d", recs, len(keys))
	}
}

// BeginLogin writes nothing; FinishLogin makes the key, and only for the
// user it was begun for.
func TestPendingLogin(t *testing.T) {
	ctx := context.Background()
	s, st, u := setup(t)
	p, err := s.BeginLogin(ctx, u, "pw")
	if err != nil {
		t.Fatal(err)
	}
	if keys, _ := st.UserKeys(ctx, u.ID); len(keys) != 0 {
		t.Fatal("BeginLogin made a key")
	}
	other := *u
	other.ID++
	if res, err := s.FinishLogin(ctx, &other, p); res != nil || err != nil {
		t.Fatalf("finished for another user: %+v %v", res, err)
	}
	res, err := s.FinishLogin(ctx, u, p)
	if err != nil || res.RecoveryKey == "" || len(res.Unlocked) != 1 {
		t.Fatalf("finish: %+v %v", res, err)
	}
}

// After someone else set the password, what they could add with it (a
// recovery key, app passwords) goes at the user's own password change. The
// account is on sign-in v2 afterwards, so everyone works as the browser does.
func TestResetByOtherDroppedOnChange(t *testing.T) {
	ctx := context.Background()
	s, st, u := setup(t)
	if _, err := s.Login(ctx, u, "pw 35 lang genug"); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmRecovery(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	early, err := st.CreateAppPassword(ctx, u.ID, "laptop", auth.HashAppPassword("aaaa-bbbb-cccc-dddd"))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	if err := s.ResetByOther(ctx, u, "pw 01 lang genug", ""); err != nil {
		t.Fatal(err)
	}
	// Every app password ends with the reset (audit: they outlived it).
	if _, err := st.AppPasswordByHash(ctx, u.ID, auth.HashAppPassword("aaaa-bbbb-cccc-dddd")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an app password survived the reset: %v (id %d)", err, early.ID)
	}
	keys, _ := st.UserKeys(ctx, u.ID)
	if len(keys) != 2 || !keys[0].ByOther || keys[1].ByOther {
		t.Fatalf("keys after ResetByOther: %+v", keys)
	}
	u = reload(t, st, u)
	if u.AuthVersion != 2 || u.PasswordHash != "" {
		t.Fatalf("not on v2 after ResetByOther: %d %q", u.AuthVersion, u.PasswordHash)
	}
	// The administrator signs in and adds a recovery key and an app password.
	un := browserUnlock(t, s, st, u, "pw 01 lang genug")
	if len(un) != 1 || un[0].Generation != keys[0].Generation {
		t.Fatalf("admin unlock: %v", generations(un))
	}
	rk := crypt.NewRecoveryKey()
	if err := s.PutRecoverySlots(ctx, u.ID, browserSlots(t, u.ID, un, crypt.SlotRecovery, "", normRK(rk))); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmRecovery(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	secret := "eeee-ffff-gggg-hhhh"
	ap, err := st.CreateAppPassword(ctx, u.ID, "admin's", auth.HashAppPassword(secret))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PutAppSlots(ctx, u.ID, ap.ID, browserSlots(t, u.ID, un, crypt.SlotApp, store.AppSlotRef(ap.ID), auth.NormalizeAppPassword(secret))); err != nil {
		t.Fatal(err)
	}
	if kr, err := s.Protocol(ctx, u, secret); err != nil || kr == nil {
		t.Fatalf("app password made in the browser does not unlock: %v", err)
	}

	// The user changes the password.
	changeV2(t, s, st, u, un, "pw 27 lang genug")
	if un, err := s.UnlockRecovery(ctx, u.ID, rk); !errors.Is(err, ErrNoSlot) || len(un) != 0 {
		t.Fatalf("the administrator's recovery key still opens: %v %v", generations(un), err)
	}
	if _, err := st.AppPasswordByHash(ctx, u.ID, auth.HashAppPassword(secret)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the administrator's app password survived: %v", err)
	}
	if slots, _ := st.KeySlots(ctx, u.ID, crypt.SlotApp, store.AppSlotRef(ap.ID)); len(slots) != 0 {
		t.Fatal("its slot survived")
	}

	if at, _ := st.RecoveryConfirmedAt(ctx, u.ID); !at.IsZero() {
		t.Fatal("the user is not asked for a new recovery key")
	}
	if keys, _ := st.UserKeys(ctx, u.ID); keys[0].ByOther {
		t.Fatal("by_other not cleared")
	}
	// A later recovery key of the user's own is kept by the next change.
	u = reload(t, st, u)
	un = browserUnlock(t, s, st, u, "pw 27 lang genug")
	rk2 := crypt.NewRecoveryKey()
	if err := s.PutRecoverySlots(ctx, u.ID, browserSlots(t, u.ID, un, crypt.SlotRecovery, "", normRK(rk2))); err != nil {
		t.Fatal(err)
	}
	changeV2(t, s, st, u, un, "pw 28 lang genug")
	if got, err := s.UnlockRecovery(ctx, u.ID, rk2); err != nil || len(got) != len(un) {
		t.Fatalf("own recovery key: %v", err)
	}
}

// The Argon2id derivation waits for a slot of auth's hash limiter.
func TestKEKUsesHashLimiter(t *testing.T) {
	ctx := context.Background()
	s, _, u := setup(t)
	if _, err := s.Login(ctx, u, "pw"); err != nil {
		t.Fatal(err)
	}
	auth.SetHashConcurrency(1)
	t.Cleanup(func() { auth.SetHashConcurrency(0) })
	release, err := auth.AcquireHashSlot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if _, err := s.UnlockPassword(tctx, u.ID, "pw"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unlock without a free slot: %v", err)
	}
	release()
	if un, err := s.UnlockPassword(ctx, u.ID, "pw"); err != nil || len(un) != 1 {
		t.Fatalf("unlock: %v", err)
	}
}
