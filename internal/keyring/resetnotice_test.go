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

// re-audit M4: the user's own password change after a reset by someone else
// must not keep the key the server made (new mail would stay sealed to it):
// the browser makes the next generation, the server-made one stays readable
// with the new password.
func TestPasswordChangeAfterResetMakesBrowserKey(t *testing.T) {
	ctx := context.Background()
	s, st, _ := setup(t)
	u := v2User(t, st, "erik@example.org", "pw 10 lang genug", s)
	setupKey(t, s, st, u, "pw 10 lang genug")
	if err := s.ResetByOther(ctx, u, "pw 02 lang genug", ""); err != nil {
		t.Fatal(err)
	}
	u = reload(t, st, u)
	m, err := s.MaterialOf(ctx, u)
	if err != nil || !m.ActiveByOther || m.NextGeneration != 3 {
		t.Fatalf("material after the reset: %+v %v", m, err)
	}
	un := browserUnlock(t, s, st, u, "pw 02 lang genug")
	if len(un) != 1 || un[0].Generation != 2 {
		t.Fatalf("unlock after the reset: %v", generations(un))
	}

	// Re-wrapping the server-made key alone is refused.
	salt := crypt.NewSalt()
	_, kek := derive(t, s, u, "pw 11 lang genug", salt)
	w, _ := crypt.WrapAK(kek, un[0].AK, crypt.SlotAAD(u.ID, 2, crypt.SlotPassword, ""))
	if _, err := s.PasswordSlots(ctx, u, salt, []SlotInput{{Generation: 2, Wrapped: w}}, nil, ""); !errors.Is(err, ErrNewKeyRequired) {
		t.Fatalf("change without a new key: %v", err)
	}
	changeV2(t, s, st, u, un, "pw 11 lang genug")
	keys, _ := st.UserKeys(ctx, u.ID)
	if len(keys) != 3 || keys[0].Generation != 3 || !keys[0].Active || keys[0].ByOther || keys[1].Active || keys[1].ByOther {
		t.Fatalf("keys after the change: %+v", keys)
	}
	u = reload(t, st, u)
	if got := generations(browserUnlock(t, s, st, u, "pw 11 lang genug")); len(got) != 2 {
		t.Fatalf("the new password opens %v, want generations 3 and 2", got)
	}
	if m, _ := s.MaterialOf(ctx, u); m.ActiveByOther || m.NeedsSetup {
		t.Fatalf("material after the change: %+v", m)
	}
	// A new key when none is due is refused.
	salt = crypt.NewSalt()
	_, kek = derive(t, s, u, "pw 13 lang genug", salt)
	if _, err := s.PasswordSlots(ctx, u, salt, nil, browserKey(t, u, 4, kek, salt), ""); !errors.Is(err, ErrGenerationChanged) {
		t.Fatalf("a new key when none is due: %v", err)
	}
	// The next change is an ordinary one again.
	changeV2(t, s, st, u, browserUnlock(t, s, st, u, "pw 11 lang genug"), "pw 12 lang genug")
	if keys, _ := st.UserKeys(ctx, u.ID); len(keys) != 3 {
		t.Fatalf("an ordinary change made a key: %d keys", len(keys))
	}
}

// re-audit M4: whoever reset the password signs in first, changes it to the
// same password themselves (which clears by_other), then adds an app
// password and a recovery key. The notice still lists them at the user's
// sign-in, "revoke all" removes them, and the user's next password change
// replaces the key the other person's browser made.
func TestResetNoticeSurvivesTheResettersOwnChange(t *testing.T) {
	ctx := context.Background()
	s, st, _ := setup(t)
	u := v2User(t, st, "fina@example.org", "pw 14 lang genug", s)
	setupKey(t, s, st, u, "pw 14 lang genug")
	if n, err := s.ResetNoticeOf(ctx, u.ID); err != nil || n != nil {
		t.Fatalf("notice before any reset: %+v %v", n, err)
	}
	if err := s.ResetByOther(ctx, u, "pw 18 lang genug", ""); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	// The recovery slot the reset made (its key thrown away) is not listed.
	if n, err := s.ResetNoticeOf(ctx, u.ID); err != nil || n == nil || len(n.Added.RecoveryKeys) != 0 {
		t.Fatalf("notice right after the reset: %+v %v", n, err)
	}
	u = reload(t, st, u)
	changeV2(t, s, st, u, browserUnlock(t, s, st, u, "pw 18 lang genug"), "pw 18 lang genug")
	u = reload(t, st, u)
	un := browserUnlock(t, s, st, u, "pw 18 lang genug")
	secret := "eeee-ffff-gggg-hhhh"
	ap, err := st.CreateAppPassword(ctx, u.ID, "resetter's", auth.HashAppPassword(secret))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PutAppSlots(ctx, u.ID, ap.ID, browserSlots(t, u.ID, un, crypt.SlotApp, store.AppSlotRef(ap.ID), auth.NormalizeAppPassword(secret))); err != nil {
		t.Fatal(err)
	}
	rk := crypt.NewRecoveryKey()
	if err := s.PutRecoverySlots(ctx, u.ID, browserSlots(t, u.ID, un, crypt.SlotRecovery, "", normRK(rk))); err != nil {
		t.Fatal(err)
	}
	if m, _ := s.MaterialOf(ctx, u); m.ActiveByOther {
		t.Fatal("setup: the resetter's own change left by_other")
	}

	n, err := s.ResetNoticeOf(ctx, u.ID)
	if err != nil || n == nil {
		t.Fatalf("notice after the resetter's own change: %v", err)
	}
	if len(n.Added.AppPasswords) != 1 || n.Added.AppPasswords[0].Name != "resetter's" || len(n.Added.RecoveryKeys) == 0 {
		t.Fatalf("notice lists %+v", n.Added)
	}

	if ok, err := s.AnswerResetNotice(ctx, u.ID, true, ""); err != nil || !ok {
		t.Fatalf("revoke: %v %v", ok, err)
	}
	if _, err := st.AppPasswordByHash(ctx, u.ID, auth.HashAppPassword(secret)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the resetter's app password survived: %v", err)
	}
	if un, err := s.UnlockRecovery(ctx, u.ID, rk); len(un) != 0 {
		t.Fatalf("the resetter's recovery key still opens: %v %v", generations(un), err)
	}
	if n, _ := s.ResetNoticeOf(ctx, u.ID); n != nil {
		t.Fatal("the notice is still open")
	}
	m, _ := s.MaterialOf(ctx, u)
	if !m.ActiveByOther {
		t.Fatal("the key made since the reset is not marked")
	}
	// The user's change now makes a key of their own.
	before := m.NextGeneration
	changeV2(t, s, st, u, browserUnlock(t, s, st, u, "pw 18 lang genug"), "pw 15 lang genug")
	if keys, _ := st.UserKeys(ctx, u.ID); keys[0].Generation != before || keys[0].ByOther {
		t.Fatalf("keys after the user's change: %+v", keys)
	}

	// "Got it" closes the notice without revoking.
	if err := s.ResetByOther(ctx, reload(t, st, u), "pw 19 lang genug", ""); err != nil {
		t.Fatal(err)
	}
	refusedWhileRequired(t, s, u)
	ownPasswordSet(t, st, u)
	if ok, err := s.AnswerResetNotice(ctx, u.ID, false, ""); err != nil || !ok {
		t.Fatalf("ack: %v %v", ok, err)
	}
	if ok, _ := s.AnswerResetNotice(ctx, u.ID, false, ""); ok {
		t.Fatal("answered twice")
	}
}
