package keyring

import (
	"context"
	"testing"
	"time"

	"uplancemail/internal/crypt"
	"uplancemail/internal/store"
)

// setupKey makes generation 1 of a keyless v2 account the way the browser
// does, with the given password, and answers what it unlocks.
func setupKey(t *testing.T, s *Service, st *store.Store, u *store.User, password string) []crypt.Unlocked {
	t.Helper()
	ctx := context.Background()
	u = reload(t, st, u)
	_, kek := derive(t, s, u, password, u.AuthSalt)
	ak := crypt.NewAK()
	k, err := crypt.GenerateKey(u.ID, 1, "", u.Email, ak, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	w, _ := crypt.WrapAK(kek, ak, crypt.SlotAAD(u.ID, 1, crypt.SlotPassword, ""))
	rec := crypt.NewSalt()
	rkek, _ := crypt.DeriveKEK(crypt.SlotRecovery, normRK(crypt.NewRecoveryKey()), rec, crypt.SecretKDF)
	rw, _ := crypt.WrapAK(rkek, ak, crypt.SlotAAD(u.ID, 1, crypt.SlotRecovery, ""))
	if err := s.Setup(ctx, u, SetupInput{Generation: 1, Fingerprint: k.Fingerprint, PublicKey: k.Public, SealedPrivate: k.SealedPrivate,
		Slots: []SlotInput{
			{Kind: crypt.SlotPassword, Salt: u.AuthSalt, KDF: []byte(`{"alg":"v2"}`), Wrapped: w},
			{Kind: crypt.SlotRecovery, Salt: rec, KDF: []byte(`{"alg":"hkdf"}`), Wrapped: rw},
		}}); err != nil {
		t.Fatal(err)
	}
	return browserUnlock(t, s, st, reload(t, st, u), password)
}

// The key the next sign-in makes after someone else set the password of a
// keyless account is by_other, so the user's own next password change drops
// that person's recovery key (audit: it was an ordinary generation, and the
// administrator kept the recovery key).
func TestResetByOtherOfKeylessAccountMarksTheNextKey(t *testing.T) {
	ctx := context.Background()
	s, st, _ := setup(t)
	u := v2User(t, st, "carl@example.org", "pw 07 lang genug", s)
	if err := s.ResetByOther(ctx, u, "pw 03 lang genug", ""); err != nil {
		t.Fatal(err)
	}
	un := setupKey(t, s, st, u, "pw 03 lang genug")
	keys, _ := st.UserKeys(ctx, u.ID)
	if len(keys) != 1 || !keys[0].ByOther {
		t.Fatalf("the key made after the reset: %+v", keys)
	}
	if slots, _ := st.KeySlots(ctx, u.ID, crypt.SlotRecovery, ""); len(slots) != 1 {
		t.Fatalf("recovery slots before the change: %d", len(slots))
	}
	changeV2(t, s, st, reload(t, st, u), un, "pw 27 lang genug")
	// The change made generation 2 in the browser (the active key was
	// by_other), with a recovery slot of its own; generation 1 has none left.
	slots, _ := st.KeySlots(ctx, u.ID, crypt.SlotRecovery, "")
	for _, sl := range slots {
		if sl.Generation == 1 {
			t.Fatal("the recovery slot made with the administrator's password survived")
		}
	}

	// The user's own password change before the first key clears the mark.
	v := v2User(t, st, "dora@example.org", "pw 08 lang genug", s)
	if err := s.ResetByOther(ctx, v, "pw 04 lang genug", ""); err != nil {
		t.Fatal(err)
	}
	changeV2(t, s, st, reload(t, st, v), nil, "pw 09 lang genug")
	setupKey(t, s, st, v, "pw 09 lang genug")
	if keys, _ := st.UserKeys(ctx, v.ID); len(keys) != 1 || keys[0].ByOther {
		t.Fatalf("the user's own key is by_other: %+v", keys)
	}
}
