package keyring

import (
	"context"
	"testing"

	"uplancemail/internal/crypt"
)

const (
	pwNFC = "café crème"
	pwNFD = "café crème"
)

// Password slots are wrapped under the NFC form: either form unlocks.
func TestPasswordSlotNormalised(t *testing.T) {
	ctx := context.Background()
	s, _, u := setup(t)
	res, err := s.Login(ctx, u, pwNFC)
	if err != nil || res.RecoveryKey == "" {
		t.Fatal(err)
	}
	for _, pw := range []string{pwNFC, pwNFD} {
		if un, err := s.UnlockPassword(ctx, u.ID, pw); err != nil || len(un) != 1 {
			t.Errorf("typed %+q: %v %v", pw, generations(un), err)
		}
	}
	if err := s.ChangePassword(ctx, u.ID, res.Unlocked, pwNFD); err != nil {
		t.Fatal(err)
	}
	if un, err := s.UnlockPassword(ctx, u.ID, pwNFC); err != nil || len(un) != 1 {
		t.Errorf("changed to NFD, typed NFC: %v", err)
	}
}

// A slot wrapped before normalisation, under the decomposed form as typed,
// still opens with that form, and is then wrapped again under the NFC form.
func TestLegacyPasswordSlotMigrates(t *testing.T) {
	ctx := context.Background()
	s, st, u := setup(t)
	salt := crypt.NewSalt()
	kek, err := s.deriveKEK(ctx, crypt.SlotPassword, pwNFD, salt, s.kdf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.create(ctx, u, "", createOpts{pwKEK: kek, pwSalt: salt, pwKDF: s.kdf}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UnlockPassword(ctx, u.ID, pwNFC); err == nil {
		t.Fatal("the NFC form opened a slot of the decomposed form")
	}
	un, err := s.UnlockPassword(ctx, u.ID, pwNFD)
	if err != nil || len(un) != 1 {
		t.Fatalf("legacy slot, typed as set: %v", err)
	}
	slots, err := st.KeySlots(ctx, u.ID, crypt.SlotPassword, "")
	if err != nil || len(slots) != 1 || string(slots[0].Salt) == string(salt) {
		t.Fatalf("slot not re-wrapped: %v", err)
	}
	for _, pw := range []string{pwNFC, pwNFD} {
		if un, err := s.UnlockPassword(ctx, u.ID, pw); err != nil || len(un) != 1 {
			t.Errorf("after the migration, typed %+q: %v", pw, err)
		}
	}
	// The sign-in sees the active key opened: no new generation.
	res, err := s.Login(ctx, u, pwNFD)
	if err != nil || res.RecoveryKey != "" {
		t.Fatalf("login after migration: %+v %v", res, err)
	}
}
