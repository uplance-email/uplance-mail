package keyring

import (
	"context"
	"testing"

	"uplancemail/internal/auth"
	"uplancemail/internal/crypt"
	"uplancemail/internal/store"
)

// m10: after a reset without the recovery key the account has two
// generations. An app password made in a tab that unlocked the older one too
// ("Ältere Mails entsperren") gets a slot for each, in one upload, and its
// IMAP login opens both; one made in a fresh tab opens only the current one.
func TestAppSlotsForOlderGenerations(t *testing.T) {
	ctx := context.Background()
	s, st, u := setup(t)
	first, err := s.Login(ctx, u, "pw 35 lang genug")
	if err != nil || len(first.Unlocked) != 1 {
		t.Fatalf("login: %+v %v", first, err)
	}
	if err := s.ResetByOther(ctx, u, "pw 01 lang genug", ""); err != nil {
		t.Fatal(err)
	}
	u = reload(t, st, u)
	current := browserUnlock(t, s, st, u, "pw 01 lang genug")
	if len(current) != 1 || current[0].Generation == first.Unlocked[0].Generation {
		t.Fatalf("unlock after the reset: %v", generations(current))
	}
	both := append(append([]crypt.Unlocked{}, current...), first.Unlocked...)

	for _, tc := range []struct {
		name, secret string
		un           []crypt.Unlocked
		want         int
	}{
		{"fresh tab", "aaaa-bbbb-cccc-dddd", current, 1},
		{"older unlocked", "eeee-ffff-gggg-hhhh", both, 2},
	} {
		ap, err := st.CreateAppPassword(ctx, u.ID, tc.name, auth.HashAppPassword(tc.secret))
		if err != nil {
			t.Fatal(err)
		}
		slots := browserSlots(t, u.ID, tc.un, crypt.SlotApp, store.AppSlotRef(ap.ID), auth.NormalizeAppPassword(tc.secret))
		if err := s.PutAppSlots(ctx, u.ID, ap.ID, slots); err != nil {
			t.Fatalf("%s: put: %v", tc.name, err)
		}
		kr, err := s.Protocol(ctx, u, tc.secret)
		if err != nil || kr == nil || kr.Len() != tc.want {
			t.Fatalf("%s: protocol keyring %v %v, want %d generations", tc.name, kr, err, tc.want)
		}
		// The slots are taken once: an older generation cannot be added later.
		if err := s.PutAppSlots(ctx, u.ID, ap.ID, slots[:1]); err != ErrAppSlotsClosed {
			t.Fatalf("%s: second put: %v", tc.name, err)
		}
	}

	// A generation the account does not have is refused.
	ap, err := st.CreateAppPassword(ctx, u.ID, "bad", auth.HashAppPassword("iiii-jjjj-kkkk-llll"))
	if err != nil {
		t.Fatal(err)
	}
	bad := browserSlots(t, u.ID, both, crypt.SlotApp, store.AppSlotRef(ap.ID), auth.NormalizeAppPassword("iiii-jjjj-kkkk-llll"))
	bad[1].Generation = 99
	if err := s.PutAppSlots(ctx, u.ID, ap.ID, bad); err == nil {
		t.Fatal("a slot for an unknown generation was taken")
	}
}
