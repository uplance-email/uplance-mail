package keyring

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"uplancemail/internal/crypt"
	"uplancemail/internal/store"
)

func reload(t *testing.T, st *store.Store, u *store.User) *store.User {
	t.Helper()
	n, err := st.UserByID(context.Background(), u.ID)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func normRK(k string) string {
	n, err := crypt.NormalizeRecoveryKey(k)
	if err != nil {
		panic(err)
	}
	return n
}

// derive is what the browser computes from the password: the auth key and
// the v2 KEK.
func derive(t *testing.T, s *Service, u *store.User, password string, salt []byte) (authKey, kek []byte) {
	t.Helper()
	master, err := crypt.DeriveMaster(password, salt, s.UserKDF(u))
	if err != nil {
		t.Fatal(err)
	}
	return crypt.AuthKey(master, salt), crypt.KEKv2(master, salt)
}

// browserUnlock opens the v2 password slots as the browser does.
func browserUnlock(t *testing.T, s *Service, st *store.Store, u *store.User, password string) []crypt.Unlocked {
	t.Helper()
	_, kek := derive(t, s, u, password, u.AuthSalt)
	m, err := s.MaterialOf(context.Background(), u)
	if err != nil {
		t.Fatal(err)
	}
	var out []crypt.Unlocked
	for _, sl := range m.Slots {
		if ak, err := crypt.UnwrapAK(kek, sl.Wrapped, crypt.SlotAAD(u.ID, sl.Generation, crypt.SlotPassword, "")); err == nil {
			out = append(out, crypt.Unlocked{Generation: sl.Generation, AK: ak})
		}
	}
	return out
}

// browserSlots wraps the AKs under an app password or a recovery key.
func browserSlots(t *testing.T, userID int64, un []crypt.Unlocked, kind, ref, secret string) []SlotInput {
	t.Helper()
	var out []SlotInput
	for _, x := range un {
		salt := crypt.NewSalt()
		kek, err := crypt.DeriveKEK(kind, secret, salt, crypt.SecretKDF)
		if err != nil {
			t.Fatal(err)
		}
		w, err := crypt.WrapAK(kek, x.AK, crypt.SlotAAD(userID, x.Generation, kind, ref))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, SlotInput{Generation: x.Generation, Salt: salt, Wrapped: w})
	}
	return out
}

// browserKey is a key generation made in the browser (setup.ts), its
// password slot under kek and salt, with a recovery slot.
func browserKey(t *testing.T, u *store.User, gen int, kek, salt []byte) *SetupInput {
	t.Helper()
	ak := crypt.NewAK()
	k, err := crypt.GenerateKey(u.ID, gen, "", u.Email, ak, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	w, _ := crypt.WrapAK(kek, ak, crypt.SlotAAD(u.ID, gen, crypt.SlotPassword, ""))
	rec := crypt.NewSalt()
	rkek, _ := crypt.DeriveKEK(crypt.SlotRecovery, normRK(crypt.NewRecoveryKey()), rec, crypt.SecretKDF)
	rw, _ := crypt.WrapAK(rkek, ak, crypt.SlotAAD(u.ID, gen, crypt.SlotRecovery, ""))
	return &SetupInput{Generation: gen, Fingerprint: k.Fingerprint, PublicKey: k.Public, SealedPrivate: k.SealedPrivate,
		Slots: []SlotInput{
			{Kind: crypt.SlotPassword, Salt: salt, KDF: []byte(`{"alg":"v2"}`), Wrapped: w},
			{Kind: crypt.SlotRecovery, Salt: rec, KDF: []byte(`{"alg":"hkdf"}`), Wrapped: rw},
		}}
}

// changeV2 is a v2 password change made in the browser: with a new key
// generation when the active one is by_other, as changePassword does.
func changeV2(t *testing.T, s *Service, st *store.Store, u *store.User, un []crypt.Unlocked, password string) {
	t.Helper()
	ctx := context.Background()
	salt := crypt.NewSalt()
	authKey, kek := derive(t, s, u, password, salt)
	var slots []SlotInput
	for _, x := range un {
		w, err := crypt.WrapAK(kek, x.AK, crypt.SlotAAD(u.ID, x.Generation, crypt.SlotPassword, ""))
		if err != nil {
			t.Fatal(err)
		}
		slots = append(slots, SlotInput{Generation: x.Generation, Wrapped: w})
	}
	m, err := s.MaterialOf(ctx, u)
	if err != nil {
		t.Fatal(err)
	}
	var setup *SetupInput
	if m.ActiveByOther {
		setup = browserKey(t, u, m.NextGeneration, kek, salt)
	}
	put, err := s.PasswordSlots(ctx, u, salt, slots, setup, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Write(ctx, func(tx *store.Tx) error {
		if err := tx.SetAuthV2(ctx, u.ID, salt, s.UserKDF(u).String(), crypt.Verifier(authKey), ""); err != nil {
			return err
		}
		if err := put(tx); err != nil {
			return err
		}
		// As auth.Service.SetAuthV2 does: the own password ends the
		// restricted state of a reset by someone else.
		_, err := tx.ClearPasswordChangeRequired(ctx, u.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	s.ForgetUser(u.ID)
}

// ownPasswordSet ends "password change required" as the user's own
// password change does (auth.Service.SetAuthV2), for tests that look at the
// notice afterwards without the key work of changeV2.
func ownPasswordSet(t *testing.T, st *store.Store, u *store.User) {
	t.Helper()
	if err := st.Write(context.Background(), func(tx *store.Tx) error {
		_, err := tx.ClearPasswordChangeRequired(context.Background(), u.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// refusedWhileRequired checks that the notice cannot be answered while the
// password someone else set is still the password.
func refusedWhileRequired(t *testing.T, s *Service, u *store.User) {
	t.Helper()
	for _, revoke := range []bool{true, false} {
		if ok, err := s.AnswerResetNotice(context.Background(), u.ID, revoke, ""); ok || !errors.Is(err, ErrPasswordChangeRequired) {
			t.Fatalf("answered (revoke %v) while the password change is required: %v %v", revoke, ok, err)
		}
	}
}

// The one-time switch from v1: the slots the password opens are re-wrapped
// under the v2 KEK, and the password hash is gone.
func TestSwitchV2(t *testing.T) {
	ctx := context.Background()
	s, st, u := setup(t)
	if _, err := s.Login(ctx, u, "pw 30 lang genug"); err != nil {
		t.Fatal(err)
	}
	authKey, _ := derive(t, s, u, "pw 30 lang genug", u.AuthSalt)
	wrong, _ := derive(t, s, u, "pw 34 lang genug", u.AuthSalt)
	if ok, err := s.SwitchV2(ctx, u, "pw 30 lang genug", wrong); ok || !errors.Is(err, ErrAuthKeyMismatch) {
		t.Fatalf("switch with a foreign auth key: %v %v", ok, err)
	}
	if reload(t, st, u).AuthVersion != 1 {
		t.Fatal("switched with a foreign auth key")
	}
	if ok, err := s.SwitchV2(ctx, u, "pw 30 lang genug", authKey); !ok || err != nil {
		t.Fatalf("switch: %v %v", ok, err)
	}
	n := reload(t, st, u)
	sum := sha256.Sum256(authKey)
	if n.AuthVersion != 2 || n.PasswordHash != "" || !bytes.Equal(n.AuthVerifier, sum[:]) || n.AuthKDF == "" {
		t.Fatalf("after switch: version %d hash %q", n.AuthVersion, n.PasswordHash)
	}
	slots, _ := st.KeySlots(ctx, u.ID, crypt.SlotPassword, "")
	if len(slots) != 1 || slots[0].KDF != crypt.SlotKDFv2.String() || !bytes.Equal(slots[0].Salt, n.AuthSalt) {
		t.Fatalf("password slot not re-wrapped: %+v", slots)
	}
	// Only the browser's derivation opens it now.
	if _, err := s.UnlockPassword(ctx, u.ID, "pw 30 lang genug"); !errors.Is(err, ErrNoSlot) {
		t.Fatalf("server-side unlock after the switch: %v", err)
	}
	un := browserUnlock(t, s, st, n, "pw 30 lang genug")
	if len(un) != 1 {
		t.Fatal("the browser does not open the re-wrapped slot")
	}
	m, err := s.MaterialOf(ctx, n)
	if err != nil || m.Version != 2 || m.NeedsSetup || len(m.PrivateKeys) != 1 || m.NextGeneration != 2 {
		t.Fatalf("material: %+v %v", m, err)
	}
	if _, err := crypt.OpenPrivate(u.ID, 1, m.PrivateKeys[0].Fingerprint, un[0].AK, m.PrivateKeys[0].SealedPrivate); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.SwitchV2(ctx, n, "pw 30 lang genug", authKey); ok || err != nil {
		t.Fatalf("second switch: %v %v", ok, err)
	}
}

func v2User(t *testing.T, st *store.Store, email, password string, s *Service) *store.User {
	t.Helper()
	salt := crypt.NewSalt()
	master, err := crypt.DeriveMaster(password, salt, s.KDF())
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.CreateUser(context.Background(), store.CreateUserParams{Email: email, AuthSalt: salt, AuthKDF: s.KDF().String(),
		AuthVerifier: crypt.Verifier(crypt.AuthKey(master, salt))})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// A key the browser made is checked before it is stored.
func TestSetupValidation(t *testing.T) {
	ctx := context.Background()
	s, st, v1 := setup(t)
	u := v2User(t, st, "ben@example.org", "pw 06 lang genug", s)
	if m, _ := s.MaterialOf(ctx, u); !m.NeedsSetup || m.NextGeneration != 1 {
		t.Fatalf("a new v2 account needs setup: %+v", m)
	}
	_, kek := derive(t, s, u, "pw 06 lang genug", u.AuthSalt)
	mk := func(email string) SetupInput {
		ak := crypt.NewAK()
		k, err := crypt.GenerateKey(u.ID, 1, "", email, ak, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		w, _ := crypt.WrapAK(kek, ak, crypt.SlotAAD(u.ID, 1, crypt.SlotPassword, ""))
		rec := crypt.NewSalt()
		rkek, _ := crypt.DeriveKEK(crypt.SlotRecovery, normRK(crypt.NewRecoveryKey()), rec, crypt.SecretKDF)
		rw, _ := crypt.WrapAK(rkek, ak, crypt.SlotAAD(u.ID, 1, crypt.SlotRecovery, ""))
		return SetupInput{Generation: 1, Fingerprint: k.Fingerprint, PublicKey: k.Public, SealedPrivate: k.SealedPrivate,
			Slots: []SlotInput{
				{Kind: crypt.SlotPassword, Salt: u.AuthSalt, KDF: []byte(`{"alg":"v2"}`), Wrapped: w},
				{Kind: crypt.SlotRecovery, Salt: rec, KDF: []byte(`{"alg":"hkdf"}`), Wrapped: rw},
			}}
	}
	var inv *InvalidError
	bad := map[string]func(in *SetupInput){
		"fingerprint": func(in *SetupInput) {
			p := "00"
			if strings.HasPrefix(in.Fingerprint, p) {
				p = "ff" // a real change, also for the one key in 256 that starts with 00
			}
			in.Fingerprint = p + in.Fingerprint[2:]
		},
		"no key":      func(in *SetupInput) { in.PublicKey = []byte("nope") },
		"no password": func(in *SetupInput) { in.Slots = in.Slots[1:] },
		"salt":        func(in *SetupInput) { in.Slots[0].Salt = crypt.NewSalt() },
		"v1 slot":     func(in *SetupInput) { in.Slots[0].KDF = []byte(s.KDF().String()) },
		"app slot":    func(in *SetupInput) { in.Slots[1].Kind = crypt.SlotApp },
		"sealed":      func(in *SetupInput) { in.SealedPrivate = nil },
	}
	for name, f := range bad {
		in := mk("ben@example.org")
		f(&in)
		if err := s.Setup(ctx, u, in); !errors.As(err, &inv) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := s.Setup(ctx, u, mk("eve@example.org")); !errors.As(err, &inv) {
		t.Errorf("foreign user ID: %v", err)
	}
	in := mk("ben@example.org")
	in.Generation = 2
	if err := s.Setup(ctx, u, in); !errors.Is(err, ErrGenerationChanged) {
		t.Errorf("wrong generation: %v", err)
	}
	if err := s.Setup(ctx, v1, mk("anna@example.org")); !errors.Is(err, ErrNotV2) {
		t.Errorf("v1 account: %v", err)
	}
	if err := s.Setup(ctx, u, mk("ben@example.org")); err != nil {
		t.Fatal(err)
	}
	if has, _ := st.HasKey(ctx, u.ID); !has {
		t.Fatal("no active key after setup")
	}
	if m, _ := s.MaterialOf(ctx, u); m.NeedsSetup {
		t.Fatal("still needs setup")
	}
	if un := browserUnlock(t, s, st, u, "pw 06 lang genug"); len(un) != 1 {
		t.Fatal("the uploaded slot does not open")
	}
	if err := s.Setup(ctx, u, mk("ben@example.org")); !errors.Is(err, ErrGenerationChanged) {
		t.Errorf("second setup: %v", err)
	}
}

// An administrator's reset puts the account on v2 with a new generation;
// an account without a key just gets the v2 credential.
func TestResetByOtherV2(t *testing.T) {
	ctx := context.Background()
	s, st, u := setup(t)
	if err := s.ResetByOther(ctx, u, "short", ""); err == nil {
		t.Fatal("a short password was accepted")
	}
	if err := s.ResetByOther(ctx, u, "pw 02 lang genug", ""); err != nil {
		t.Fatal(err)
	}
	n := reload(t, st, u)
	if n.AuthVersion != 2 || n.PasswordHash != "" {
		t.Fatal("keyless account not on v2")
	}
	if has, _ := st.HasKey(ctx, u.ID); has {
		t.Fatal("a key was made for a keyless account")
	}
	if m, _ := s.MaterialOf(ctx, n); !m.NeedsSetup {
		t.Fatal("no setup asked for")
	}
	// v2 with a key: a new generation under the new password.
	v := v2User(t, st, "carl@example.org", "pw 07 lang genug", s)
	if err := s.ResetByOther(ctx, v, "pw 03 lang genug", ""); err != nil {
		t.Fatal(err)
	}
	if has, _ := st.HasKey(ctx, v.ID); has {
		t.Fatal("keyless v2 account got a key")
	}
	w := reload(t, st, v)
	_, kek := derive(t, s, w, "pw 03 lang genug", w.AuthSalt)
	ak := crypt.NewAK()
	k, _ := crypt.GenerateKey(w.ID, 1, "", w.Email, ak, time.Now())
	pw, _ := crypt.WrapAK(kek, ak, crypt.SlotAAD(w.ID, 1, crypt.SlotPassword, ""))
	if err := s.Setup(ctx, w, SetupInput{Generation: 1, Fingerprint: k.Fingerprint, PublicKey: k.Public, SealedPrivate: k.SealedPrivate,
		Slots: []SlotInput{{Kind: crypt.SlotPassword, Salt: w.AuthSalt, KDF: []byte(`{"alg":"v2"}`), Wrapped: pw}}}); err != nil {
		t.Fatal(err)
	}
	if err := s.ResetByOther(ctx, w, "pw 04 lang genug", ""); err != nil {
		t.Fatal(err)
	}
	x := reload(t, st, w)
	keys, _ := st.UserKeys(ctx, x.ID)
	if len(keys) != 2 || !keys[0].ByOther || !keys[0].Active {
		t.Fatalf("keys: %+v", keys)
	}
	if un := browserUnlock(t, s, st, x, "pw 04 lang genug"); len(un) != 1 || un[0].Generation != 2 {
		t.Fatalf("new password opens %v", generations(un))
	}
	if un := browserUnlock(t, s, st, x, "pw 03 lang genug"); len(un) != 0 {
		t.Fatal("the old password still opens")
	}
	if m, _ := s.MaterialOf(ctx, x); m.NeedsSetup {
		t.Fatal("needs setup after the reset")
	}
}
