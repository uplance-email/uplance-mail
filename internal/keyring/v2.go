package keyring

// Sign-in v2 (docs/E2EE.md, stage B): the browser derives the account's
// master key from the password and unwraps the account keys itself. The
// server keeps the wrapped material and checks what the browser uploads; it
// derives the password KEK only at the one-time switch from v1 and when
// someone else sets the password (ResetByOther).

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"uplancemail/internal/auth"
	"uplancemail/internal/crypt"
	"uplancemail/internal/store"
)

var (
	// ErrAuthKeyMismatch: at the switch to v2, the browser's auth key is not
	// what the password derives (another salt or KDF). Nothing changed.
	ErrAuthKeyMismatch = errors.New("keyring: auth key does not match the password")
	// ErrGenerationChanged: a key setup raced another one (or none is due).
	ErrGenerationChanged = errors.New("keyring: the account key changed meanwhile")
	// ErrNotV2: the call needs an account on sign-in v2.
	ErrNotV2 = errors.New("keyring: account is not on sign-in v2")
	// ErrAppSlotsClosed: app slots are only taken for a fresh app password
	// that has none yet (PutAppSlots).
	ErrAppSlotsClosed = errors.New("keyring: this app password takes no key slots any more")
	// ErrNewKeyRequired: the active generation was made when someone else
	// set the password (by_other); the user's own password change must come
	// with a new generation made in the browser (PasswordSlots).
	ErrNewKeyRequired = errors.New("keyring: a new account key must come with this password change")
	// ErrPasswordChangeRequired: the account is in "password change
	// required" after a reset by someone else; only the password change
	// itself is open (internal/httpapi enforces it for every route).
	ErrPasswordChangeRequired = errors.New("keyring: the password must be changed first")
)

// appSlotWindow is how long after its creation an app password takes its
// key slots: the browser uploads them right after creating it.
const appSlotWindow = 10 * time.Minute

// InvalidError is an upload the browser made that does not hold up.
type InvalidError struct{ Field, Msg string }

func (e *InvalidError) Error() string { return "keyring: " + e.Field + ": " + e.Msg }

func invalid(field, msg string) error { return &InvalidError{Field: field, Msg: msg} }

// wrappedLen is the size of a wrapped AK: version, nonce, AK, GCM tag.
const wrappedLen = 1 + 12 + crypt.AKSize + 16

// KDF is the master-key derivation of new v2 credentials (and of v1
// accounts at their switch).
func (s *Service) KDF() crypt.KDF { return s.kdf }

// UserKDF is the master-key derivation of u (users.auth_kdf, "" = KDF).
func (s *Service) UserKDF(u *store.User) crypt.KDF {
	if u.AuthKDF != "" {
		if k, err := crypt.ParseKDF(u.AuthKDF); err == nil && k.Alg == "argon2id" {
			return k
		}
	}
	return s.kdf
}

func (s *Service) deriveMaster(ctx context.Context, password string, salt []byte, kdf crypt.KDF) ([]byte, error) {
	release, err := auth.AcquireHashSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	return crypt.DeriveMaster(password, salt, kdf)
}

// SwitchV2 moves a v1 account to sign-in v2 at a sign-in whose password auth
// accepted (docs/E2EE.md): it checks that the browser's auth key is what the
// password derives, re-wraps every password slot the password opens under
// the v2 KEK, stores the verifier and clears the password hash, in one
// transaction. It reports whether it switched (false: the account was not
// on v1 with that hash any more).
func (s *Service) SwitchV2(ctx context.Context, u *store.User, password string, authKey []byte) (bool, error) {
	if u.AuthVersion >= 2 || u.PasswordHash == "" {
		return false, nil
	}
	if len(u.AuthSalt) < 16 {
		return false, errors.New("keyring: account has no auth salt")
	}
	kdf := s.UserKDF(u)
	// The browser derives from the NFC form of the password and, when the
	// server refused that, once from the form as typed (kdf.ts): the auth
	// key says which one it was, and the v2 credential is made from it.
	var master, ak []byte
	for _, form := range auth.PasswordForms(password) {
		m, err := s.deriveMaster(ctx, form, u.AuthSalt, kdf)
		if err != nil {
			return false, err
		}
		if a := crypt.AuthKey(m, u.AuthSalt); subtle.ConstantTimeCompare(a, authKey) == 1 {
			master, ak = m, a
			break
		}
		clear(m)
	}
	if master == nil {
		return false, ErrAuthKeyMismatch
	}
	defer clear(master)
	un, err := s.UnlockPassword(ctx, u.ID, password)
	if err != nil && !errors.Is(err, ErrNoSlot) {
		return false, err
	}
	kek := crypt.KEKv2(master, u.AuthSalt)
	defer clear(kek)
	switched := false
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		ok, err := tx.SwitchAuthV2(ctx, u.ID, u.PasswordHash, kdf.String(), crypt.Verifier(ak))
		if switched = ok; err != nil || !ok {
			return err
		}
		for _, x := range un {
			if err := putSlot(tx, ctx, u.ID, x, crypt.SlotPassword, "", u.AuthSalt, kek, crypt.SlotKDFv2); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("keyring: switch to sign-in v2: %w", err)
	}
	if switched {
		s.log.Info("account switched to sign-in v2", "user", u.ID, "generations", len(un))
	}
	return switched, nil
}

// ---------------------------------------------------------------- material

// Material is what a v2 browser needs to unlock (GET /api/keys/slots and
// the "keys" of a sign-in answer): the salt and KDF of the master key, the
// password slots and the sealed private keys. Byte fields are base64 in JSON.
type Material struct {
	UserID int64 `json:"userId"`
	// Version is 1 while the account still has a password hash (the next
	// password sign-in switches it), 2 after.
	Version int             `json:"version"`
	Salt    []byte          `json:"salt"`
	KDF     json.RawMessage `json:"kdf"`
	Slots   []SlotDTO       `json:"slots"`
	// Recovery holds the recovery slots of every generation: the unlock
	// dialog opens older generations with the recovery key (HKDF info
	// "uplance/kek/recovery/v1" over the normalized key).
	Recovery    []SlotDTO       `json:"recovery"`
	PrivateKeys []PrivateKeyDTO `json:"privateKeys"`
	// NeedsSetup: the account has no active key that this password's slot
	// opens; the browser makes the next generation (POST /api/keys/setup).
	NeedsSetup     bool `json:"needsSetup"`
	NextGeneration int  `json:"nextGeneration"`
	// ActiveByOther: the active generation was made when someone else set
	// the password. The user's own next password change makes a new
	// generation in the browser and sends it along (PasswordSlots).
	ActiveByOther bool `json:"activeByOther"`

	activeGen int
}

// SlotDTO is a wrapped AK as the browser gets it.
type SlotDTO struct {
	Generation int             `json:"generation"`
	Kind       string          `json:"kind"`
	Salt       []byte          `json:"salt"`
	KDF        json.RawMessage `json:"kdf"`
	Wrapped    []byte          `json:"wrapped"`
}

// PrivateKeyDTO is a sealed private key (user_keys).
type PrivateKeyDTO struct {
	Generation    int    `json:"generation"`
	Fingerprint   string `json:"fingerprint"`
	SealedPrivate []byte `json:"sealedPrivate"`
	Active        bool   `json:"active"`
}

func slotDTOs(slots []*store.KeySlot) []SlotDTO {
	out := []SlotDTO{}
	for _, sl := range slots {
		if !json.Valid([]byte(sl.KDF)) {
			continue
		}
		out = append(out, SlotDTO{Generation: sl.Generation, Kind: sl.Kind, Salt: sl.Salt, KDF: json.RawMessage(sl.KDF), Wrapped: sl.Wrapped})
	}
	return out
}

// MaterialOf returns u's key material: the password slots, the recovery
// slots and the sealed private keys.
func (s *Service) MaterialOf(ctx context.Context, u *store.User) (*Material, error) {
	m := &Material{UserID: u.ID, Version: max(u.AuthVersion, 1), Salt: u.AuthSalt,
		KDF: json.RawMessage(s.UserKDF(u).String()), PrivateKeys: []PrivateKeyDTO{}}
	slots, err := s.st.KeySlots(ctx, u.ID, crypt.SlotPassword, "")
	if err != nil {
		return nil, err
	}
	m.Slots = slotDTOs(slots)
	rec, err := s.st.KeySlots(ctx, u.ID, crypt.SlotRecovery, "")
	if err != nil {
		return nil, err
	}
	m.Recovery = slotDTOs(rec)
	keys, err := s.st.UserKeys(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	active, maxGen := 0, 0
	for _, k := range keys {
		m.PrivateKeys = append(m.PrivateKeys, PrivateKeyDTO{Generation: k.Generation, Fingerprint: k.Fingerprint,
			SealedPrivate: k.SealedPrivate, Active: k.Active})
		if k.Active {
			active = k.Generation
			m.ActiveByOther, m.activeGen = k.ByOther, k.Generation
		}
		maxGen = max(maxGen, k.Generation)
	}
	m.NextGeneration = maxGen + 1
	if m.Version >= 2 && !s.isExempt(ctx, u) {
		m.NeedsSetup = !hasV2Slot(slots, active, u.AuthSalt)
	}
	return m, nil
}

// hasV2Slot: generation gen has a password slot under the current v2 KEK.
func hasV2Slot(slots []*store.KeySlot, gen int, salt []byte) bool {
	if gen == 0 {
		return false
	}
	for _, sl := range slots {
		if sl.Generation == gen && bytes.Equal(sl.Salt, salt) && strings.Contains(sl.KDF, `"v2"`) {
			return true
		}
	}
	return false
}

// RecoverySlots returns the recovery slots (a reset by email link: the
// browser opens one with the recovery key).
func (s *Service) RecoverySlots(ctx context.Context, userID int64) ([]SlotDTO, error) {
	slots, err := s.st.KeySlots(ctx, userID, crypt.SlotRecovery, "")
	if err != nil {
		return nil, err
	}
	return slotDTOs(slots), nil
}

// ---------------------------------------------------------------- uploads

// SlotInput is a slot the browser wrapped. Kind and KDF are only read by
// Setup; elsewhere the call decides them.
type SlotInput struct {
	Generation int             `json:"generation"`
	Kind       string          `json:"kind"`
	Salt       []byte          `json:"salt"`
	KDF        json.RawMessage `json:"kdf"`
	Wrapped    []byte          `json:"wrapped"`
}

// generations returns the user's key generations.
func (s *Service) generations(ctx context.Context, userID int64) (map[int]bool, error) {
	keys, err := s.st.UserKeys(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := map[int]bool{}
	for _, k := range keys {
		out[k.Generation] = true
	}
	return out, nil
}

// checkSlots validates browser slots: known generations, one per
// generation, a wrapped AK of the right size, and (needSalt) a salt.
func (s *Service) checkSlots(ctx context.Context, userID int64, slots []SlotInput, needSalt bool) error {
	if len(slots) > 100 {
		return invalid("slots", "too many slots")
	}
	gens, err := s.generations(ctx, userID)
	if err != nil {
		return err
	}
	seen := map[int]bool{}
	for _, sl := range slots {
		switch {
		case !gens[sl.Generation]:
			return invalid("slots", fmt.Sprintf("no key generation %d", sl.Generation))
		case seen[sl.Generation]:
			return invalid("slots", fmt.Sprintf("generation %d twice", sl.Generation))
		case len(sl.Wrapped) != wrappedLen:
			return invalid("slots", "a wrapped key has the wrong size")
		case needSalt && (len(sl.Salt) < 16 || len(sl.Salt) > 64):
			return invalid("slots", "a slot needs a salt of 16 bytes")
		}
		seen[sl.Generation] = true
	}
	return nil
}

// PasswordSlots checks the password slots a browser re-wrapped under a new
// v2 password (salt is the new users.auth_salt) and returns the write that
// stores them, for auth.Service.SetAuthV2/ResetAuthV2 to run in its
// transaction. A generation made by someone else loses what that person
// could have added (store.Tx.DropByOther). Every session's unlock goes too;
// the caller's own reload box stays valid, the AKs are unchanged. Call
// ForgetUser after the write.
//
// While the active generation is by_other, its key was made where someone
// else could see it (by the server at ResetByOther, or by whoever signed in
// with the password they set). Re-wrapping it would keep new mail sealed to
// that key, so the change must bring a new generation made in the browser
// (setup, its password slot under the new salt): it becomes the active one,
// and the by_other one keeps a password slot under the new password, so the
// mail sealed to it stays readable. Without setup: ErrNewKeyRequired. A
// setup when none is due: ErrGenerationChanged.
func (s *Service) PasswordSlots(ctx context.Context, u *store.User, salt []byte, slots []SlotInput, setup *SetupInput, keepSessionID string) (func(tx *store.Tx) error, error) {
	return s.passwordSlots(ctx, u, salt, slots, setup, keepSessionID, false)
}

// ResetSlots is PasswordSlots for the reset by email link (the generations
// the browser opened with the recovery key). A by_other active generation
// is left out instead of refused: it keeps its slot under the password set
// by someone else (the unlock dialog opens it with that one), and the
// browser makes the next generation right after the sign-in
// (Material.NeedsSetup). Every app password and session ends with that
// reset anyway.
func (s *Service) ResetSlots(ctx context.Context, u *store.User, salt []byte, slots []SlotInput) (func(tx *store.Tx) error, error) {
	return s.passwordSlots(ctx, u, salt, slots, nil, "", true)
}

func (s *Service) passwordSlots(ctx context.Context, u *store.User, salt []byte, slots []SlotInput, setup *SetupInput, keepSessionID string, reset bool) (func(tx *store.Tx) error, error) {
	userID := u.ID
	if err := s.checkSlots(ctx, userID, slots, false); err != nil {
		return nil, err
	}
	m, err := s.MaterialOf(ctx, u)
	if err != nil {
		return nil, err
	}
	if reset && m.ActiveByOther {
		kept := slots[:0:0]
		for _, sl := range slots {
			if sl.Generation != m.activeGen {
				kept = append(kept, sl)
			}
		}
		slots = kept
	}
	var add func(tx *store.Tx) error
	switch {
	case m.ActiveByOther && setup == nil && !reset:
		return nil, ErrNewKeyRequired
	case !m.ActiveByOther && setup != nil:
		return nil, ErrGenerationChanged
	case setup != nil:
		if add, err = s.setupWrite(ctx, u, *setup, salt, true); err != nil {
			return nil, err
		}
	}
	return func(tx *store.Tx) error {
		// The active generation and its mark, as checked above, must still
		// hold: "revoke all" or another reset in between changes the answer
		// (the browser then reloads the material and tries again).
		if g, byOther, err := tx.ActiveKeyByOther(ctx, userID); err != nil {
			return err
		} else if g != m.activeGen || byOther != m.ActiveByOther {
			return ErrGenerationChanged
		}
		at, err := resetAt(ctx, tx, userID)
		if err != nil {
			return err
		}
		if reset {
			// The reset by email link drops what someone else could have
			// added while their password was set, as the user's own change
			// does (store.Tx.DropByOther): a generation of the account is
			// still by_other, or a keyless account was reset by someone
			// else. The marks stay: the by_other active generation is left
			// out of the re-wrap and replaced by the browser's next one.
			since, byOther, err := tx.ByOtherSince(ctx, userID)
			if err != nil {
				return err
			}
			marked, err := hasResetByOther(ctx, tx, userID)
			if err != nil {
				return err
			}
			if byOther || marked {
				if at > 0 {
					since = at // the last reset; the generation's creation for older data
				}
				totp, err := tx.DropSinceReset(ctx, userID, since)
				if err != nil {
					return err
				}
				if err := markTOTPRemoved(ctx, tx, userID, totp); err != nil {
					return err
				}
				s.log.Info("reset by email link after a reset by someone else: what was added since removed", "user", userID)
			}
		}
		for _, sl := range slots {
			if err := tx.PutKeySlot(ctx, &store.KeySlot{UserID: userID, Generation: sl.Generation, Kind: crypt.SlotPassword,
				Salt: salt, KDF: crypt.SlotKDFv2.String(), Wrapped: sl.Wrapped}); err != nil {
				return err
			}
			if ok, totp, err := tx.DropByOther(ctx, userID, sl.Generation, at); err != nil {
				return err
			} else if ok {
				if err := markTOTPRemoved(ctx, tx, userID, totp); err != nil {
					return err
				}
				s.log.Info("password set by someone else replaced: recovery slots and what was added since removed",
					"user", userID, "generation", sl.Generation)
			}
		}
		if add != nil {
			// The active generation must still be the by_other one checked
			// above (the drop just cleared its mark, so ask for the number).
			g, err := tx.ActiveKeyGeneration(ctx, userID)
			if err != nil {
				return err
			}
			if g != m.activeGen {
				return ErrGenerationChanged
			}
			// Its mark goes here when the browser had no slot to re-wrap.
			if _, totp, err := tx.DropByOther(ctx, userID, g, at); err != nil {
				return err
			} else if err := markTOTPRemoved(ctx, tx, userID, totp); err != nil {
				return err
			}
			if err := add(tx); err != nil {
				return err
			}
			s.log.Info("password set by someone else replaced: new account key made in the browser", "user", userID, "generation", setup.Generation)
		}
		// The user's own password now: a keyless account's next key is theirs.
		if _, err := takeResetByOther(ctx, tx, userID); err != nil {
			return err
		}
		return tx.ClearUserSessionUnlocks(ctx, userID, keepSessionID)
	}, nil
}

// PutAppSlots stores the slots a browser wrapped for a new app password
// (HKDF of the normalized app password, crypt.SecretKDF). The server cannot
// check that they open with the app password, so it takes them only once:
// for an app password that has no slots yet and was created within
// appSlotWindow (ErrAppSlotsClosed otherwise). A stolen session can then
// not replace the slots of an existing app password.
func (s *Service) PutAppSlots(ctx context.Context, userID, appPasswordID int64, slots []SlotInput) error {
	list, err := s.st.ListAppPasswords(ctx, userID)
	if err != nil {
		return err
	}
	var ap *store.AppPassword
	for _, x := range list {
		if x.ID == appPasswordID {
			ap = x
		}
	}
	if ap == nil {
		return store.ErrNotFound
	}
	if age := s.now().Sub(ap.CreatedAt); age > appSlotWindow || age < -time.Minute {
		return ErrAppSlotsClosed
	}
	if err := s.checkSlots(ctx, userID, slots, true); err != nil {
		return err
	}
	ref := store.AppSlotRef(appPasswordID)
	return s.st.Write(ctx, func(tx *store.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM key_slots WHERE user_id = ? AND kind = ? AND ref = ?`,
			userID, crypt.SlotApp, ref).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return ErrAppSlotsClosed
		}
		for _, sl := range slots {
			if err := tx.PutKeySlot(ctx, &store.KeySlot{UserID: userID, Generation: sl.Generation, Kind: crypt.SlotApp,
				Ref: ref, Salt: sl.Salt, KDF: crypt.SecretKDF.String(), Wrapped: sl.Wrapped}); err != nil {
				return err
			}
		}
		return nil
	})
}

// PutRecoverySlots stores a recovery key made in the browser: one slot per
// generation it wraps. The user is asked to confirm they saved it.
func (s *Service) PutRecoverySlots(ctx context.Context, userID int64, slots []SlotInput) error {
	if len(slots) == 0 {
		return ErrNoSlot
	}
	if err := s.checkSlots(ctx, userID, slots, true); err != nil {
		return err
	}
	return s.st.Write(ctx, func(tx *store.Tx) error {
		for _, sl := range slots {
			if err := tx.PutKeySlot(ctx, &store.KeySlot{UserID: userID, Generation: sl.Generation, Kind: crypt.SlotRecovery,
				Salt: sl.Salt, KDF: crypt.SecretKDF.String(), Wrapped: sl.Wrapped}); err != nil {
				return err
			}
		}
		return tx.SetRecoveryConfirmed(ctx, userID, time.Time{})
	})
}

// SetupInput is a key generation made in the browser (POST /api/keys/setup).
type SetupInput struct {
	Generation    int         `json:"generation"`
	Fingerprint   string      `json:"fingerprint"`
	PublicKey     []byte      `json:"publicKey"`     // binary transferable public key
	SealedPrivate []byte      `json:"sealedPrivate"` // AES-GCM(AK, binary secret key), crypt.PrivateAAD
	Slots         []SlotInput `json:"slots"`         // a v2 password slot, and a recovery slot
}

// Setup stores a key generation the browser made for a v2 account: the
// public key must parse, carry the fingerprint and a user ID with the
// account's address and be able to encrypt; a password slot under the
// current v2 KEK must come with it. The new key becomes the active one.
// ErrGenerationChanged when the generation is not the next one, or the
// account needs no setup any more.
func (s *Service) Setup(ctx context.Context, u *store.User, in SetupInput) error {
	write, err := s.setupWrite(ctx, u, in, u.AuthSalt, false)
	if err != nil {
		return err
	}
	if m, err := s.MaterialOf(ctx, u); err != nil {
		return err
	} else if !m.NeedsSetup {
		return ErrGenerationChanged
	}
	if err := s.st.Write(ctx, write); err != nil {
		return err
	}
	s.ForgetUser(u.ID)
	s.log.Info("account key created in the browser", "user", u.ID, "generation", in.Generation)
	return nil
}

// setupWrite checks a generation the browser made (its password slot under
// salt) and returns the write that stores it as the active one. replacing:
// it replaces a by_other generation at the user's own password change, so
// it is the user's own, whatever mark a keyless account had.
func (s *Service) setupWrite(ctx context.Context, u *store.User, in SetupInput, salt []byte, replacing bool) (func(tx *store.Tx) error, error) {
	if u.AuthVersion < 2 {
		return nil, ErrNotV2
	}
	if s.isExempt(ctx, u) {
		return nil, invalid("publicKey", "this account does not get a key")
	}
	// The key may carry the sign-up address and its paired partner (when
	// that is a mailbox address of this account), nothing else.
	partner, err := s.PairedAddress(ctx, u)
	if err != nil {
		return nil, err
	}
	pk, err := crypt.ValidateAccountKey(in.PublicKey, in.Fingerprint, u.Email, partner)
	if err != nil {
		return nil, invalid("publicKey", strings.TrimPrefix(err.Error(), "crypt: "))
	}
	if len(in.SealedPrivate) < 1+12+16+32 || len(in.SealedPrivate) > 64<<10 {
		return nil, invalid("sealedPrivate", "the sealed private key has the wrong size")
	}
	var pw, rec *SlotInput
	for i := range in.Slots {
		sl := &in.Slots[i]
		if sl.Generation == 0 {
			sl.Generation = in.Generation
		}
		if sl.Generation != in.Generation || len(sl.Wrapped) != wrappedLen {
			return nil, invalid("slots", "a slot does not fit the new key")
		}
		kdf, err := crypt.ParseKDF(string(sl.KDF))
		if err != nil {
			return nil, invalid("slots", "a slot has no valid kdf")
		}
		switch {
		case sl.Kind == crypt.SlotPassword && pw == nil && kdf.Alg == crypt.SlotKDFv2.Alg && bytes.Equal(sl.Salt, salt):
			pw = sl
		case sl.Kind == crypt.SlotRecovery && rec == nil && kdf.Alg == crypt.SecretKDF.Alg && len(sl.Salt) >= 16 && len(sl.Salt) <= 64:
			rec = sl
		default:
			return nil, invalid("slots", "only a v2 password slot and a recovery slot are allowed")
		}
	}
	if pw == nil {
		return nil, invalid("slots", "the password slot is missing")
	}
	return func(tx *store.Tx) error {
		g, err := tx.MaxKeyGeneration(ctx, u.ID)
		if err != nil {
			return err
		}
		if in.Generation != g+1 {
			return ErrGenerationChanged
		}
		// The first key after someone else set the password of a keyless
		// account: that person knows the password and could make it, so it
		// is by_other like the generation ResetByOther makes.
		byOther, err := takeResetByOther(ctx, tx, u.ID)
		if err != nil {
			return err
		}
		if err := tx.InsertUserKey(ctx, &store.UserKey{UserID: u.ID, Generation: in.Generation, Fingerprint: pk.Fingerprint,
			Public: pk.Binary(), SealedPrivate: in.SealedPrivate, ByOther: byOther && !replacing}); err != nil {
			return err
		}
		if err := tx.PutKeySlot(ctx, &store.KeySlot{UserID: u.ID, Generation: in.Generation, Kind: crypt.SlotPassword,
			Salt: salt, KDF: crypt.SlotKDFv2.String(), Wrapped: pw.Wrapped}); err != nil {
			return err
		}
		if rec != nil {
			if err := tx.PutKeySlot(ctx, &store.KeySlot{UserID: u.ID, Generation: in.Generation, Kind: crypt.SlotRecovery,
				Salt: rec.Salt, KDF: crypt.SecretKDF.String(), Wrapped: rec.Wrapped}); err != nil {
				return err
			}
		}
		return tx.SetRecoveryConfirmed(ctx, u.ID, time.Time{})
	}, nil
}

// ---------------------------------------------------------------- set by someone else

// resetByOtherSetting is the user setting that marks a keyless account whose
// password someone else set (ResetByOther): the next Setup makes a by_other
// generation. The user's own password change clears it.
const resetByOtherSetting = "keys.resetByOther"

func markResetByOther(ctx context.Context, tx *store.Tx, userID int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO user_settings (user_id, key, value, updated_at) VALUES (?, ?, '1', ?)
		ON CONFLICT (user_id, key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, userID, resetByOtherSetting, tx.Now())
	return err
}

// hasResetByOther reports the mark without clearing it.
func hasResetByOther(ctx context.Context, tx *store.Tx, userID int64) (bool, error) {
	var n int
	err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_settings WHERE user_id = ? AND key = ?`, userID, resetByOtherSetting).Scan(&n)
	return n > 0, err
}

// takeResetByOther reports and clears the mark.
func takeResetByOther(ctx context.Context, tx *store.Tx, userID int64) (bool, error) {
	res, err := tx.ExecContext(ctx, `DELETE FROM user_settings WHERE user_id = ? AND key = ?`, userID, resetByOtherSetting)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ResetByOther runs when an administrator or a domain owner sets a user's
// password (web or CLI). Whoever sets it knows it, so the server derives
// what the browser would: a new auth salt, the verifier and the v2 KEK. The
// account is on sign-in v2 afterwards, and its web sessions except
// keepSessionID end. They must never see the user's recovery key, so the
// new generation gets a password slot plus a recovery slot whose key is
// thrown away at once; recovery_confirmed_at is cleared, so the user is
// asked to make a new recovery key. New mail is sealed right away. The
// generation is marked by_other: whatever that person adds with the
// password (a recovery key, app passwords) is dropped at the user's own
// next password change. Accounts without a key get none here (the next web
// sign-in makes it), but are marked, so that the key the next sign-in makes
// is by_other too. Every app password ends (as with ResetPassword): one
// made with the old password must not outlive it; so do the web sessions
// except keepSessionID. Exempt ones keep a v1 password hash, since nothing
// is sealed for them and mail apps may use the password.
//
// Every account, exempt or not, administrators included, is left in
// "password change required" (store.Tx.RequirePasswordChange), set in the
// transaction that sets the password: until the user sets their own, a web
// session can only do that (internal/httpapi refuses every other route) and
// no mail app signs in (auth.Service.AuthenticateProtocol). So whoever set
// the password cannot use the time before the user changes it to plant
// anything that outlives the change (docs/E2EE.md, "Reset by someone else").
// The clients known to the account no longer count from here on (internal/auth).
func (s *Service) ResetByOther(ctx context.Context, u *store.User, newPassword, keepSessionID string) error {
	return s.setByOther(ctx, u, newPassword, keepSessionID, false)
}

// setByOther is ResetByOther; initial (SetInitialByOther) writes only while
// the account still waits for its setup, checked in the transaction that
// sets the password, which also revokes its setup links (store.Tx.TakeSetup).
func (s *Service) setByOther(ctx context.Context, u *store.User, newPassword, keepSessionID string, initial bool) error {
	if err := auth.ValidatePassword(newPassword, u.Email, u.AccountNumber, u.DisplayName); err != nil {
		return err
	}
	defer s.ForgetUser(u.ID)
	if s.isExempt(ctx, u) {
		h, err := auth.HashPasswordContext(ctx, newPassword)
		if err != nil {
			return err
		}
		also := func(tx *store.Tx) error {
			// Every app password ends, as for a keyed account: one made
			// with the old password must not outlive it.
			if err := tx.DeleteAppPasswords(ctx, u.ID); err != nil {
				return err
			}
			if err := tx.RequirePasswordChange(ctx, u.ID); err != nil {
				return err
			}
			return markResetNotice(ctx, tx, u.ID, initial)
		}
		if initial {
			return s.st.SetExemptInitialPassword(ctx, u.ID, h, also)
		}
		return s.st.SetExemptPassword(ctx, u.ID, h, keepSessionID, also)
	}
	salt, kdf := crypt.NewSalt(), s.kdf
	master, err := s.deriveMaster(ctx, auth.NormalizePassword(newPassword), salt, kdf)
	if err != nil {
		return err
	}
	defer clear(master)
	kek := crypt.KEKv2(master, salt)
	pre := func(tx *store.Tx) error {
		if initial {
			if err := tx.TakeSetup(ctx, u.ID); err != nil {
				return err
			}
		}
		if err := tx.SetAuthV2(ctx, u.ID, salt, kdf.String(), crypt.Verifier(crypt.AuthKey(master, salt)), keepSessionID); err != nil {
			return err
		}
		if err := tx.DeleteAppPasswords(ctx, u.ID); err != nil {
			return err
		}
		// In the transaction that sets the password: no moment in which it
		// opens anything but the password change.
		if err := tx.RequirePasswordChange(ctx, u.ID); err != nil {
			return err
		}
		return tx.ClearUserSessionUnlocks(ctx, u.ID, "")
	}
	has, err := s.st.HasKey(ctx, u.ID)
	if err != nil {
		return err
	}
	if !has {
		return s.st.Write(ctx, func(tx *store.Tx) error {
			if err := pre(tx); err != nil {
				return err
			}
			if err := markResetNotice(ctx, tx, u.ID, initial); err != nil {
				return err
			}
			return markResetByOther(ctx, tx, u.ID)
		})
	}
	if _, err = s.create(ctx, u, "", createOpts{force: true, byOther: true, pre: pre,
		pwKEK: kek, pwSalt: salt, pwKDF: crypt.SlotKDFv2}); err != nil {
		return err
	}
	// The user is told at the next sign-in, until they answer (notice.go).
	// Marked after the key is made: its recovery slot (whose key nobody
	// ever saw) is older than the mark, so the notice does not list it.
	return s.st.Write(ctx, func(tx *store.Tx) error { return markResetNotice(ctx, tx, u.ID, initial) })
}

// SetInitialByOther gives a new account its first password, set by an
// administrator, a domain owner or the CLI instead of the setup link
// (docs/E2EE.md, "Account creation"). The account must still wait for its
// setup (store.User.SetupPending; store.ErrSetupDone otherwise). It is
// ResetByOther's logic: whoever set the password knows it, so the account
// is on sign-in v2 with that password, marked by_other, and in "password
// change required"; its first key (made at the first web sign-in) is a
// by_other generation, and the user's own password change makes the next.
// An exempt account (DMARC reports) gets a v1 hash, as with ResetByOther.
// Whether the account still waits is checked again in the transaction that
// writes the password, which also revokes its setup links: a password the
// user set through the link a moment earlier is never overwritten.
func (s *Service) SetInitialByOther(ctx context.Context, u *store.User, password string) error {
	fresh, err := s.st.UserByID(ctx, u.ID) // as stored now, not as the caller read it
	if err != nil {
		return err
	}
	if !fresh.SetupPending() {
		return store.ErrSetupDone
	}
	return s.setByOther(ctx, fresh, password, "", true)
}

// SupportAddressesSetting is internal/support's list of support addresses
// (JSON array). Mail to them becomes tickets the team reads, so an account
// with such an address is never keyed. SupportDefaultAddresses apply while
// the setting is unset.
const SupportAddressesSetting = "support.addresses"

// SupportDefaultAddresses are the support addresses while the setting is unset
// (internal/support uses those whose domain exists here). The first one is
// the reply address of system notices; support@uplance.email (the web app's
// domain since the move) works once that domain and address exist here.
var SupportDefaultAddresses = []string{"support@uplance.cloud", "support@casacloner.com", "support@uplance.email"}

// ExemptDMARC is the exemption of accounts that are never keyed: those
// listed in the setting dmarcreports.mailboxes (machine reports the server
// parses) and the support addresses (support.addresses, or the defaults).
// For SetExempt where the app does not run (the CLI); the app uses the same.
func ExemptDMARC(st *store.Store) func(ctx context.Context, u *store.User) bool {
	return func(ctx context.Context, u *store.User) bool {
		for _, addr := range exemptAddresses(ctx, st) {
			if strings.EqualFold(addr, u.Email) {
				return true
			}
			if ru, err := st.UserByEmail(ctx, addr); err == nil && ru.ID == u.ID {
				return true
			}
		}
		return false
	}
}

// ExemptUserIDs lists the accounts of ExemptDMARC (those that exist): they
// stay on sign-in v1 by design, so the count of accounts still to switch
// (store.SignInV1Where) leaves them out.
func ExemptUserIDs(ctx context.Context, st *store.Store) []int64 {
	var out []int64
	for _, addr := range exemptAddresses(ctx, st) {
		if u, err := st.UserByEmail(ctx, addr); err == nil && !slices.Contains(out, u.ID) {
			out = append(out, u.ID)
		}
	}
	return out
}

// exemptAddresses lists the addresses whose accounts are never keyed.
func exemptAddresses(ctx context.Context, st *store.Store) []string {
	var out []string
	if v, ok, err := st.GetSetting(ctx, "dmarcreports.mailboxes"); err == nil && ok {
		var addrs []string
		if json.Unmarshal([]byte(v), &addrs) == nil {
			out = append(out, addrs...)
		}
	}
	support := SupportDefaultAddresses
	if v, ok, err := st.GetSetting(ctx, SupportAddressesSetting); err == nil && ok {
		var addrs []string
		if json.Unmarshal([]byte(v), &addrs) == nil {
			support = addrs
		}
	}
	return append(out, support...)
}
