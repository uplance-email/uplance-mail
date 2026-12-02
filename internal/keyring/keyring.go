// Package keyring is the key lifecycle of zero-access storage
// (docs/E2EE.md): it creates an account's key, unlocks it with the account
// password, an app password or the recovery key, binds the unlock to a web
// session, and re-wraps it when secrets change.
//
// Callers (HTTP handlers, the IMAP/SMTP/DAV login paths) run the credential
// check first (internal/auth) and call this package only after it succeeded:
// nothing here rate-limits or audits.
package keyring

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"

	"uplancemail/internal/auth"
	"uplancemail/internal/crypt"
	"uplancemail/internal/store"
)

// ErrNoSlot: the account has keys, but none of them opens with this secret
// (e.g. an app password made before the account had a key, or the password
// of an older generation after a reset).
var ErrNoSlot = errors.New("keyring: this secret does not unlock the mailbox")

// Service is safe for concurrent use.
type Service struct {
	st     *store.Store
	log    *slog.Logger
	kdf    crypt.KDF
	exempt func(ctx context.Context, u *store.User) bool
	now    func() time.Time

	mu    sync.Mutex
	cache map[string]cacheEntry // web session id -> unlocked keyring
	held  map[string]heldLogin  // MFA challenge token -> unlock waiting for the second step
}

type heldLogin struct {
	p   *PendingLogin
	exp time.Time
}

type cacheEntry struct {
	kr  *crypt.Keyring
	exp time.Time
}

const (
	cacheTTL = 5 * time.Minute
	cacheMax = 2000
)

// New returns a Service.
func New(st *store.Store, log *slog.Logger) *Service {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Service{st: st, log: log, kdf: crypt.PasswordKDF, now: time.Now, cache: map[string]cacheEntry{},
		held: map[string]heldLogin{}}
}

// SetKDF changes the password KDF for new slots (tests use a cheap one).
func (s *Service) SetKDF(k crypt.KDF) { s.kdf = k }

// SetExempt names accounts that never get a key (the DMARC report
// mailboxes, whose mail the server must parse).
func (s *Service) SetExempt(fn func(ctx context.Context, u *store.User) bool) { s.exempt = fn }

func (s *Service) isExempt(ctx context.Context, u *store.User) bool {
	return s.exempt != nil && s.exempt(ctx, u)
}

// ---------------------------------------------------------------- unlock

// LoginResult is the outcome of a web login.
type LoginResult struct {
	Unlocked []crypt.Unlocked
	// RecoveryKey is set only when this login created a key generation (the
	// account's first, or the next one because the active key does not open
	// with this password): show it once, the server does not keep it.
	RecoveryKey string
}

// PendingLogin is a web sign-in whose password auth accepted, between the
// password step and the end of the sign-in (the second factor): the
// generations the password opened and whether a new generation is still to
// be made. It is kept in RAM only and holds the password, because nothing
// may be created or stored before the sign-in is complete.
type PendingLogin struct {
	user     *store.User
	password string
	un       []crypt.Unlocked
	active   int // the active generation when checked (0 = none)
	create   bool

	// RecoveryKey is one the caller made already (a password reset that
	// created a new generation), to show once the sign-in completes.
	RecoveryKey string

	// SwitchPassword and SwitchAuthKey are set when a sign-in with 2FA is to
	// move the account to sign-in v2 (SwitchV2) once the second factor
	// succeeded: held in RAM with the challenge only (HoldMFA), never on
	// disk, and dropped on use or expiry.
	SwitchPassword string
	SwitchAuthKey  []byte
}

// Login runs after a successful web password check that completed the
// sign-in. It unlocks every key generation the password opens and makes a
// new generation when the active one is not among them: the account's first
// key, a key retired by an admin, or an active key whose password slot no
// longer fits (a reset with an old recovery key, a password synced from
// another system). New mail is then always readable with the password.
func (s *Service) Login(ctx context.Context, u *store.User, password string) (*LoginResult, error) {
	p, err := s.BeginLogin(ctx, u, password)
	if err != nil {
		return nil, err
	}
	return s.FinishLogin(ctx, u, p)
}

// BeginLogin is the first half of Login: it only unlocks and decides
// (nothing is written). Call FinishLogin once the sign-in is complete.
func (s *Service) BeginLogin(ctx context.Context, u *store.User, password string) (*PendingLogin, error) {
	// The active generation is read before the slots are unlocked. Read
	// after, a generation a concurrent sign-in committed in between would be
	// active but not unlocked, and create (expecting it) would make another.
	// Read before, such a generation fails create's check (it expects the
	// older one) and FinishLogin unlocks again.
	exempt := s.isExempt(ctx, u)
	active := 0
	if !exempt {
		var err error
		if active, err = s.st.ActiveKeyGeneration(ctx, u.ID); err != nil {
			return nil, err
		}
	}
	un, err := s.UnlockPassword(ctx, u.ID, password)
	if err != nil && !errors.Is(err, ErrNoSlot) {
		return nil, err
	}
	p := &PendingLogin{user: u, password: password, un: un}
	if exempt {
		return p, nil
	}
	p.active = active
	p.create = !hasGeneration(un, active)
	return p, nil
}

// FinishLogin completes a login BeginLogin started, for user u (a pending
// login of another user gives nothing): it makes the new generation if one
// is needed. If a concurrent sign-in made one in the meantime, nothing is
// made and the password unlocks again.
func (s *Service) FinishLogin(ctx context.Context, u *store.User, p *PendingLogin) (*LoginResult, error) {
	if p == nil {
		return nil, nil
	}
	if p.user != nil && (u == nil || p.user.ID != u.ID) {
		return nil, nil // a pending login of another user gives nothing
	}
	res := &LoginResult{Unlocked: p.un, RecoveryKey: p.RecoveryKey}
	if p.user == nil || !p.create {
		return res, nil
	}
	made, err := s.create(ctx, p.user, p.password, createOpts{expect: p.active})
	if err != nil {
		// What the password did open (and a reset's recovery key) still
		// count: the caller binds them and reports the error.
		return res, err
	}
	if made == nil {
		un, err := s.UnlockPassword(ctx, p.user.ID, p.password)
		if err != nil && !errors.Is(err, ErrNoSlot) {
			return nil, err
		}
		res.Unlocked = un
		return res, nil
	}
	// The old unlocks stay, so older mail stays readable in this session.
	res.Unlocked = append(made.Unlocked, p.un...)
	res.RecoveryKey = made.RecoveryKey
	return res, nil
}

func hasGeneration(un []crypt.Unlocked, gen int) bool {
	if gen == 0 {
		return false
	}
	for _, u := range un {
		if u.Generation == gen {
			return true
		}
	}
	return false
}

// createOpts: expect is the active generation the caller saw (0 = none). A
// create without force makes nothing when the active generation changed in
// the meantime (a concurrent sign-in made one). byOther marks a generation
// made when someone else set the password (ResetByOther). pwKEK (with
// pwSalt and pwKDF) is a password KEK derived already (sign-in v2); pre
// runs first in the same write transaction.
type createOpts struct {
	expect  int
	force   bool
	byOther bool

	pwKEK, pwSalt []byte
	pwKDF         crypt.KDF
	pre           func(tx *store.Tx) error
}

var errRaced = errors.New("keyring: active key changed")

// create makes a new key generation with a password and a recovery slot.
// It returns nil, nil when it made nothing (see createOpts).
func (s *Service) create(ctx context.Context, u *store.User, password string, o createOpts) (*LoginResult, error) {
	ak := crypt.NewAK()
	recovery := crypt.NewRecoveryKey()
	normRecovery, _ := crypt.NormalizeRecoveryKey(recovery)
	pwSalt, recSalt := o.pwSalt, crypt.NewSalt()
	pwKEK, pwKDF := o.pwKEK, o.pwKDF
	if pwKEK == nil {
		pwSalt, pwKDF = crypt.NewSalt(), s.kdf
		var err error
		if pwKEK, err = s.deriveKEK(ctx, crypt.SlotPassword, auth.NormalizePassword(password), pwSalt, pwKDF); err != nil {
			return nil, err
		}
		defer clear(pwKEK) // ours; a KEK the caller passed stays the caller's
	}
	recKEK, err := s.deriveKEK(ctx, crypt.SlotRecovery, normRecovery, recSalt, crypt.SecretKDF)
	if err != nil {
		return nil, err
	}
	defer clear(recKEK)
	var gen int
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		if o.pre != nil {
			if err := o.pre(tx); err != nil {
				return err
			}
		}
		if !o.force {
			cur, err := tx.ActiveKeyGeneration(ctx, u.ID)
			if err != nil {
				return err
			}
			if cur != o.expect {
				return errRaced
			}
		}
		g, err := tx.MaxKeyGeneration(ctx, u.ID)
		if err != nil {
			return err
		}
		gen = g + 1
		// Key generation (a few ms) inside the transaction keeps the
		// generation number race-free; it is rare (once per account/reset).
		k, err := crypt.GenerateKey(u.ID, gen, "", u.Email, ak, s.now())
		if err != nil {
			return err
		}
		if err := tx.InsertUserKey(ctx, &store.UserKey{UserID: u.ID, Generation: gen, Fingerprint: k.Fingerprint,
			Public: k.Public, SealedPrivate: k.SealedPrivate, ByOther: o.byOther}); err != nil {
			return err
		}
		pw, err := crypt.WrapAK(pwKEK, ak, crypt.SlotAAD(u.ID, gen, crypt.SlotPassword, ""))
		if err != nil {
			return err
		}
		if err := tx.PutKeySlot(ctx, &store.KeySlot{UserID: u.ID, Generation: gen, Kind: crypt.SlotPassword,
			Salt: pwSalt, KDF: pwKDF.String(), Wrapped: pw}); err != nil {
			return err
		}
		rec, err := crypt.WrapAK(recKEK, ak, crypt.SlotAAD(u.ID, gen, crypt.SlotRecovery, ""))
		if err != nil {
			return err
		}
		if err := tx.PutKeySlot(ctx, &store.KeySlot{UserID: u.ID, Generation: gen, Kind: crypt.SlotRecovery,
			Salt: recSalt, KDF: crypt.SecretKDF.String(), Wrapped: rec}); err != nil {
			return err
		}
		return tx.SetRecoveryConfirmed(ctx, u.ID, time.Time{})
	})
	if errors.Is(err, errRaced) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("keyring: create key: %w", err)
	}
	s.log.Info("account key created", "user", u.ID, "generation", gen)
	return &LoginResult{Unlocked: []crypt.Unlocked{{Generation: gen, AK: ak}}, RecoveryKey: recovery}, nil
}

// deriveKEK derives a slot's KEK. The Argon2id derivation (64 MiB) takes a
// slot of auth's password-hash limiter, like a password check.
func (s *Service) deriveKEK(ctx context.Context, kind, secret string, salt []byte, kdf crypt.KDF) ([]byte, error) {
	if kdf.Alg == "argon2id" {
		release, err := auth.AcquireHashSlot(ctx)
		if err != nil {
			return nil, err
		}
		defer release()
	}
	return crypt.DeriveKEK(kind, secret, salt, kdf)
}

// UnlockPassword opens every generation whose password slot the password
// fits. ErrNoSlot if the account has password slots and none fits; nil, nil
// if it has none.
//
// The password is stretched in its NFC form (auth.NormalizePassword). When
// that opens nothing and the password as typed differs, the typed form is
// tried once (slots wrapped before passwords were normalised); the slots it
// opens are then wrapped again under the NFC form, so the next unlock needs
// one derivation only.
func (s *Service) UnlockPassword(ctx context.Context, userID int64, password string) ([]crypt.Unlocked, error) {
	forms := auth.PasswordForms(password)
	un, err := s.unlockSlots(ctx, userID, crypt.SlotPassword, "", forms[0])
	if len(forms) == 1 || !errors.Is(err, ErrNoSlot) {
		return un, err
	}
	un, err = s.unlockSlots(ctx, userID, crypt.SlotPassword, "", forms[1])
	if err == nil {
		if rerr := s.rewrapPassword(ctx, userID, un, forms[0]); rerr != nil {
			s.log.Warn("password slot not re-wrapped under the normalised password", "user", userID, "err", rerr)
		}
	}
	return un, err
}

// rewrapPassword wraps the password slots of un again under password, with
// a new salt: a migration with the same password, so unlike ChangePassword
// nothing else changes. A slot that changed in the meantime is kept.
func (s *Service) rewrapPassword(ctx context.Context, userID int64, un []crypt.Unlocked, password string) error {
	salt := crypt.NewSalt()
	kek, err := s.deriveKEK(ctx, crypt.SlotPassword, password, salt, s.kdf)
	if err != nil {
		return err
	}
	defer clear(kek)
	return s.st.Write(ctx, func(tx *store.Tx) error {
		for _, u := range un {
			if err := putSlot(tx, ctx, userID, u, crypt.SlotPassword, "", salt, kek, s.kdf); err != nil {
				return err
			}
		}
		return nil
	})
}

// UnlockRecovery opens with the recovery key.
func (s *Service) UnlockRecovery(ctx context.Context, userID int64, recoveryKey string) ([]crypt.Unlocked, error) {
	norm, err := crypt.NormalizeRecoveryKey(recoveryKey)
	if err != nil {
		return nil, ErrNoSlot
	}
	return s.unlockSlots(ctx, userID, crypt.SlotRecovery, "", norm)
}

func (s *Service) unlockSlots(ctx context.Context, userID int64, kind, ref, secret string) ([]crypt.Unlocked, error) {
	slots, err := s.st.KeySlots(ctx, userID, kind, ref)
	if err != nil {
		return nil, err
	}
	if len(slots) == 0 {
		return nil, nil
	}
	var out []crypt.Unlocked
	kekBySalt := map[string][]byte{}
	defer func() {
		for _, k := range kekBySalt {
			clear(k)
		}
	}()
	for _, sl := range slots {
		kdf, err := crypt.ParseKDF(sl.KDF)
		if err != nil {
			s.log.Warn("key slot unreadable", "user", userID, "slot", sl.ID, "err", err)
			continue
		}
		if kdf.Alg == crypt.SlotKDFv2.Alg {
			continue // sign-in v2: only the browser derives its KEK
		}
		cacheKey := string(sl.Salt) + "|" + sl.KDF
		kek, ok := kekBySalt[cacheKey]
		if !ok {
			if kek, err = s.deriveKEK(ctx, kind, secret, sl.Salt, kdf); err != nil {
				return nil, err
			}
			kekBySalt[cacheKey] = kek
		}
		ak, err := crypt.UnwrapAK(kek, sl.Wrapped, crypt.SlotAAD(userID, sl.Generation, sl.Kind, sl.Ref))
		if err != nil {
			continue
		}
		out = append(out, crypt.Unlocked{Generation: sl.Generation, AK: ak})
	}
	if len(out) == 0 {
		return nil, ErrNoSlot
	}
	return out, nil
}

// Protocol unlocks for an IMAP/SMTP/DAV connection after auth accepted the
// login. An app password opens its own slot; the account password opens the
// password slot. nil, nil when the account has no key (plaintext mailbox).
func (s *Service) Protocol(ctx context.Context, u *store.User, password string) (*crypt.Keyring, error) {
	has, err := s.st.HasKey(ctx, u.ID)
	if err != nil || !has {
		return nil, err
	}
	var un []crypt.Unlocked
	if ap, err := s.st.AppPasswordByHash(ctx, u.ID, auth.HashAppPassword(password)); err == nil {
		un, err = s.unlockSlots(ctx, u.ID, crypt.SlotApp, store.AppSlotRef(ap.ID), auth.NormalizeAppPassword(password))
		if err != nil && !errors.Is(err, ErrNoSlot) {
			return nil, err
		}
		if len(un) == 0 {
			return nil, ErrNoSlot
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	} else if un, err = s.UnlockPassword(ctx, u.ID, password); err != nil {
		return nil, err
	}
	return s.Keyring(ctx, u.ID, un)
}

// Keyring builds the RAM keyring from unlocked AKs.
func (s *Service) Keyring(ctx context.Context, userID int64, un []crypt.Unlocked) (*crypt.Keyring, error) {
	if len(un) == 0 {
		return nil, nil
	}
	keys, err := s.st.UserKeys(ctx, userID)
	if err != nil {
		return nil, err
	}
	byGen := map[int][]byte{}
	for _, u := range un {
		byGen[u.Generation] = u.AK
	}
	var ents []*openpgp.Entity
	for _, k := range keys {
		ak, ok := byGen[k.Generation]
		if !ok {
			continue
		}
		e, err := crypt.OpenPrivate(userID, k.Generation, k.Fingerprint, ak, k.SealedPrivate)
		if err != nil {
			s.log.Warn("account key did not open", "user", userID, "key", k.Fingerprint, "err", err)
			continue
		}
		ents = append(ents, e)
	}
	if len(ents) == 0 {
		return nil, ErrNoSlot
	}
	return crypt.NewKeyring(userID, ents...), nil
}

// ---------------------------------------------------------------- web sessions

// BindSession stores the unlock in the session row, sealed with a key only
// the session cookie can derive, and warms the cache.
func (s *Service) BindSession(ctx context.Context, userID int64, sessionID, cookieToken string, un []crypt.Unlocked) error {
	if len(un) == 0 {
		return nil
	}
	box, err := crypt.SealSession(crypt.SessionKey(cookieToken), sessionID, un)
	if err != nil {
		return err
	}
	if err := s.st.SetSessionUnlock(ctx, sessionID, box); err != nil {
		return err
	}
	s.Forget(sessionID)
	if kr, err := s.Keyring(ctx, userID, un); err == nil && kr != nil {
		s.put(sessionID, kr)
	}
	return nil
}

// Session returns the keyring of a web request's session: nil, nil when the
// session was never unlocked (the UI then asks for the password).
func (s *Service) Session(ctx context.Context, userID int64, sessionID, cookieToken string) (*crypt.Keyring, error) {
	if kr := s.get(sessionID, userID); kr != nil {
		return kr, nil
	}
	box, err := s.st.SessionUnlock(ctx, sessionID)
	if err != nil || len(box) == 0 {
		if errors.Is(err, store.ErrNotFound) {
			err = nil
		}
		return nil, err
	}
	un, err := crypt.OpenSession(crypt.SessionKey(cookieToken), sessionID, box)
	if err != nil {
		return nil, nil // stale or foreign box: treat as locked
	}
	kr, err := s.Keyring(ctx, userID, un)
	if err != nil || kr == nil {
		return nil, err
	}
	s.put(sessionID, kr)
	return kr, nil
}

// SessionUnlocked returns the session's unlocked AKs (for operations that
// re-wrap: app passwords, recovery key, password change).
func (s *Service) SessionUnlocked(ctx context.Context, sessionID, cookieToken string) ([]crypt.Unlocked, error) {
	box, err := s.st.SessionUnlock(ctx, sessionID)
	if err != nil || len(box) == 0 {
		return nil, nil
	}
	un, err := crypt.OpenSession(crypt.SessionKey(cookieToken), sessionID, box)
	if err != nil {
		return nil, nil
	}
	return un, nil
}

// Forget drops a session from the cache (logout, password change).
func (s *Service) Forget(sessionID string) {
	s.mu.Lock()
	delete(s.cache, sessionID)
	s.mu.Unlock()
}

// ForgetUser drops every cached session of a user.
func (s *Service) ForgetUser(userID int64) {
	s.mu.Lock()
	for k, e := range s.cache {
		if e.kr.UserID == userID {
			delete(s.cache, k)
		}
	}
	s.mu.Unlock()
}

// ForgetUserExcept drops every cached session of a user but keep (signing
// out the other browsers).
func (s *Service) ForgetUserExcept(userID int64, keep string) {
	s.mu.Lock()
	for k, e := range s.cache {
		if e.kr.UserID == userID && k != keep {
			delete(s.cache, k)
		}
	}
	s.mu.Unlock()
}

func (s *Service) get(sessionID string, userID int64) *crypt.Keyring {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.cache[sessionID]
	if !ok || s.now().After(e.exp) || e.kr.UserID != userID {
		delete(s.cache, sessionID)
		return nil
	}
	return e.kr
}

func (s *Service) put(sessionID string, kr *crypt.Keyring) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cache) >= cacheMax {
		now := s.now()
		for k, e := range s.cache {
			if now.After(e.exp) || len(s.cache) >= cacheMax {
				delete(s.cache, k)
			}
		}
	}
	s.cache[sessionID] = cacheEntry{kr: kr, exp: s.now().Add(cacheTTL)}
}

// ---------------------------------------------------------------- re-wrapping

func (s *Service) wrapSlot(tx *store.Tx, ctx context.Context, userID int64, u crypt.Unlocked, kind, ref, secret string, kdf crypt.KDF) error {
	if kdf.Alg == "argon2id" {
		// Never inside the write transaction: derive first (ChangePassword).
		return fmt.Errorf("keyring: %s slot derived inside a transaction", kind)
	}
	salt := crypt.NewSalt()
	kek, err := crypt.DeriveKEK(kind, secret, salt, kdf)
	if err != nil {
		return err
	}
	defer clear(kek)
	return putSlot(tx, ctx, userID, u, kind, ref, salt, kek, kdf)
}

func putSlot(tx *store.Tx, ctx context.Context, userID int64, u crypt.Unlocked, kind, ref string, salt, kek []byte, kdf crypt.KDF) error {
	w, err := crypt.WrapAK(kek, u.AK, crypt.SlotAAD(userID, u.Generation, kind, ref))
	if err != nil {
		return err
	}
	return tx.PutKeySlot(ctx, &store.KeySlot{UserID: userID, Generation: u.Generation, Kind: kind, Ref: ref,
		Salt: salt, KDF: kdf.String(), Wrapped: w})
}

// AddAppSlot lets a new app password unlock every unlocked generation.
func (s *Service) AddAppSlot(ctx context.Context, userID, appPasswordID int64, secret string, un []crypt.Unlocked) error {
	if len(un) == 0 {
		return nil
	}
	norm := auth.NormalizeAppPassword(secret)
	return s.st.Write(ctx, func(tx *store.Tx) error {
		for _, u := range un {
			if err := s.wrapSlot(tx, ctx, userID, u, crypt.SlotApp, store.AppSlotRef(appPasswordID), norm, crypt.SecretKDF); err != nil {
				return err
			}
		}
		return nil
	})
}

// ChangePassword re-wraps the password slots of the unlocked generations
// under the new password (the user's own change, or a self-service reset
// with the recovery key). Generations not unlocked keep their old slot.
//
// A generation made when someone else set the password (ResetByOther)
// loses what that person could have added with it: its recovery slot (the
// user is asked for a new recovery key), and what was made or changed
// since the reset (store.Tx.DropByOther).
func (s *Service) ChangePassword(ctx context.Context, userID int64, un []crypt.Unlocked, newPassword string) error {
	if len(un) == 0 {
		return nil
	}
	// One salt and KEK for every generation (the AAD binds each slot to its
	// generation), derived before the write transaction.
	salt := crypt.NewSalt()
	kek, err := s.deriveKEK(ctx, crypt.SlotPassword, auth.NormalizePassword(newPassword), salt, s.kdf)
	if err != nil {
		return err
	}
	defer clear(kek)
	var dropped []int
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		dropped = dropped[:0]
		at, err := resetAt(ctx, tx, userID)
		if err != nil {
			return err
		}
		for _, u := range un {
			if err := putSlot(tx, ctx, userID, u, crypt.SlotPassword, "", salt, kek, s.kdf); err != nil {
				return err
			}
			if ok, totp, err := tx.DropByOther(ctx, userID, u.Generation, at); err != nil {
				return err
			} else if ok {
				dropped = append(dropped, u.Generation)
				if err := markTOTPRemoved(ctx, tx, userID, totp); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err == nil {
		s.ForgetUser(userID)
		if len(dropped) > 0 {
			s.log.Info("password set by someone else replaced: recovery slot and later app passwords removed",
				"user", userID, "generations", dropped)
		}
	}
	return err
}

// NewRecoveryKey replaces the recovery slot of every unlocked generation
// and returns the new key (shown once).
func (s *Service) NewRecoveryKey(ctx context.Context, userID int64, un []crypt.Unlocked) (string, error) {
	if len(un) == 0 {
		return "", ErrNoSlot
	}
	key := crypt.NewRecoveryKey()
	norm, _ := crypt.NormalizeRecoveryKey(key)
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		for _, u := range un {
			if err := s.wrapSlot(tx, ctx, userID, u, crypt.SlotRecovery, "", norm, crypt.SecretKDF); err != nil {
				return err
			}
		}
		return tx.SetRecoveryConfirmed(ctx, userID, time.Time{})
	})
	if err != nil {
		return "", err
	}
	return key, nil
}

// ConfirmRecovery records that the user saved the recovery key.
func (s *Service) ConfirmRecovery(ctx context.Context, userID int64) error {
	return s.st.Write(ctx, func(tx *store.Tx) error { return tx.SetRecoveryConfirmed(ctx, userID, s.now()) })
}

// Reset runs after a self-service password reset (recovery email). With un
// (the user also gave the recovery key) the password slots of those
// generations are re-wrapped and nothing is lost. When the active
// generation is not among them (no recovery key, or the key of an older
// generation), a new generation is made: new mail is readable with the new
// password, older mail stays sealed to the old key until the old password or
// the recovery key reactivates it. Returns the new recovery key in that case.
func (s *Service) Reset(ctx context.Context, u *store.User, newPassword string, un []crypt.Unlocked) (recovery string, err error) {
	defer s.ForgetUser(u.ID)
	if err := s.st.Write(ctx, func(tx *store.Tx) error { return tx.ClearUserSessionUnlocks(ctx, u.ID, "") }); err != nil {
		return "", err
	}
	if len(un) > 0 {
		if err := s.ChangePassword(ctx, u.ID, un, newPassword); err != nil {
			return "", err
		}
	}
	active, err := s.st.ActiveKeyGeneration(ctx, u.ID)
	if err != nil || active == 0 || hasGeneration(un, active) || s.isExempt(ctx, u) {
		return "", err
	}
	res, err := s.create(ctx, u, newPassword, createOpts{force: true})
	if err != nil {
		return "", err
	}
	return res.RecoveryKey, nil
}

// Retire makes the user's active key inactive without a successor (an
// administrator set a new password and must not see the new recovery key).
// The user's next web login creates the next generation and shows the
// recovery key to them. Mail that arrives in between is stored unsealed
// until then, as for an account without a key.
func (s *Service) Retire(ctx context.Context, userID int64) error {
	defer s.ForgetUser(userID)
	return s.st.Write(ctx, func(tx *store.Tx) error {
		if err := tx.RetireUserKey(ctx, userID); err != nil {
			return err
		}
		return tx.ClearUserSessionUnlocks(ctx, userID, "")
	})
}

// ---------------------------------------------------------------- 2FA hold

// HoldMFA keeps a web sign-in that waits for its second factor in RAM
// (never on disk), for at most ttl, the challenge lifetime: what the
// password unlocked and, when a generation is still to be made, the
// password. Nothing is created before the second factor succeeded.
func (s *Service) HoldMFA(challengeToken string, p *PendingLogin, ttl time.Duration) {
	if challengeToken == "" || p == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.purgeHeld(now)
	if len(s.held) >= cacheMax {
		return // under a flood the second step ends with a locked session
	}
	s.held[challengeToken] = heldLogin{p: p, exp: now.Add(ttl)}
}

// TakeMFA returns and removes what HoldMFA kept (nil if nothing or expired).
// Pass it to FinishLogin once the second factor succeeded.
func (s *Service) TakeMFA(challengeToken string) *PendingLogin {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	h, ok := s.held[challengeToken]
	delete(s.held, challengeToken)
	s.purgeHeld(now)
	if !ok || now.After(h.exp) {
		return nil
	}
	return h.p
}

func (s *Service) purgeHeld(now time.Time) {
	for k, h := range s.held {
		if now.After(h.exp) {
			delete(s.held, k)
		}
	}
}

// Status is what the account's security page shows.
type Status struct {
	Enabled           bool      `json:"enabled"`
	Fingerprint       string    `json:"fingerprint,omitempty"`
	CreatedAt         time.Time `json:"createdAt,omitzero"`
	Generations       int       `json:"generations"`
	RecoveryConfirmed bool      `json:"recoveryConfirmed"`
	MailApps          bool      `json:"mailApps"`
}

// StatusOf reports the account's encryption state.
func (s *Service) StatusOf(ctx context.Context, userID int64) (*Status, error) {
	keys, err := s.st.UserKeys(ctx, userID)
	if err != nil {
		return nil, err
	}
	st := &Status{}
	gens := map[int]bool{}
	for _, k := range keys {
		gens[k.Generation] = true
		if k.Active {
			st.Enabled, st.Fingerprint, st.CreatedAt = true, k.Fingerprint, k.CreatedAt
		}
	}
	st.Generations = len(gens)
	at, err := s.st.RecoveryConfirmedAt(ctx, userID)
	if err != nil {
		return nil, err
	}
	st.RecoveryConfirmed = !at.IsZero()
	if st.MailApps, err = s.st.MailApps(ctx, userID); err != nil {
		return nil, err
	}
	return st, nil
}

// PublicKey returns the active public key, armored ("" if none).
func (s *Service) PublicKey(ctx context.Context, userID int64) (string, error) {
	pk, err := s.st.ActivePublicKey(ctx, userID)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return pk.Armored(), nil
}

// FormatFingerprint groups a fingerprint in blocks of four for display.
func FormatFingerprint(f string) string {
	var b strings.Builder
	for i := 0; i < len(f); i += 4 {
		if i > 0 {
			b.WriteByte(' ')
		}
		end := min(i+4, len(f))
		b.WriteString(f[i:end])
	}
	return b.String()
}
