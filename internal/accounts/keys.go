package accounts

// Zero-access storage, the account's side (docs/E2EE.md): the encryption
// status, unlocking a session, the recovery key, the public key and the
// "mail apps" switch. The key lifecycle itself is internal/keyring; this
// file checks the credentials (with the usual rate limits), audits without
// secrets and binds unlocks to the web session.

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"uplancemail/internal/auth"
	"uplancemail/internal/crypt"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/keyring"
	"uplancemail/internal/store"
)

func (h *handler) keyRoutes() {
	api := h.api
	api.User("GET /api/keys/status", h.keysStatus)
	api.User("POST /api/keys/unlock", h.keysUnlock)
	api.User("GET /api/keys/public", h.keysPublic)
	// User IDs for the paired address: the browser adds them (keyuids.go).
	api.User("GET /api/keys/user-ids", h.keysUserIDs)
	api.User("PUT /api/keys/public", h.keysPutPublic)
	api.User("POST /api/keys/recovery", h.keysNewRecovery)
	api.User("POST /api/keys/recovery/confirm", h.keysConfirmRecovery)
	api.User("PUT /api/keys/mail-apps", h.keysMailApps)
	// Sign-in v2 (docs/E2EE.md): the browser unlocks and uploads.
	api.User("GET /api/keys/slots", h.keysSlots)
	api.User("POST /api/keys/setup", h.keysSetup)
	api.User("PUT /api/keys/app-slots/{id}", h.keysAppSlots)
	api.User("GET /api/keys/client-unlock", h.clientUnlockGet)
	api.User("PUT /api/keys/client-unlock", h.clientUnlockPut)
	api.User("DELETE /api/keys/client-unlock", h.clientUnlockDelete)
	// After a reset by someone else: what was made since, and revoking it.
	api.User("GET /api/keys/reset-notice", h.resetNoticeGet)
	api.User("POST /api/keys/reset-notice", h.resetNoticeAnswer)
}

// ResetNoticeDTO is GET /api/keys/reset-notice: when someone else last set
// the password, and what was made or changed since (docs/E2EE.md).
// "notice" is null when there is nothing to tell. Next to it,
// "totpRemoved" asks the user to set up the authenticator app again: it
// was set up after a reset by someone else and removed with what was
// revoked (POST {"totpSeen": true} clears it).
type ResetNoticeDTO struct {
	At time.Time `json:"at"`
	// Initial: the password was the account's first, set at its creation
	// by an administrator or a domain owner, not a reset.
	Initial       bool           `json:"initial,omitempty"`
	AppPasswords  []AddedItemDTO `json:"appPasswords"`
	RecoveryKeys  []AddedItemDTO `json:"recoveryKeys"`
	Sessions      []AddedItemDTO `json:"sessions"`
	Passkeys      []AddedItemDTO `json:"passkeys"`
	RecoveryEmail []AddedItemDTO `json:"recoveryEmail"`
	Forwarding    []AddedItemDTO `json:"forwarding"`
	Filters       []AddedItemDTO `json:"filters"`
	TwoFactor     []AddedItemDTO `json:"twoFactor"`
}

// AddedItemDTO is one thing made since the reset. Current marks the
// session of the request, Pending an address not confirmed yet. Session
// ids are never sent.
type AddedItemDTO struct {
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"createdAt"`
	Current   bool      `json:"current,omitempty"`
	Pending   bool      `json:"pending,omitempty"`
}

func (h *handler) resetNoticeGet(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u, sess := httpapi.UserFrom(ctx), httpapi.SessionFrom(ctx)
	n, err := h.a.Keys.ResetNoticeOf(ctx, u.ID)
	if err != nil {
		return err
	}
	totp, err := h.a.Keys.TOTPRemoved(ctx, u.ID)
	if err != nil {
		return err
	}
	if n == nil {
		httpapi.JSON(w, http.StatusOK, map[string]any{"notice": nil, "totpRemoved": totp})
		return nil
	}
	items := func(in []store.AddedItem, sessions bool) []AddedItemDTO {
		out := []AddedItemDTO{}
		for _, it := range in {
			d := AddedItemDTO{Name: it.Name, CreatedAt: it.CreatedAt, Pending: it.Pending}
			if sessions {
				d.Current = sess != nil && it.ID == sess.ID
			} else if it.Name == "" {
				d.Name = it.ID
			}
			out = append(out, d)
		}
		return out
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"notice": ResetNoticeDTO{At: n.At, Initial: n.Initial,
		AppPasswords: items(n.Added.AppPasswords, false), RecoveryKeys: items(n.Added.RecoveryKeys, false),
		Sessions: items(n.Added.Sessions, true), Passkeys: items(n.Added.Passkeys, false),
		RecoveryEmail: items(n.Added.RecoveryEmail, false), Forwarding: items(n.Added.Forwarding, false),
		Filters: items(n.Added.Filters, false), TwoFactor: items(n.Added.TwoFactor, false)}, "totpRemoved": totp})
	return nil
}

// POST /api/keys/reset-notice {"revoke": bool}: closes the notice; with
// revoke, everything made or changed since the reset goes first (this
// session stays), and the user's next password change makes a new key. The
// answer is {"totpRemoved": bool}: the revoke removed an authenticator app
// set up since, the user is asked to set it up again.
// {"totpSeen": true} only clears that request.
func (h *handler) resetNoticeAnswer(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u, sess := httpapi.UserFrom(ctx), httpapi.SessionFrom(ctx)
	var in struct {
		Revoke   bool `json:"revoke"`
		TOTPSeen bool `json:"totpSeen"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if in.TOTPSeen {
		if err := h.a.Keys.TOTPRemovedSeen(ctx, u.ID); err != nil {
			return err
		}
		httpapi.NoContent(w)
		return nil
	}
	keep := ""
	if sess != nil {
		keep = sess.ID
	}
	ok, err := h.a.Keys.AnswerResetNotice(ctx, u.ID, in.Revoke, keep)
	if err != nil {
		return keyError(err)
	}
	if ok {
		h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "keys.reset_notice", Detail: map[string]any{"revoke": in.Revoke}})
	}
	totp, err := h.a.Keys.TOTPRemoved(ctx, u.ID)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"totpRemoved": totp})
	return nil
}

// KeysStatusDTO is GET /api/keys/status.
type KeysStatusDTO struct {
	keyring.Status
	// Unlocked: this session holds the keyring (sealed mail is readable).
	Unlocked bool `json:"unlocked"`
	// SealedPending counts the messages the background job has still to
	// seal; Total is all of the account's messages.
	SealedPending int64 `json:"sealedPending"`
	Total         int64 `json:"total"`
}

func (h *handler) keysStatusDTO(ctx context.Context, u *store.User) (*KeysStatusDTO, error) {
	st, err := h.a.Keys.StatusOf(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	out := &KeysStatusDTO{Status: *st}
	_, out.Unlocked = crypt.KeyringFrom(ctx, u.ID)
	if st.Enabled {
		if out.SealedPending, out.Total, err = h.st.SealProgress(ctx, u.ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (h *handler) keysStatus(w http.ResponseWriter, r *http.Request) error {
	dto, err := h.keysStatusDTO(r.Context(), httpapi.UserFrom(r.Context()))
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, dto)
	return nil
}

// POST /api/keys/unlock {"password"} or {"recoveryKey"}: unlocks the mailbox
// for this session (a session that signed in with a passkey, or one that is
// older than the account's key). The password may also be an earlier one
// that still opens older key generations after a reset. The answer is
// {"unlocked": true} and, when this made the account's first key,
// "recoveryKey" (shown once).
func (h *handler) keysUnlock(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u, sess := httpapi.UserFrom(ctx), httpapi.SessionFrom(ctx)
	var in struct {
		Password    string `json:"password"`
		RecoveryKey string `json:"recoveryKey"`
		AuthKey     []byte `json:"authKey"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if u.AuthVersion >= 2 {
		// Sign-in v2: the server never unlocks a web session.
		return httpapi.Conflict("client_unlock", "This account unlocks in the browser. Reload the page and try again.")
	}
	var un []crypt.Unlocked
	var recovery, method string
	switch {
	case strings.TrimSpace(in.RecoveryKey) != "":
		method = "recovery_key"
		// Same per-user bucket as wrong passwords: a guess is a guess.
		undo, ok := h.a.Auth.Take("accounts:password:"+itoa(u.ID), limitPassword)
		if !ok {
			return &auth.RateLimitedError{RetryAfter: limitPassword.Window}
		}
		got, err := h.a.Keys.UnlockRecovery(ctx, u.ID, in.RecoveryKey)
		if err != nil && !errors.Is(err, keyring.ErrNoSlot) {
			undo()
			return err
		}
		if len(got) == 0 {
			h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "keys.unlock_failed", Detail: map[string]any{"method": method}})
			return httpapi.Invalid(map[string]string{"recoveryKey": "This recovery key does not open your mailbox."})
		}
		undo()
		un = got
	case in.Password != "":
		method = "password"
		undo, ok := h.a.Auth.Take("accounts:password:"+itoa(u.ID), limitPassword)
		if !ok {
			return &auth.RateLimitedError{RetryAfter: limitPassword.Window}
		}
		current, _, err := auth.VerifyPasswordContext(ctx, u.PasswordHash, in.Password)
		if err != nil {
			undo()
			return err
		}
		if current && auth.NeedsSwitch(u, auth.Credentials{Password: in.Password, AuthKey: in.AuthKey}) {
			// A browser that can unlock itself: switch the account to
			// sign-in v2 and answer the key material (docs/E2EE.md).
			if ok, err := h.a.Keys.SwitchV2(ctx, u, in.Password, in.AuthKey); err != nil {
				h.log.Warn("switch to sign-in v2 failed", "user", u.ID, "err", err)
			} else if ok {
				undo()
				return h.answerMaterial(w, r, u.ID)
			}
		}
		if current {
			// The account password: unlock, and make the account's key if it
			// has none yet (or its key was retired by an admin reset).
			res, err := h.a.Keys.Login(ctx, u, in.Password)
			if err != nil && !errors.Is(err, keyring.ErrNoSlot) {
				undo()
				return err
			}
			if res != nil {
				un, recovery = res.Unlocked, res.RecoveryKey
			}
		} else {
			// An earlier password still opens the generations sealed under it.
			un, err = h.a.Keys.UnlockPassword(ctx, u.ID, in.Password)
			if err != nil && !errors.Is(err, keyring.ErrNoSlot) {
				undo()
				return err
			}
		}
		if len(un) == 0 && recovery == "" {
			if current {
				undo()
				return httpapi.Conflict("no_key", "Your password is right, but it does not open the mailbox. Use your recovery key.")
			}
			h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "keys.unlock_failed", Detail: map[string]any{"method": method}})
			return httpapi.Invalid(map[string]string{"password": "This password does not open your mailbox."})
		}
		undo()
	default:
		return httpapi.Invalid(map[string]string{"password": "Enter your password."})
	}
	// Keep what the session had already unlocked (the current key next to an
	// older generation opened now).
	have, _ := h.a.Keys.SessionUnlocked(ctx, sess.ID, httpapi.SessionToken(ctx))
	un = mergeUnlocked(have, un)
	if err := h.a.Keys.BindSession(ctx, u.ID, sess.ID, httpapi.SessionToken(ctx), un); err != nil {
		return err
	}
	h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "keys.unlock", Detail: map[string]any{"method": method}})
	out := map[string]any{"unlocked": len(un) > 0}
	if recovery != "" {
		out["recoveryKey"] = recovery
	}
	httpapi.JSON(w, http.StatusOK, out)
	return nil
}

// mergeUnlocked joins two unlock lists, one entry per generation.
func mergeUnlocked(a, b []crypt.Unlocked) []crypt.Unlocked {
	seen := map[int]bool{}
	var out []crypt.Unlocked
	for _, l := range [][]crypt.Unlocked{b, a} {
		for _, u := range l {
			if !seen[u.Generation] {
				seen[u.Generation] = true
				out = append(out, u)
			}
		}
	}
	return out
}

// sessionAndPassword returns what the password opens together with what
// the current session holds: the generations a re-wrap applies to.
func (h *handler) sessionAndPassword(r *http.Request, u *store.User, password string) ([]crypt.Unlocked, error) {
	ctx := r.Context()
	un, err := h.a.Keys.UnlockPassword(ctx, u.ID, password)
	if err != nil && !errors.Is(err, keyring.ErrNoSlot) {
		return nil, err
	}
	if sess := httpapi.SessionFrom(ctx); sess != nil {
		have, _ := h.a.Keys.SessionUnlocked(ctx, sess.ID, httpapi.SessionToken(ctx))
		un = mergeUnlocked(have, un)
	}
	return un, nil
}

// addAppSlot lets a new app password open the mailbox: every generation the
// account password (checked by the caller) or the session opens gets a slot.
func (h *handler) addAppSlot(r *http.Request, u *store.User, appPasswordID int64, plain, password string) error {
	un, err := h.sessionAndPassword(r, u, password)
	if err != nil {
		return err
	}
	return h.a.Keys.AddAppSlot(r.Context(), u.ID, appPasswordID, plain, un)
}

// GET /api/keys/public: the active public key as a download.
func (h *handler) keysPublic(w http.ResponseWriter, r *http.Request) error {
	u := httpapi.UserFrom(r.Context())
	armored, err := h.a.Keys.PublicKey(r.Context(), u.ID)
	if err != nil {
		return err
	}
	if armored == "" {
		return httpapi.ErrNotFound
	}
	name := strings.NewReplacer(`"`, "", "\\", "", "\r", "", "\n", "", "/", "_").Replace(u.Email) + ".asc"
	w.Header().Set("Content-Type", "application/pgp-keys")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	_, err = w.Write([]byte(armored))
	return err
}

// POST /api/keys/recovery {"password"}: a new recovery key (the old one
// stops working), answered once as {"recoveryKey"}.
func (h *handler) keysNewRecovery(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	var in struct {
		Password string `json:"password"`
		AuthKey  []byte `json:"authKey"`
		// Slots: sign-in v2, the browser made the key and wrapped every
		// generation it holds ({generation, salt, wrapped}).
		Slots []keyring.SlotInput `json:"slots"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := h.checkPassword(ctx, u, in.Password, in.AuthKey, "password"); err != nil {
		return err
	}
	if u.AuthVersion >= 2 {
		if err := h.a.Keys.PutRecoverySlots(ctx, u.ID, in.Slots); errors.Is(err, keyring.ErrNoSlot) {
			return httpapi.Conflict("no_key", "Your mailbox has no key that this password opens.")
		} else if err != nil {
			return keyError(err)
		}
		h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "keys.recovery.new"})
		httpapi.NoContent(w)
		return nil
	}
	un, err := h.sessionAndPassword(r, u, in.Password)
	if err != nil {
		return err
	}
	key, err := h.a.Keys.NewRecoveryKey(ctx, u.ID, un)
	if errors.Is(err, keyring.ErrNoSlot) {
		return httpapi.Conflict("no_key", "Your mailbox has no key that this password opens.")
	} else if err != nil {
		return err
	}
	h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "keys.recovery.new"})
	httpapi.JSON(w, http.StatusOK, map[string]string{"recoveryKey": key})
	return nil
}

// POST /api/keys/recovery/confirm: the user saved the recovery key.
func (h *handler) keysConfirmRecovery(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	if err := h.a.Keys.ConfirmRecovery(ctx, u.ID); err != nil {
		return err
	}
	h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "keys.recovery.confirm"})
	httpapi.NoContent(w)
	return nil
}

// PUT /api/keys/mail-apps {"enabled", "password"}: turns protocol logins
// (IMAP, SMTP, CardDAV, CalDAV) on or off. Off deletes every app password.
// Answers the new status.
func (h *handler) keysMailApps(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	var in struct {
		Enabled  *bool  `json:"enabled"`
		Password string `json:"password"`
		AuthKey  []byte `json:"authKey"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if in.Enabled == nil {
		return httpapi.Invalid(map[string]string{"enabled": "Say whether mail apps are on."})
	}
	if err := h.checkPassword(ctx, u, in.Password, in.AuthKey, "password"); err != nil {
		return err
	}
	// Off also ends the mail apps connected right now (auth epoch, in the
	// same transaction).
	if err := h.st.SetMailApps(ctx, u.ID, *in.Enabled); err != nil {
		return err
	}
	h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "keys.mail_apps", Detail: map[string]any{"enabled": *in.Enabled}})
	dto, err := h.keysStatusDTO(ctx, u)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, dto)
	return nil
}

// ---------------------------------------------------------------- sign-in v2

// keyError maps what keyring says about a browser upload.
func keyError(err error) error {
	var inv *keyring.InvalidError
	switch {
	case errors.As(err, &inv):
		return httpapi.Invalid(map[string]string{inv.Field: inv.Msg})
	case errors.Is(err, keyring.ErrGenerationChanged):
		return httpapi.Conflict("generation_changed", "The account key changed meanwhile. Reload and try again.")
	case errors.Is(err, keyring.ErrNotV2):
		return httpapi.Conflict("not_v2", "Sign in again first.")
	case errors.Is(err, keyring.ErrNewKeyRequired):
		return httpapi.Conflict("new_key_required", "Your account key was made when someone else set your password. Reload the page and change the password again: your browser makes a new key.")
	case errors.Is(err, keyring.ErrPasswordChangeRequired):
		return httpapi.ErrPasswordChangeRequired
	case errors.Is(err, keyring.ErrAppSlotsClosed):
		return httpapi.Conflict("app_slots_closed", "This app password already has its key. Create a new app password instead.")
	}
	return err
}

// answerMaterial answers {"unlocked": false, "keys"}: the browser unlocks.
func (h *handler) answerMaterial(w http.ResponseWriter, r *http.Request, userID int64) error {
	ctx := r.Context()
	u, err := h.st.UserByID(ctx, userID)
	if err != nil {
		return err
	}
	m, err := h.a.Keys.MaterialOf(ctx, u)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, map[string]any{"unlocked": false, "keys": m})
	return nil
}

// GET /api/keys/slots: the key material (keyring.Material): salt and KDF of
// the master key, the password slots and the sealed private keys.
func (h *handler) keysSlots(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m, err := h.a.Keys.MaterialOf(ctx, httpapi.UserFrom(ctx))
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, m)
	return nil
}

// POST /api/keys/setup {authKey, generation, fingerprint, publicKey,
// sealedPrivate, slots}: a key generation the browser made (sign-up v2, or a
// v2 account without an active key). Answers {"keys"}.
func (h *handler) keysSetup(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	var in struct {
		keyring.SetupInput
		AuthKey []byte `json:"authKey"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	// A stolen session alone must not put a key of its own on the account.
	if err := h.checkPassword(ctx, u, "", in.AuthKey, "password"); err != nil {
		return err
	}
	if err := h.a.Keys.Setup(ctx, u, in.SetupInput); err != nil {
		return keyError(err)
	}
	h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "keys.setup", Detail: map[string]any{"generation": in.Generation}})
	return h.answerMaterial(w, r, u.ID)
}

// PUT /api/keys/app-slots/{id} {slots: [{generation, salt, wrapped}]}: the
// slots of a new app password, wrapped in the browser.
func (h *handler) keysAppSlots(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	id, err := httpapi.PathInt64(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Slots []keyring.SlotInput `json:"slots"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := h.a.Keys.PutAppSlots(ctx, u.ID, id, in.Slots); err != nil {
		return keyError(err)
	}
	httpapi.NoContent(w)
	return nil
}

// GET/PUT/DELETE /api/keys/client-unlock {box}: the browser's reload box
// (sessions.client_box), its keys under a key only the tab holds. It goes
// with the session.
func (h *handler) clientUnlockGet(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	box, err := h.st.SessionClientBox(ctx, httpapi.SessionFrom(ctx).ID)
	if err != nil {
		return err
	}
	if len(box) == 0 {
		return httpapi.ErrNotFound
	}
	httpapi.JSON(w, http.StatusOK, map[string][]byte{"box": box})
	return nil
}

func (h *handler) clientUnlockPut(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in struct {
		Box []byte `json:"box"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if len(in.Box) < 1+12+16 || len(in.Box) > store.MaxClientBox {
		return httpapi.Invalid(map[string]string{"box": "The box has the wrong size."})
	}
	if err := h.st.SetSessionClientBox(ctx, httpapi.SessionFrom(ctx).ID, in.Box); err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}

func (h *handler) clientUnlockDelete(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	if err := h.st.SetSessionClientBox(ctx, httpapi.SessionFrom(ctx).ID, nil); err != nil {
		return err
	}
	httpapi.NoContent(w)
	return nil
}
