package accounts

// User IDs for the paired address (docs/E2EE.md): the browser adds a user ID
// for the paired partner of the sign-up address to the account key and
// uploads the public key.
//
//	GET /api/keys/user-ids   {hasKey, fingerprint, publicKey, userIds, addresses, max}
//	PUT /api/keys/public     {fingerprint, publicKey} -> the same as GET
//
// addresses are the addresses a user ID may carry: the sign-up address and
// its paired partner (internal/paired), when that partner is a mailbox
// address of this account. Nothing else: other mailbox addresses and
// identities (also on the user's own domains) are never linked to the key,
// since that would publish one fingerprint for addresses the user may keep
// apart; the paired domains make name@uplance.cloud and name@uplance.email
// plainly one account anyway. Hide-my-email aliases are excluded on top
// (defence in depth): an alias must stay unlinkable.

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"uplancemail/internal/aliases"
	"uplancemail/internal/auth"
	"uplancemail/internal/crypt"
	"uplancemail/internal/httpapi"
	"uplancemail/internal/store"
)

// limitKeyUIDs bounds the uploads per account (the browser sends one per
// unlock at most, and only when an address is missing from the key).
var limitKeyUIDs = auth.Limit{Max: 20, Window: time.Hour}

// KeyUserIDsDTO is GET /api/keys/user-ids and the answer of PUT /api/keys/public.
type KeyUserIDsDTO struct {
	HasKey      bool     `json:"hasKey"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	PublicKey   []byte   `json:"publicKey,omitempty"` // binary, base64 in JSON
	UserIDs     []string `json:"userIds"`             // addresses the key's user IDs carry
	Addresses   []string `json:"addresses"`           // the account's addresses a user ID may carry
	Max         int      `json:"max"`                 // user IDs a key may have at most
}

// keyAddresses lists the addresses the account's key may carry as user
// IDs (see the file comment), lower case: the sign-up address, then its
// paired partner if that is an enabled mailbox address of this account on a
// verified domain and not a hide-my-email alias.
func (h *handler) keyAddresses(ctx context.Context, u *store.User) ([]string, error) {
	signup := strings.ToLower(strings.TrimSpace(u.Email))
	out := []string{signup}
	partner, err := h.a.Keys.PairedAddress(ctx, u)
	if err != nil || partner == "" {
		return out, err
	}
	hidden, err := aliases.Emails(ctx, h.st, u.ID)
	if err != nil {
		return nil, err
	}
	if hidden[partner] {
		return out, nil
	}
	if isAlias, err := aliases.IsAlias(ctx, h.st, partner); err != nil || isAlias {
		return out, err
	}
	return append(out, partner), nil
}

func (h *handler) keyUserIDsDTO(ctx context.Context, u *store.User) (*KeyUserIDsDTO, error) {
	out := &KeyUserIDsDTO{UserIDs: []string{}, Addresses: []string{}, Max: crypt.MaxAccountKeyUIDs}
	fp, pub, emails, err := h.a.Keys.KeyUserIDs(ctx, u.ID)
	if errors.Is(err, store.ErrNotFound) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	out.HasKey, out.Fingerprint, out.PublicKey, out.UserIDs = true, fp, pub, emails
	if out.Addresses, err = h.keyAddresses(ctx, u); err != nil {
		return nil, err
	}
	return out, nil
}

// GET /api/keys/user-ids
func (h *handler) keysUserIDs(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	dto, err := h.keyUserIDsDTO(ctx, httpapi.UserFrom(ctx))
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.JSON(w, http.StatusOK, dto)
	return nil
}

// PUT /api/keys/public {fingerprint, publicKey}: the active key with user
// IDs added in the browser (keyring.AddUserIDs; crypt.MergeUserIDs lists
// what is refused). No password: the upload can only add user IDs that the
// account's own primary key certified, for the paired address of the account, so
// a stolen session without the key cannot use it. Rate-limited per account.
func (h *handler) keysPutPublic(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := httpapi.UserFrom(ctx)
	var in struct {
		Fingerprint string `json:"fingerprint"`
		PublicKey   []byte `json:"publicKey"`
	}
	if err := httpapi.Decode(w, r, &in); err != nil {
		return err
	}
	if err := h.limit(ctx, "accounts:keyuids:"+itoa(u.ID), limitKeyUIDs, true); err != nil {
		return err
	}
	if len(in.PublicKey) == 0 || len(in.PublicKey) > crypt.MaxAccountKeyBytes {
		return httpapi.Invalid(map[string]string{"publicKey": "The key is missing or larger than 16 KiB."})
	}
	addrs, err := h.keyAddresses(ctx, u)
	if err != nil {
		return err
	}
	own := make(map[string]bool, len(addrs))
	for _, a := range addrs {
		own[a] = true
	}
	res, err := h.a.Keys.AddUserIDs(ctx, u.ID, in.Fingerprint, in.PublicKey, func(email string) bool { return own[email] })
	var ue *crypt.UIDError
	switch {
	case errors.As(err, &ue):
		return httpapi.Invalid(map[string]string{"publicKey": strings.TrimPrefix(ue.Error(), "crypt: ")})
	case errors.Is(err, store.ErrKeyChanged):
		return httpapi.Conflict("generation_changed", "The account key changed meanwhile. Reload and try again.")
	case errors.Is(err, store.ErrNotFound):
		return httpapi.ErrNotFound
	case err != nil:
		return err
	}
	if len(res.Added) > 0 {
		// The count only: the addresses are the account's own and known
		// already, but the audit log does not need them.
		h.audit(ctx, store.AuditEntry{UserID: u.ID, Action: "keys.user_ids",
			Detail: map[string]any{"added": len(res.Added), "stripped": res.Stripped}})
	}
	dto, err := h.keyUserIDsDTO(ctx, u)
	if err != nil {
		return err
	}
	httpapi.JSON(w, http.StatusOK, dto)
	return nil
}
