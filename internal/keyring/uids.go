package keyring

import (
	"context"
	"slices"
	"strings"

	"uplancemail/internal/crypt"
	"uplancemail/internal/store"
)

// AddUserIDs stores the user IDs the browser added to the active key
// (PUT /api/keys/public; docs/E2EE.md, "User IDs for the paired address").
// upload is the browser's binary public key; fingerprint is the active key
// it was made from. crypt.MergeUserIDs checks it against the stored key
// (same primary key and subkeys, new user IDs only for addresses allowed
// says yes to, each with a valid self-certification, no secret packets, no
// revocations); the merge runs inside the write transaction, so two
// uploads at once cannot lose each other's user IDs. Nothing to add is not
// an error: the result's Added is empty and nothing is written.
// store.ErrNotFound without an active key, store.ErrKeyChanged when the
// active key is not fingerprint, a *crypt.UIDError when refused.
func (s *Service) AddUserIDs(ctx context.Context, userID int64, fingerprint string, upload []byte, allowed func(email string) bool) (*crypt.UIDMerge, error) {
	var res *crypt.UIDMerge
	_, err := s.st.UpdateActivePublicKey(ctx, userID, fingerprint, func(stored []byte) ([]byte, error) {
		m, err := crypt.MergeUserIDs(stored, upload, allowed, s.now())
		if err != nil {
			return nil, err
		}
		res = m
		if len(m.Added) == 0 {
			return nil, nil
		}
		return m.Key, nil
	})
	if err != nil {
		return nil, err
	}
	if len(res.Added) > 0 {
		s.log.Info("account key: user IDs added", "user", userID, "added", len(res.Added), "stripped", res.Stripped)
	}
	return res, nil
}

// KeyUserIDs returns the active key's fingerprint, its binary public key
// and the addresses of its user IDs. store.ErrNotFound without one.
func (s *Service) KeyUserIDs(ctx context.Context, userID int64) (fingerprint string, public []byte, emails []string, err error) {
	pk, err := s.st.ActivePublicKey(ctx, userID)
	if err != nil {
		return "", nil, nil, err
	}
	emails, err = crypt.KeyUIDEmails(pk.Binary())
	if err != nil {
		return "", nil, nil, err
	}
	return pk.Fingerprint, pk.Binary(), emails, nil
}

// PairedAddress returns the paired partner of u's sign-up address
// (internal/paired) when it is an enabled mailbox address of u on a verified
// domain, lower case; "" otherwise. It is the only address besides the
// sign-up address that the account key may carry as a user ID.
func (s *Service) PairedAddress(ctx context.Context, u *store.User) (string, error) {
	signup := strings.ToLower(strings.TrimSpace(u.Email))
	partner := strings.ToLower(s.st.PartnerAddressOf(signup))
	if partner == "" || partner == signup {
		return "", nil
	}
	boxes, err := s.st.MailboxAddresses(ctx, u.ID)
	if err != nil || !slices.Contains(boxes, partner) {
		return "", err
	}
	return partner, nil
}
