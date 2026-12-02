package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// Paired platform domains (internal/paired, UPLANCEMAIL_DOMAINS_PAIRED). The
// rule "a name taken on one domain of a pair is taken on both" is enforced
// here, inside the write transaction of every path that creates or retargets
// an address, so no caller can skip it and no two requests can race past it:
//
//   - CreateUser refuses a name whose partner address exists and gives the
//     new account the partner address too (a second mailbox address and an
//     identity), when the partner domain is verified;
//   - CreateAddress refuses an alias whose partner name delivers to another
//     account (or to no account), and any catch-all on a paired domain;
//   - SetAddressDestination refuses to point an alias elsewhere than its
//     partner name.
//
// A pair applies only while both domains exist here as platform domains.

// SetDomainPairs installs the pairs: each domain mapped to its partner (both
// directions). nil or empty = no pairs.
func (s *Store) SetDomainPairs(partner map[string]string) {
	m := make(map[string]string, len(partner))
	for a, b := range partner {
		m[strings.ToLower(a)] = strings.ToLower(b)
	}
	s.pairs.Store(&m)
}

// DomainPartner returns the configured partner of domain, "" if none.
func (s *Store) DomainPartner(domain string) string {
	m := s.pairs.Load()
	if m == nil {
		return ""
	}
	return (*m)[strings.ToLower(domain)]
}

// ErrPairedTaken is returned (wrapping ErrExists) when the partner name of a
// paired domain belongs to someone else.
var ErrPairedTaken = fmt.Errorf("%w: the name is taken on the paired domain", ErrExists)

// partnerOf resolves the partner domain of the platform domain name: its
// id and whether it is verified. ok is false when the domain is not paired,
// or either side is missing or not a platform domain.
func partnerOf(ctx context.Context, tx *Tx, domain string) (partnerID int64, partner string, verified, ok bool, err error) {
	partner = tx.s.DomainPartner(domain)
	if partner == "" {
		return 0, "", false, false, nil
	}
	var kind string
	err = tx.QueryRowContext(ctx, `SELECT kind FROM domains WHERE name = ?`, domain).Scan(&kind)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && kind != DomainPlatform) {
		return 0, "", false, false, nil
	} else if err != nil {
		return 0, "", false, false, err
	}
	var verifiedAt int64
	err = tx.QueryRowContext(ctx, `SELECT id, kind, verified_at FROM domains WHERE name = ?`, partner).Scan(&partnerID, &kind, &verifiedAt)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && kind != DomainPlatform) {
		return 0, "", false, false, nil
	} else if err != nil {
		return 0, "", false, false, err
	}
	return partnerID, partner, verifiedAt > 0, true, nil
}

// checkPartner refuses local@domain for userID (0 = a new account, or an
// address that delivers to no account) when local@partner exists and does
// not deliver to that same account.
func checkPartner(ctx context.Context, tx *Tx, local, domain string, userID int64) error {
	partnerID, _, _, ok, err := partnerOf(ctx, tx, domain)
	if err != nil || !ok {
		return err
	}
	var uid int64
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(user_id, 0) FROM addresses WHERE domain_id = ? AND local_part = ?`,
		partnerID, local).Scan(&uid)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	if userID == 0 || uid != userID {
		return ErrPairedTaken
	}
	return nil
}

// addPartnerMailbox gives userID the partner address of its new mailbox
// address local@domain, with an identity (not the default one). Nothing
// happens when the domain is not paired or the partner is not verified.
// Returns the address added, "" if none.
func addPartnerMailbox(ctx context.Context, tx *Tx, userID int64, local, domain, displayName string) (string, error) {
	partnerID, partner, verified, ok, err := partnerOf(ctx, tx, domain)
	if err != nil || !ok || !verified {
		return "", err
	}
	email := local + "@" + partner
	now := tx.Now()
	if _, err := tx.ExecContext(ctx, `INSERT INTO addresses (domain_id, local_part, kind, user_id, created_at)
		VALUES (?, ?, 'mailbox', ?, ?)`, partnerID, local, userID, now); err != nil {
		if isUniqueViolation(err) {
			return "", ErrPairedTaken
		}
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO identities (user_id, email, display_name, is_default, created_at, updated_at)
		VALUES (?, ?, ?, 0, ?, ?) ON CONFLICT DO NOTHING`, userID, email, displayName, now, now); err != nil {
		return "", err
	}
	return email, nil
}

// PartnerAddressOf returns the partner address (local@partner) of a user's
// mailbox address on a paired domain, "" when there is none.
func (s *Store) PartnerAddressOf(email string) string {
	local, domain, err := SplitAddress(email)
	if err != nil {
		return ""
	}
	if p := s.DomainPartner(domain); p != "" {
		return local + "@" + p
	}
	return ""
}
