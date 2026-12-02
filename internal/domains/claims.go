package domains

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"uplancemail/internal/store"
)

// Parallel claims (see migrations/0002_claims.sql). The first user to add a
// name gets the core domains row; anyone else adding the same unverified name
// gets a domains_claims row with an own token. Claims are shown through the
// API as domains with id claimIDBase+claim id, so the web pages work
// unchanged. Whoever proves ownership first wins: a verified claim replaces
// the still unverified domains row, and all other claims for the name go.

// claimIDBase offsets claim ids from domain ids (stays below 2^53 for JS).
const claimIDBase int64 = 1 << 50

func isClaim(d *store.Domain) bool { return d.ID >= claimIDBase }

type claim struct {
	ID        int64
	Name      string
	UserID    int64
	Token     string
	CreatedAt time.Time
}

// domain is the claim as a pending user domain.
func (c *claim) domain() *store.Domain {
	return &store.Domain{ID: claimIDBase + c.ID, Name: c.Name, Kind: store.DomainUser, OwnerUserID: c.UserID,
		VerifyToken: c.Token, CreatedAt: c.CreatedAt}
}

const claimCols = `id, name, user_id, verify_token, created_at`

func scanClaim(row interface{ Scan(...any) error }) (*claim, error) {
	var c claim
	var created int64
	if err := row.Scan(&c.ID, &c.Name, &c.UserID, &c.Token, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	c.CreatedAt = time.UnixMilli(created).UTC()
	return &c, nil
}

func (s *service) queryClaims(ctx context.Context, where string, args ...any) ([]*claim, error) {
	rows, err := s.st.Reader().QueryContext(ctx, `SELECT `+claimCols+` FROM domains_claims WHERE `+where+` ORDER BY name, id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*claim
	for rows.Next() {
		c, err := scanClaim(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *service) claimByID(ctx context.Context, id int64) (*claim, error) {
	return scanClaim(s.st.Reader().QueryRowContext(ctx, `SELECT `+claimCols+` FROM domains_claims WHERE id = ?`, id))
}

func (s *service) claimOf(ctx context.Context, name string, userID int64) (*claim, error) {
	return scanClaim(s.st.Reader().QueryRowContext(ctx, `SELECT `+claimCols+` FROM domains_claims WHERE name = ? AND user_id = ?`,
		name, userID))
}

func (s *service) createClaim(ctx context.Context, name string, userID int64) (*claim, error) {
	var tok [16]byte
	if _, err := rand.Read(tok[:]); err != nil {
		return nil, err
	}
	var id int64
	err := s.st.Write(ctx, func(tx *store.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO domains_claims (name, user_id, verify_token, created_at) VALUES (?, ?, ?, ?)`,
			name, userID, store.VerifyTokenPrefix+hex.EncodeToString(tok[:]), tx.Now())
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return store.ErrExists
			}
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.claimByID(ctx, id)
}

func (s *service) deleteClaims(ctx context.Context, where string, args ...any) error {
	return s.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM domains_claims WHERE `+where, args...)
		return err
	})
}

// hasToken looks for token in the TXT records of name.
func (s *service) hasToken(ctx context.Context, name, token string) (bool, string) {
	txt, err := s.dns.LookupTXT(ctx, name)
	if err != nil {
		if errors.Is(err, ErrOffline) {
			return false, "DNS lookups are disabled on this server, so the domain cannot be verified."
		}
		return false, "The DNS lookup failed (" + err.Error() + "). Try again in a minute."
	}
	for _, t := range txt {
		if strings.TrimSpace(t) == token {
			return true, ""
		}
	}
	return false, "The TXT record was not found yet. DNS changes can take up to an hour to show up."
}

// verifyClaim looks for the claim's token; when found, the claimant wins the
// name: a still unverified domains row of someone else is replaced by a
// verified one owned by the claimant, and every other claim for the name is
// deleted. It returns the new domain when verified.
func (s *service) verifyClaim(ctx context.Context, c *claim, actorID int64, actor string) (*store.Domain, string, error) {
	if ok, problem := s.hasToken(ctx, c.Name, c.Token); !ok {
		return nil, problem, nil
	}
	s.verifyMu.Lock()
	defer s.verifyMu.Unlock()
	if _, err := s.claimByID(ctx, c.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, "Someone else verified this domain first.", nil
		}
		return nil, "", err
	}
	old, err := s.st.DomainByName(ctx, c.Name)
	switch {
	case err == nil && (old.Verified() || old.Kind != store.DomainUser):
		if err := s.deleteClaims(ctx, `id = ?`, c.ID); err != nil {
			return nil, "", err
		}
		return nil, "Someone else verified this domain first.", nil
	case err == nil:
		// The other claim lost: it was never verified, so nothing hangs on it.
		if err := s.st.DeleteDomain(ctx, old.ID); err != nil {
			return nil, "", err
		}
		_ = s.st.Audit(ctx, store.AuditEntry{UserID: actorID, Actor: actor, Action: "domain.claim_lost", Target: old.Name,
			Detail: map[string]any{"previousOwner": old.OwnerUserID}})
	case !errors.Is(err, store.ErrNotFound):
		return nil, "", err
	}
	d, err := s.st.CreateDomain(ctx, store.CreateDomainParams{Name: c.Name, Kind: store.DomainUser, OwnerUserID: c.UserID, Verified: true})
	if err != nil {
		return nil, "", err
	}
	if err := s.ensureDKIM(ctx, d); err != nil {
		return nil, "", err
	}
	if err := s.deleteClaims(ctx, `name = ?`, c.Name); err != nil {
		return nil, "", err
	}
	_ = s.st.Audit(ctx, store.AuditEntry{UserID: actorID, Actor: actor, Action: "domain.verify", Target: d.Name,
		Detail: map[string]any{"claim": true}})
	d, err = s.st.DomainByID(ctx, d.ID)
	return d, "", err
}
