package domains

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"uplancemail/internal/aliases"
	"uplancemail/internal/store"
)

// defaultMaxMailboxes applies to tiers without a domains_tier_limits row
// (UPLANCEMAIL_DOMAINS_MAX_MAILBOXES).
var defaultMaxMailboxes int64 = 10

// MaxMailboxes returns how many mailboxes users of a tier may create on
// their own domains (store.Unlimited = no limit). Used by the admin tiers
// editor too.
func MaxMailboxes(ctx context.Context, st *store.Store, tierID int64) (int64, error) {
	var n int64
	err := st.Reader().QueryRowContext(ctx, `SELECT max_mailboxes FROM domains_tier_limits WHERE tier_id = ?`, tierID).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return defaultMaxMailboxes, nil
	}
	return n, err
}

// AllMaxMailboxes returns the limit of every tier that has one set.
func AllMaxMailboxes(ctx context.Context, st *store.Store) (map[int64]int64, int64, error) {
	rows, err := st.Reader().QueryContext(ctx, `SELECT tier_id, max_mailboxes FROM domains_tier_limits`)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := map[int64]int64{}
	for rows.Next() {
		var id, n int64
		if err := rows.Scan(&id, &n); err != nil {
			return nil, 0, err
		}
		out[id] = n
	}
	return out, defaultMaxMailboxes, rows.Err()
}

// SetMaxMailboxes stores the mailbox limit of a tier.
func SetMaxMailboxes(ctx context.Context, st *store.Store, tierID, n int64) error {
	if n < store.Unlimited {
		return fmt.Errorf("%w: max mailboxes must be -1 (unlimited) or >= 0", store.ErrInvalid)
	}
	return st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO domains_tier_limits (tier_id, max_mailboxes) VALUES (?, ?)
			ON CONFLICT (tier_id) DO UPDATE SET max_mailboxes = excluded.max_mailboxes`, tierID, n)
		if err != nil && strings.Contains(err.Error(), "FOREIGN KEY") {
			return fmt.Errorf("%w: tier", store.ErrNotFound)
		}
		return err
	})
}

// Usage is what a user has on their own domains. It is counted transitively:
// the owner's domain mailboxes, any domains those own (created before they
// were restricted), the mailboxes on those, and so on all count for the owner.
type Usage struct {
	Domains   int64 // domains and pending parallel claims
	Mailboxes int64 // mailboxes of other users on the owner's domains
	Aliases   int64 // aliases and forward-only addresses (catch-alls not counted)
	// ExternalTargets are alias/catch-all forwards to addresses outside the
	// verified local domains.
	ExternalTargets int64
}

// treeCTE is the owner (?1) plus every account with a mailbox on a user
// domain owned by an account already in the tree.
const treeCTE = `WITH RECURSIVE tree(id) AS (
	SELECT ?1
	UNION
	SELECT a.user_id FROM addresses a JOIN domains d ON d.id = a.domain_id JOIN tree t ON d.owner_user_id = t.id
	 WHERE d.kind = 'user' AND a.kind = 'mailbox' AND a.user_id IS NOT NULL)
`

// externalForward is true for an address_forwards row f whose target is not
// on a verified local domain.
const externalForward = `NOT EXISTS (SELECT 1 FROM domains l WHERE l.verified_at > 0
	AND l.name = substr(f.target, instr(f.target, '@') + 1))`

func (s *service) usage(ctx context.Context, ownerID int64) (Usage, error) {
	var u Usage
	err := s.st.Reader().QueryRowContext(ctx, treeCTE+`SELECT
		(SELECT count(*) FROM domains WHERE owner_user_id IN (SELECT id FROM tree)) +
		(SELECT count(*) FROM domains_claims WHERE user_id IN (SELECT id FROM tree)),
		(SELECT count(*) FROM tree) - 1,
		(SELECT count(*) FROM addresses a JOIN domains d ON d.id = a.domain_id
		  WHERE d.owner_user_id IN (SELECT id FROM tree) AND a.kind = 'alias'),
		(SELECT count(*) FROM address_forwards f JOIN addresses a ON a.id = f.address_id JOIN domains d ON d.id = a.domain_id
		  WHERE d.owner_user_id IN (SELECT id FROM tree) AND `+externalForward+`)`, ownerID).
		Scan(&u.Domains, &u.Mailboxes, &u.Aliases, &u.ExternalTargets)
	return u, err
}

// allocated sums the quotas of the accounts under the owner (not the owner
// itself, nor except). Unlimited (0) quotas count as unlimited bytes.
func (s *service) allocated(ctx context.Context, ownerID, except int64) (sum int64, unlimited bool, err error) {
	var n int64
	err = s.st.Reader().QueryRowContext(ctx, treeCTE+`SELECT COALESCE(sum(quota_bytes), 0), COALESCE(sum(quota_bytes = 0), 0)
		FROM users WHERE id IN (SELECT id FROM tree) AND id <> ?1 AND id <> ?2`, ownerID, except).Scan(&sum, &n)
	return sum, n > 0, err
}

// isDomainMailbox reports whether u's account lives on a user domain that
// someone else owns, i.e. it was created by a domain owner.
func (s *service) isDomainMailbox(ctx context.Context, u *store.User) (bool, error) {
	_, dom, err := store.SplitAddress(u.Email)
	if err != nil {
		return false, nil
	}
	var one int
	err = s.st.Reader().QueryRowContext(ctx, `SELECT 1 FROM domains WHERE name = ? AND kind = 'user' AND owner_user_id <> ?`,
		dom, u.ID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// isLocalDomain reports whether mail for dom is handled here.
func (s *service) isLocalDomain(ctx context.Context, dom string) (bool, error) {
	var one int
	err := s.st.Reader().QueryRowContext(ctx, `SELECT 1 FROM domains WHERE name = ? AND verified_at > 0`, dom).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// MailboxTierName is the tier of mailboxes that domain owners create: no
// own domains, mailboxes or platform aliases (so limits cannot multiply).
// Created on first use; admins may tune it like any tier.
const MailboxTierName = "domain-mailbox"

func (s *service) mailboxTier(ctx context.Context) (int64, error) {
	find := func() (int64, error) {
		tiers, err := s.st.ListTiers(ctx)
		if err != nil {
			return 0, err
		}
		for _, t := range tiers {
			if t.Name == MailboxTierName {
				return t.ID, nil
			}
		}
		return 0, nil
	}
	if id, err := find(); err != nil || id != 0 {
		return id, err
	}
	def, err := s.st.DefaultTier(ctx)
	if err != nil {
		return 0, err
	}
	t := &store.Tier{Name: MailboxTierName, QuotaBytes: 0, SendPerHour: def.SendPerHour, SendPerDay: def.SendPerDay,
		MaxRcpts: def.MaxRcpts, MaxDomains: 0, MaxAliases: 0}
	if err := s.st.SaveTier(ctx, t); err != nil {
		if errors.Is(err, store.ErrExists) {
			return find()
		}
		return 0, err
	}
	if err := SetMaxMailboxes(ctx, s.st, t.ID, 0); err != nil {
		return 0, err
	}
	return t.ID, nil
}

// domainCounts are per-domain numbers for the list.
type domainCounts struct{ Mailboxes, Aliases int64 }

func (s *service) counts(ctx context.Context, domainID int64) (domainCounts, error) {
	var c domainCounts
	err := s.st.Reader().QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM addresses WHERE domain_id = ?1 AND kind = 'mailbox'),
		(SELECT count(*) FROM addresses WHERE domain_id = ?1 AND kind <> 'mailbox')`, domainID).Scan(&c.Mailboxes, &c.Aliases)
	if err != nil {
		return c, err
	}
	// Hide-my-email aliases are not the domain's to manage (listAliases).
	n, err := aliases.HiddenCount(ctx, s.st, domainID)
	c.Aliases -= n
	return c, err
}

// ---------------------------------------------------------------- stored DNS reports

func (s *service) saveReport(ctx context.Context, domainID int64, rep *DNSReport) error {
	b, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	before := ""
	if old, _ := s.loadReport(ctx, domainID); old != nil {
		if r := old.record("mta-sts-host"); r != nil {
			before = r.Status
		}
	}
	err = s.st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO domains_checks (domain_id, checked_at, status, report) VALUES (?, ?, ?, ?)
			ON CONFLICT (domain_id) DO UPDATE SET checked_at = excluded.checked_at, status = excluded.status, report = excluded.report`,
			domainID, rep.CheckedAt.UnixMilli(), rep.Status, string(b))
		return err
	})
	if err == nil {
		if r := rep.record("mta-sts-host"); r != nil {
			s.noteHostStatus(before, r.Status)
		}
	}
	return err
}

func (s *service) loadReport(ctx context.Context, domainID int64) (*DNSReport, error) {
	return loadStoredReport(ctx, s.st, domainID)
}

// checkSummary returns the stored overall status of a domain ("" = never checked).
func (s *service) checkSummary(ctx context.Context, domainID int64) (string, time.Time, error) {
	var st string
	var at int64
	err := s.st.Reader().QueryRowContext(ctx, `SELECT status, checked_at FROM domains_checks WHERE domain_id = ?`, domainID).Scan(&st, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return "", time.Time{}, nil
	}
	return st, time.UnixMilli(at).UTC(), err
}
