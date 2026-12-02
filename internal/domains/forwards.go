package domains

import (
	"context"
	"strings"
	"time"

	"uplancemail/internal/store"
)

// Outside forwards of addresses (aliases, catch-alls, imported mailbox
// redirects) follow one confirmation model, both when they are set
// (checkForwards) and on every message (delivery.SetForwardCheck):
//
//   - the target is a confirmed forwarding address (Settings → Forwarding,
//     user_forward_targets.verified_at > 0) of the domain owner or of one of
//     the domain's administrators, or
//   - an operator set it (a global admin, the CLI, the Poste.io import):
//     domains_forward_approvals.
//
// A target whose confirmation is withdrawn (removed under Settings →
// Forwarding, or by "revoke all" after a password reset) or whose
// administrator lost the domain is no longer forwarded to; local recipients
// of the address still get the mail.

// ApproveForwards records the outside targets among targets as set by an
// operator for address addressID, so delivery follows them without a
// confirmation. Local targets are ignored.
func ApproveForwards(ctx context.Context, st *store.Store, addressID int64, targets []string) error {
	if len(targets) == 0 {
		return nil
	}
	return st.Write(ctx, func(tx *store.Tx) error {
		for _, t := range targets {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO domains_forward_approvals (address_id, target, created_at)
				SELECT ?1, ?2, ?3 WHERE NOT EXISTS (SELECT 1 FROM domains l WHERE l.verified_at > 0
					AND l.name = substr(?2, instr(?2, '@') + 1))`,
				addressID, strings.ToLower(strings.TrimSpace(t)), time.Now().UnixMilli()); err != nil {
				return err
			}
		}
		return nil
	})
}

// pruneApprovals drops the approvals of targets the address no longer forwards to.
func pruneApprovals(ctx context.Context, st *store.Store, addressID int64) error {
	return st.Write(ctx, func(tx *store.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM domains_forward_approvals WHERE address_id = ?1
			AND target NOT IN (SELECT target FROM address_forwards WHERE address_id = ?1)`, addressID)
		return err
	})
}

// forwardConfirmed is the delivery.ForwardCheck: may a still forward to the
// outside address target?
func forwardConfirmed(ctx context.Context, st *store.Store, a *store.Address, target string) (bool, error) {
	var ok bool
	err := st.Reader().QueryRowContext(ctx, `SELECT
		EXISTS (SELECT 1 FROM domains_forward_approvals WHERE address_id = ?1 AND target = ?2)
		OR EXISTS (SELECT 1 FROM user_forward_targets t WHERE t.target = ?2 AND t.verified_at > 0
			AND (t.user_id = (SELECT owner_user_id FROM domains WHERE id = ?3)
				OR t.user_id IN (SELECT user_id FROM domains_admins WHERE domain_id = ?3)))`,
		a.ID, strings.ToLower(target), a.DomainID).Scan(&ok)
	return ok, err
}
