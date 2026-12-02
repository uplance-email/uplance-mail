-- Outside forward targets of addresses that no domain owner or domain
-- administrator confirmed, because an operator set them: a global admin on
-- the domain API, "alias add" on the CLI, or the Poste.io import (see
-- forwards.go). Every other outside forward must still be a confirmed
-- forwarding address (user_forward_targets.verified_at > 0) of the domain
-- owner or of one of the domain's administrators when mail arrives.
CREATE TABLE domains_forward_approvals (
    address_id   INTEGER NOT NULL REFERENCES addresses (id) ON DELETE CASCADE,
    target       TEXT    NOT NULL,                     -- full lowercase address
    created_at   INTEGER NOT NULL,
    needs_review INTEGER NOT NULL DEFAULT 0,           -- 1 = kept at the upgrade, no operator decided yet
    PRIMARY KEY (address_id, target)
) WITHOUT ROWID;
CREATE INDEX domains_forward_approvals_review ON domains_forward_approvals (needs_review) WHERE needs_review = 1;

-- Forwards that exist at the upgrade and that nobody responsible for the
-- domain has confirmed: the Poste.io import, an operator, or someone who
-- set them before targets had to be confirmed (an attacker's leftover among
-- them). They keep working, so no imported forward loses mail, but each one
-- waits for a global administrator's decision (needs_review = 1): Approve or
-- Remove under Admin → Domains (forwardreview.go), until the list is empty.
-- Approvals made after the upgrade are operator decisions (needs_review 0).
INSERT OR IGNORE INTO domains_forward_approvals (address_id, target, created_at, needs_review)
SELECT f.address_id, f.target, 0, 1
  FROM address_forwards f JOIN addresses a ON a.id = f.address_id JOIN domains d ON d.id = a.domain_id
 WHERE NOT EXISTS (SELECT 1 FROM domains l WHERE l.verified_at > 0 AND l.name = substr(f.target, instr(f.target, '@') + 1))
   AND NOT EXISTS (SELECT 1 FROM user_forward_targets t WHERE t.target = f.target AND t.verified_at > 0
                     AND (t.user_id = d.owner_user_id
                          OR t.user_id IN (SELECT user_id FROM domains_admins WHERE domain_id = d.id)));
