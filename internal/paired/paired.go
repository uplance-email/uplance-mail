// Package paired keeps pairs of platform domains in step: an account with
// local@a also has local@b on the same account, and nobody else can take a
// name whose partner belongs to someone. Made for the move of the web app to
// uplance.email, where @uplance.cloud stays a full address domain and
// @uplance.email is added (docs/DEPLOY.md section 9).
//
// Configuration: UPLANCEMAIL_DOMAINS_PAIRED, pairs "a:b" separated by commas,
// e.g. "uplance.cloud:uplance.email". Unset = no pairs, nothing changes.
//
// What it does:
//
//   - The rule itself lives in the store (internal/store/paired.go; Install
//     hands it the pairs): inside the write transaction, a new account or
//     alias cannot take a name whose partner belongs to another destination,
//     catch-alls are refused on paired domains, and a new account on a paired
//     domain gets the partner address too (a second 'mailbox' address with an
//     identity: web sign-in, IMAP/SMTP login, From address). Every path is
//     covered: sign-up, mailboxes made by domain administrators, the admin
//     panel and the CLI.
//   - Conflict adds the checks the store cannot make (issued hide-my-email
//     aliases) for friendly answers before a write.
//   - Backfill gives every existing account its partner address, once and
//     idempotently, and copies the role and reserved names (support@,
//     postmaster@, abuse@, security@, privacy@, dmarc-reports@, ...) as
//     aliases with the same destination. Names whose partner has another
//     destination are skipped and reported. Started by the owner (admin
//     panel, or the CLI "uplancemail domain pair-backfill"), dry run first,
//     audited. A completed real run unblocks sign-up on the newer domain
//     (SignupBlocked).
//
// A pair applies only while both domains are platform domains here; the
// partner address is created only on a verified domain.
package paired

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"uplancemail/internal/aliases"
	"uplancemail/internal/config"
	"uplancemail/internal/store"
)

// Env is the configuration variable.
const Env = "UPLANCEMAIL_DOMAINS_PAIRED"

// Pairs maps each paired domain to its partner (both directions). The zero
// value has no pairs.
type Pairs struct {
	partner map[string]string
	newer   map[string]bool // the second name of each "a:b"
}

// Parse reads "a:b,c:d". A domain may be in one pair only.
func Parse(s string) (Pairs, error) {
	p := Pairs{partner: map[string]string{}, newer: map[string]bool{}}
	for _, item := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' || r == '\n' }) {
		a, b, ok := strings.Cut(item, ":")
		if !ok {
			return Pairs{}, fmt.Errorf("%s: %q is not domain:domain", Env, item)
		}
		var err error
		if a, err = store.NormalizeDomain(strings.TrimSpace(a)); err != nil || a == "" {
			return Pairs{}, fmt.Errorf("%s: %q: bad domain", Env, item)
		}
		if b, err = store.NormalizeDomain(strings.TrimSpace(b)); err != nil || b == "" {
			return Pairs{}, fmt.Errorf("%s: %q: bad domain", Env, item)
		}
		if a == b {
			return Pairs{}, fmt.Errorf("%s: %q pairs a domain with itself", Env, item)
		}
		if p.partner[a] != "" || p.partner[b] != "" {
			return Pairs{}, fmt.Errorf("%s: %q: a domain may be in one pair only", Env, item)
		}
		p.partner[a], p.partner[b] = b, a
		p.newer[b] = true
	}
	return p, nil
}

// FromConfig reads the pairs of the configuration. An invalid value is
// returned as an error (the domains module refuses to start with it).
func FromConfig(cfg *config.Config) (Pairs, error) { return Parse(cfg.Getenv(Env)) }

// Load is FromConfig for callers that only read: an invalid value means no
// pairs (the domains module has already refused to start with it).
func Load(cfg *config.Config) Pairs {
	p, err := FromConfig(cfg)
	if err != nil {
		return Pairs{}
	}
	return p
}

// Partner returns the partner of domain, "" if it is not paired.
func (p Pairs) Partner(domain string) string { return p.partner[strings.ToLower(domain)] }

// Len is the number of paired domains (twice the number of pairs).
func (p Pairs) Len() int { return len(p.partner) }

// Newer reports whether domain is the second name of its pair ("b" in
// "a:b"): the one sign-up offers first.
func (p Pairs) Newer(domain string) bool { return p.newer[strings.ToLower(domain)] }

// List returns each pair once, as written ("a:b"), sorted by a.
func (p Pairs) List() [][2]string {
	var out [][2]string
	for b := range p.newer {
		out = append(out, [2]string{p.partner[b], b})
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
	return out
}

// querier is what the checks read from: the store's reader or a transaction.
type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// owner returns the account local@domain delivers to (0 = none or only
// forwards) and whether the address exists at all.
func owner(ctx context.Context, q querier, local, domain string) (userID int64, exists bool, err error) {
	err = q.QueryRowContext(ctx, `SELECT COALESCE(a.user_id, 0) FROM addresses a JOIN domains d ON d.id = a.domain_id
		WHERE d.name = ? AND a.local_part = ?`, domain, local).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return userID, err == nil, err
}

// Conflict reports whether local@domain must not be given to userID (0 = a
// new account) because its partner name is taken by someone else: an
// address of another account or one that delivers to no account, or a
// hide-my-email alias that was ever issued.
func (p Pairs) Conflict(ctx context.Context, st *store.Store, local, domain string, userID int64) (bool, error) {
	partner := p.Partner(domain)
	if partner == "" {
		return false, nil
	}
	local = strings.ToLower(local)
	uid, exists, err := owner(ctx, st.Reader(), local, partner)
	if err != nil {
		return false, err
	}
	if exists && (userID == 0 || uid != userID) {
		return true, nil
	}
	if exists {
		return false, nil
	}
	return aliases.Issued(ctx, st, local+"@"+partner)
}

// Install hands the pairs to the store, which enforces them inside every
// write that creates or retargets an address (internal/store/paired.go).
// The domains module calls it in Init, the CLI after opening the store.
func Install(st *store.Store, p Pairs) { st.SetDomainPairs(p.partner) }

// ---------------------------------------------------------------- sign-up guard

// SettingBackfillDone records the pairs ("a:b", JSON array) whose backfill
// has completed once with both domains present and verified. Until then the
// newer domain of a pair is not offered for sign-up and its sign-up switch
// cannot be turned on (SignupBlocked).
const SettingBackfillDone = "paired.backfill_done"

func donePairs(ctx context.Context, st *store.Store) (map[string]bool, error) {
	v, ok, err := st.GetSetting(ctx, SettingBackfillDone)
	if err != nil || !ok {
		return map[string]bool{}, err
	}
	var list []string
	_ = json.Unmarshal([]byte(v), &list)
	out := map[string]bool{}
	for _, x := range list {
		out[x] = true
	}
	return out, nil
}

// SignupBlocked reports whether sign-up must stay closed on domain: it is
// the newer domain of a pair whose backfill has never completed. Opening
// it earlier would let someone take a name before its owner on the other
// domain got it.
func (p Pairs) SignupBlocked(ctx context.Context, st *store.Store, domain string) (bool, error) {
	domain = strings.ToLower(domain)
	if !p.Newer(domain) {
		return false, nil
	}
	done, err := donePairs(ctx, st)
	if err != nil {
		return false, err
	}
	return !done[p.Partner(domain)+":"+domain], nil
}

// ---------------------------------------------------------------- backfill

// Report is the result of a backfill (or its dry run).
type Report struct {
	DryRun bool        `json:"dryRun"`
	Pairs  [][2]string `json:"pairs"`
	// Missing are paired domains that do not exist here yet or are not
	// verified: nothing is added on them (add and verify the domain in
	// Admin -> Domains first).
	Missing []string `json:"missing"`
	// Checked counts the addresses on paired domains looked at: every
	// account's mailbox address, and the role and reserved names.
	Checked int `json:"checked"`
	// Already counts those whose partner address exists with the same
	// destination.
	Already int `json:"already"`
	// Added lists the partner mailbox addresses made (dry run: that would be
	// made).
	Added []string `json:"added"`
	// Roles lists the role and reserved names (support@, postmaster@, ...)
	// made on the partner domain as aliases with the same destination.
	Roles []string `json:"roles"`
	// Skipped lists the partner addresses left out, with the reason:
	// "taken" (another destination, or an issued hide-my-email alias),
	// "invalid" (not valid for a new address).
	Skipped []Skip `json:"skipped"`
}

// Skip is one partner address the backfill left out.
type Skip struct {
	Address string `json:"address"`
	For     string `json:"for"` // the address it would have been added for
	Reason  string `json:"reason"`
}

// ErrNotPlatform: a domain of a pair exists here but is not a platform
// domain. Pairs are for the instance's own domains only.
var ErrNotPlatform = errors.New("paired: both domains of a pair must be platform domains")

// roleNames are the names that always count as role addresses here, besides
// the reserved names (store.IsReservedName) and store.IsRoleLocalPart.
var roleNames = map[string]bool{"support": true, "postmaster": true, "abuse": true, "security": true, "privacy": true,
	"dmarc-reports": true}

// Backfill gives every account with a mailbox address on a paired domain
// the partner address on the same account, and copies every role or
// reserved name (support@, postmaster@, abuse@, security@, privacy@,
// dmarc-reports@, ...) to the partner domain as an alias with the same
// destination. Idempotent: run it again and it adds only what is still
// missing. With dryRun nothing is written. A real run that completes with
// both domains of a pair present records the pair as done (SignupBlocked).
func Backfill(ctx context.Context, st *store.Store, p Pairs, dryRun bool) (*Report, error) {
	rep := &Report{DryRun: dryRun, Pairs: p.List(), Missing: []string{}, Added: []string{}, Roles: []string{}, Skipped: []Skip{}}
	exists := map[string]bool{}
	for d := range p.partner {
		dom, err := st.DomainByName(ctx, d)
		if errors.Is(err, store.ErrNotFound) {
			continue
		} else if err != nil {
			return nil, err
		}
		if dom.Kind != store.DomainPlatform {
			return nil, fmt.Errorf("%w: %s", ErrNotPlatform, d)
		}
		exists[d] = dom.Verified()
	}
	for _, pair := range rep.Pairs {
		for _, d := range pair {
			if !exists[d] {
				rep.Missing = append(rep.Missing, d)
			}
		}
	}
	type row struct {
		id          int64
		userID      int64
		local       string
		domain      string
		kind        string
		displayName string
	}
	var rows []row
	err := func() error {
		r, err := st.Reader().QueryContext(ctx, `SELECT a.id, COALESCE(a.user_id, 0), a.local_part, d.name, a.kind,
			COALESCE(u.display_name, '')
			FROM addresses a JOIN domains d ON d.id = a.domain_id LEFT JOIN users u ON u.id = a.user_id
			WHERE a.kind IN ('mailbox', 'alias') AND a.enabled = 1 ORDER BY a.id`)
		if err != nil {
			return err
		}
		defer r.Close()
		for r.Next() {
			var x row
			if err := r.Scan(&x.id, &x.userID, &x.local, &x.domain, &x.kind, &x.displayName); err != nil {
				return err
			}
			if p.Partner(x.domain) != "" {
				rows = append(rows, x)
			}
		}
		return r.Err()
	}()
	if err != nil {
		return nil, err
	}
	planned := map[string]bool{} // partner addresses of this run (dry run: not written)
	for _, x := range rows {
		reserved, err := st.IsReservedName(ctx, x.local)
		if err != nil {
			return nil, err
		}
		role := reserved || store.IsRoleLocalPart(x.local) || roleNames[x.local]
		if x.kind == store.AddressAlias && !role {
			continue // aliases (hide-my-email and others) are not paired
		}
		if x.kind == store.AddressMailbox && x.userID == 0 {
			continue
		}
		rep.Checked++
		partner := p.Partner(x.domain)
		if !exists[partner] {
			continue
		}
		addr := x.local + "@" + partner
		skip := func(reason string) {
			rep.Skipped = append(rep.Skipped, Skip{Address: addr, For: x.local + "@" + x.domain, Reason: reason})
		}
		uid, found, err := owner(ctx, st.Reader(), x.local, partner)
		if err != nil {
			return nil, err
		}
		switch {
		case found && x.userID != 0 && uid == x.userID:
			rep.Already++
			continue
		case found && x.userID == 0:
			if same, err := sameForwards(ctx, st, x.id, x.local, partner); err != nil {
				return nil, err
			} else if same {
				rep.Already++
				continue
			}
			skip("taken")
			continue
		case found, planned[addr]:
			skip("taken")
			continue
		}
		if store.NewLocalPartError(x.local) != nil && !role {
			skip("invalid")
			continue
		}
		if issued, err := aliases.Issued(ctx, st, addr); err != nil {
			return nil, err
		} else if issued {
			skip("taken")
			continue
		}
		planned[addr] = true
		if !dryRun {
			err := st.Write(ctx, func(tx *store.Tx) error {
				if role {
					return copyRole(ctx, tx, x.id, x.userID, x.local, partner)
				}
				return addMailbox(ctx, tx, x.userID, x.local, partner, x.displayName)
			})
			if errors.Is(err, store.ErrExists) { // made meanwhile
				skip("taken")
				continue
			} else if err != nil {
				return rep, err
			}
		}
		if role {
			rep.Roles = append(rep.Roles, addr)
		} else {
			rep.Added = append(rep.Added, addr)
		}
	}
	if !dryRun {
		if err := markDone(ctx, st, rep); err != nil {
			return rep, err
		}
	}
	return rep, nil
}

// sameForwards reports whether local@partner forwards to exactly what the
// forward-only address srcID does.
func sameForwards(ctx context.Context, st *store.Store, srcID int64, local, partner string) (bool, error) {
	var n int
	err := st.Reader().QueryRowContext(ctx, `WITH
		s AS (SELECT target FROM address_forwards WHERE address_id = ?1),
		t AS (SELECT f.target FROM address_forwards f JOIN addresses a ON a.id = f.address_id JOIN domains d ON d.id = a.domain_id
			WHERE d.name = ?2 AND a.local_part = ?3 AND a.user_id IS NULL)
		SELECT (SELECT count(*) FROM (SELECT target FROM s EXCEPT SELECT target FROM t))
			+ (SELECT count(*) FROM (SELECT target FROM t EXCEPT SELECT target FROM s))
			+ (SELECT CASE WHEN (SELECT count(*) FROM t) = 0 THEN 1 ELSE 0 END)`, srcID, partner, local).Scan(&n)
	return n == 0, err
}

// addMailbox gives userID the mailbox address local@domain and an identity.
func addMailbox(ctx context.Context, tx *store.Tx, userID int64, local, domain, displayName string) error {
	var domainID int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM domains WHERE name = ? AND verified_at > 0 AND kind = ?`,
		domain, store.DomainPlatform).Scan(&domainID); err != nil {
		return err
	}
	email := local + "@" + domain
	if _, err := tx.ExecContext(ctx, `INSERT INTO addresses (domain_id, local_part, kind, user_id, created_at)
		VALUES (?, ?, 'mailbox', ?, ?)`, domainID, local, userID, tx.Now()); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return fmt.Errorf("%w: address %s", store.ErrExists, email)
		}
		return err
	}
	if err := tx.SaveIdentity(ctx, &store.Identity{UserID: userID, Email: email, DisplayName: displayName}); err != nil &&
		!errors.Is(err, store.ErrExists) {
		return err
	}
	return nil
}

// copyRole makes local@domain an alias with the destination of the address
// srcID: the same account, the same forwards, and the forward approvals the
// owner already gave for them (internal/domains).
func copyRole(ctx context.Context, tx *store.Tx, srcID, userID int64, local, domain string) error {
	var domainID int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM domains WHERE name = ? AND verified_at > 0 AND kind = ?`,
		domain, store.DomainPlatform).Scan(&domainID); err != nil {
		return err
	}
	var user any
	if userID != 0 {
		user = userID
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO addresses (domain_id, local_part, kind, user_id, created_at)
		VALUES (?, ?, 'alias', ?, ?)`, domainID, local, user, tx.Now())
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return fmt.Errorf("%w: address %s@%s", store.ErrExists, local, domain)
		}
		return err
	}
	id, _ := res.LastInsertId()
	if _, err := tx.ExecContext(ctx, `INSERT INTO address_forwards (address_id, target)
		SELECT ?, target FROM address_forwards WHERE address_id = ?`, id, srcID); err != nil {
		return err
	}
	var hasApprovals int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'domains_forward_approvals'`).
		Scan(&hasApprovals); err != nil {
		return err
	}
	if hasApprovals > 0 {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO domains_forward_approvals (address_id, target, created_at)
			SELECT ?, target, ? FROM domains_forward_approvals WHERE address_id = ?`, id, tx.Now(), srcID); err != nil {
			return err
		}
	}
	return nil
}

// markDone records the pairs this real run completed with both domains
// present and verified.
func markDone(ctx context.Context, st *store.Store, rep *Report) error {
	missing := map[string]bool{}
	for _, d := range rep.Missing {
		missing[d] = true
	}
	done, err := donePairs(ctx, st)
	if err != nil {
		return err
	}
	changed := false
	for _, pr := range rep.Pairs {
		if key := pr[0] + ":" + pr[1]; !missing[pr[0]] && !missing[pr[1]] && !done[key] {
			done[key], changed = true, true
		}
	}
	if !changed {
		return nil
	}
	list := make([]string, 0, len(done))
	for k := range done {
		list = append(list, k)
	}
	sort.Strings(list)
	b, _ := json.Marshal(list)
	return st.SetSetting(ctx, SettingBackfillDone, string(b))
}

// AuditDetail is the audit entry's detail for a backfill run: the counts,
// the role names and the skipped addresses (no added list: it can be long
// and every account sees its own new address in its settings).
func (r *Report) AuditDetail() map[string]any {
	pairs := make([]string, 0, len(r.Pairs))
	for _, p := range r.Pairs {
		pairs = append(pairs, p[0]+":"+p[1])
	}
	skipped := make([]string, 0, len(r.Skipped))
	for _, s := range r.Skipped {
		skipped = append(skipped, s.Address+" ("+s.Reason+")")
	}
	if len(skipped) > 200 {
		skipped = append(skipped[:200], fmt.Sprintf("... %d more", len(r.Skipped)-200))
	}
	return map[string]any{"dryRun": r.DryRun, "pairs": pairs, "checked": r.Checked, "already": r.Already,
		"added": len(r.Added), "roles": r.Roles, "skipped": skipped, "missing": r.Missing}
}
