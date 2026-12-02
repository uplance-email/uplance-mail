// Package importer migrates an existing mail server into Uplance Mail.
//
// Poste.io (analogic/poste.io) is supported: point it at a copy of the
// container's /data volume and it imports, idempotently,
//
//   - the domains, as verified platform domains (DKIM key taken over when one
//     is found in the source, else a new one is generated),
//   - the mailboxes as users with their original password hashes
//     (SHA512-CRYPT / bcrypt, upgraded to argon2id by internal/auth on the
//     first login), display name, super-admin flag, quota and disabled state,
//   - redirects: redirect-only boxes and alias-table entries become
//     forward-only aliases, redirects of real mailboxes become forwards on
//     the mailbox address (deliver and forward),
//   - the Maildir messages into the matching mailboxes, special folders onto
//     the special-use mailboxes, with flags, keywords and internal dates.
//
// Re-running imports only what is new: created users and imported messages
// are recorded in the importer_* tables (migrations/). Nothing in the source
// directory is ever written.
package importer

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"sort"
	"strings"

	"uplancemail/internal/aliases"
	"uplancemail/internal/auth"
	"uplancemail/internal/crypt"
	"uplancemail/internal/dkimkeys"
	"uplancemail/internal/domains"
	"uplancemail/internal/store"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// MigrationOwner owns the importer_* tables.
const MigrationOwner = "importer"

func init() {
	sub, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		panic(err)
	}
	store.RegisterMigrations(MigrationOwner, sub)
}

// Options control an import.
type Options struct {
	Domains []string // only these domains (empty = all)
	Users   []string // only these addresses (empty = all)
	DryRun  bool     // report what would happen, change nothing
	// AuthKDF is the KDF (crypt.KDF JSON) of accounts made waiting for their
	// setup (no supported hash): the keyring's; "" = crypt.PasswordKDF.
	AuthKDF  string
	Messages bool // import Maildir messages
	DKIM     bool // give new domains a DKIM key (the source's if found, else a new one)

	// DefaultQuota applies to users without a quota in the source:
	// 0 = the default tier's quota, store.QuotaUnlimited = none.
	DefaultQuota int64
	// MaxMessageBytes is the store's message size limit (only used to
	// predict skips in a dry run; the store enforces it on import).
	MaxMessageBytes int64

	Progress io.Writer // optional: one line per mailbox folder
}

// Item is one line of the report.
type Item struct {
	Kind   string // "refused", "domain", "user", "address", "folder", "skip", "warning"
	Name   string
	Action string // "created", "exists", "updated", "would create", "imported", ...
	Detail string
}

// Report is the result of Run.
type Report struct {
	DryRun bool
	Items  []Item

	Folders          int
	MsgImported      int
	MsgAlreadyThere  int
	MsgTooLarge      int
	MsgOverQuota     int
	MsgFailed        int
	BytesImported    int64
	UsersCreated     int
	UsersExisting    int
	AddressesCreated int
}

func (r *Report) add(kind, name, action, detail string) {
	r.Items = append(r.Items, Item{Kind: kind, Name: name, Action: action, Detail: detail})
}

// Print writes the report for humans.
func (r *Report) Print(w io.Writer) {
	if r.DryRun {
		fmt.Fprintln(w, "DRY RUN: nothing was changed.")
	}
	for _, kind := range []string{"refused", "domain", "user", "address", "folder", "skip", "warning"} {
		first := true
		for _, it := range r.Items {
			if it.Kind != kind {
				continue
			}
			if first {
				fmt.Fprintf(w, "\n%s:\n", map[string]string{"domain": "Domains", "user": "Users", "address": "Aliases / forwards",
					"folder": "Mail folders", "skip": "Skipped messages", "warning": "Warnings",
					"refused": "Refused (cannot be created; nothing was imported)"}[kind])
				first = false
			}
			line := "  " + it.Name
			if it.Action != "" {
				line += ": " + it.Action
			}
			if it.Detail != "" {
				line += " (" + it.Detail + ")"
			}
			fmt.Fprintln(w, line)
		}
	}
	verb := "imported"
	if r.DryRun {
		verb = "to import"
	}
	fmt.Fprintf(w, "\nSummary: users %d new / %d existing, aliases %d new, %d folders; messages %d %s (%d MB), "+
		"%d already imported, %d too large, %d over quota, %d failed.\n",
		r.UsersCreated, r.UsersExisting, r.AddressesCreated, r.Folders, r.MsgImported, verb, r.BytesImported>>20,
		r.MsgAlreadyThere, r.MsgTooLarge, r.MsgOverQuota, r.MsgFailed)
}

type run struct {
	st   *store.Store
	src  *Source
	opts Options
	rep  *Report

	domains map[string]bool // selected domains
	created map[string]bool // domains created in this (dry) run
}

func lowerSet(in []string) map[string]bool {
	m := map[string]bool{}
	for _, s := range in {
		if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
			m[s] = true
		}
	}
	return m
}

// Run imports src into st.
func Run(ctx context.Context, st *store.Store, src *Source, opts Options) (*Report, error) {
	r := &run{st: st, src: src, opts: opts, rep: &Report{DryRun: opts.DryRun}, domains: map[string]bool{}, created: map[string]bool{}}
	for _, w := range src.Warnings {
		r.rep.add("warning", "source", "", w)
	}
	wantDomains, wantUsers := lowerSet(opts.Domains), lowerSet(opts.Users)
	for _, d := range src.Domains {
		if len(wantDomains) == 0 || wantDomains[d.Name] {
			r.domains[d.Name] = true
		}
	}
	for d := range wantDomains {
		if !r.domains[d] {
			r.rep.add("warning", d, "", "domain not found in the source")
		}
	}
	selected := func(addr, domain string) bool {
		return r.domains[domain] && (len(wantUsers) == 0 || wantUsers[addr])
	}

	var mailboxes, forwards []Account
	for _, a := range src.Accounts {
		if !selected(a.Address, a.Domain) {
			continue
		}
		if accountKind(a) == "forward-only" {
			forwards = append(forwards, a)
		} else {
			mailboxes = append(mailboxes, a)
		}
	}
	// Addresses no new account or alias may have (store.NewLocalPartError,
	// e.g. a "+") are refused before anything changes, in a dry run too, so
	// the owner sees every one of them before the real run.
	if err := r.refuse(ctx, mailboxes, forwards, selected); err != nil {
		return r.rep, err
	}
	for _, d := range src.Domains {
		if r.domains[d.Name] {
			if err := r.domain(ctx, d); err != nil {
				return r.rep, fmt.Errorf("domain %s: %w", d.Name, err)
			}
		}
	}
	for _, a := range mailboxes {
		if err := r.user(ctx, a); err != nil {
			return r.rep, fmt.Errorf("user %s: %w", a.Address, err)
		}
	}
	for _, a := range forwards {
		if err := r.alias(ctx, a.Address, a.RedirectTo); err != nil {
			return r.rep, fmt.Errorf("address %s: %w", a.Address, err)
		}
	}
	for _, al := range src.Aliases {
		_, d, _ := splitAddr(al.Address)
		if !selected(al.Address, d) {
			continue
		}
		if slices.ContainsFunc(src.Accounts, func(a Account) bool { return a.Address == al.Address }) {
			r.rep.add("warning", al.Address, "", "alias table entry shadowed by an account of the same address; ignored")
			continue
		}
		if err := r.alias(ctx, al.Address, al.Targets); err != nil {
			return r.rep, fmt.Errorf("alias %s: %w", al.Address, err)
		}
	}
	if opts.Messages {
		for _, a := range mailboxes {
			if err := r.mail(ctx, a); err != nil {
				return r.rep, fmt.Errorf("mail of %s: %w", a.Address, err)
			}
		}
	}
	if !opts.DryRun {
		_ = st.Audit(ctx, store.AuditEntry{Actor: "cli", Action: "import.poste", Target: src.Dir, Detail: map[string]any{
			"usersCreated": r.rep.UsersCreated, "addressesCreated": r.rep.AddressesCreated,
			"messages": r.rep.MsgImported, "skipped": r.rep.MsgTooLarge + r.rep.MsgOverQuota + r.rep.MsgFailed}})
	}
	return r.rep, nil
}

// refuse lists, as "refused" report lines, every selected account and alias
// that would be created but whose local part no new address may have, and
// every one that is or was a hide-my-email alias (aliases_issued: such an
// address is never given to anyone again, and an import must not add targets
// to a live one), and fails with all of them named. Other existing ones are
// left alone (they are not created again).
func (r *run) refuse(ctx context.Context, mailboxes, forwards []Account, selected func(addr, domain string) bool) error {
	var bad []string
	check := func(kind, address string, exists func() (bool, error)) error {
		if issued, err := aliases.Issued(ctx, r.st, address); err != nil {
			return err
		} else if issued {
			r.rep.add("refused", address, kind, "is a hide-my-email alias address, which is never reused")
			bad = append(bad, address)
			return nil
		}
		local, _, _ := splitAddr(address)
		why := store.NewLocalPartError(local)
		if why == nil {
			return nil
		}
		ok, err := exists()
		if err != nil || ok {
			return err
		}
		r.rep.add("refused", address, kind, why.Error())
		bad = append(bad, address)
		return nil
	}
	userExists := func(address string) func() (bool, error) {
		return func() (bool, error) {
			_, err := r.st.UserByEmail(ctx, address)
			if errors.Is(err, store.ErrNotFound) {
				return false, nil
			}
			return err == nil, err
		}
	}
	addressExists := func(address string) func() (bool, error) {
		return func() (bool, error) {
			local, domain, _ := splitAddr(address)
			d, err := r.st.DomainByName(ctx, domain)
			if errors.Is(err, store.ErrNotFound) {
				return false, nil
			} else if err != nil {
				return false, err
			}
			addrs, err := r.st.ListAddresses(ctx, store.AddressFilter{DomainID: d.ID})
			if err != nil {
				return false, err
			}
			return slices.ContainsFunc(addrs, func(a *store.Address) bool { return a.LocalPart == local }), nil
		}
	}
	for _, a := range mailboxes {
		if err := check("account", a.Address, userExists(a.Address)); err != nil {
			return err
		}
	}
	for _, a := range forwards {
		if err := check("forward-only account", a.Address, addressExists(a.Address)); err != nil {
			return err
		}
	}
	for _, al := range r.src.Aliases {
		_, d, _ := splitAddr(al.Address)
		if !selected(al.Address, d) || slices.ContainsFunc(r.src.Accounts, func(a Account) bool { return a.Address == al.Address }) {
			continue
		}
		if err := check("alias", al.Address, addressExists(al.Address)); err != nil {
			return err
		}
	}
	if len(bad) == 0 {
		return nil
	}
	return fmt.Errorf("%d addresses cannot be created here (no new address may contain %q or other reserved characters, "+
		"and hide-my-email alias addresses are never reused): %s; "+
		"rename them in Poste.io first or leave them out with -users; nothing was imported",
		len(bad), store.SubaddressSeparator, strings.Join(bad, ", "))
}

func (r *run) would(action string) string {
	if r.opts.DryRun {
		return map[string]string{"created": "would create", "updated": "would update"}[action]
	}
	return action
}

// ---------------------------------------------------------------- domains

func (r *run) domain(ctx context.Context, d DomainInfo) error {
	ex, err := r.st.DomainByName(ctx, d.Name)
	if err == nil {
		detail := ex.Kind
		if !ex.Verified() {
			detail += ", NOT verified: mail for it is refused until it is"
		}
		r.rep.add("domain", d.Name, "exists", detail)
		return nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	p := store.CreateDomainParams{Name: d.Name, Kind: store.DomainPlatform, Verified: true}
	detail := "platform, no DKIM"
	if r.opts.DKIM {
		if _, perr := dkimkeys.Parse(d.DKIMKey); d.DKIMKey != "" && d.DKIMSelector != "" && perr == nil {
			p.DKIMPrivateKey, p.DKIMSelector = d.DKIMKey, d.DKIMSelector
			detail = "platform, DKIM key of Poste.io kept: selector " + d.DKIMSelector
		} else {
			if !r.opts.DryRun {
				if p.DKIMPrivateKey, err = dkimkeys.Generate(); err != nil {
					return err
				}
			}
			p.DKIMSelector = dkimkeys.DefaultSelector
			detail = "platform, NEW DKIM key " + p.DKIMSelector + ": publish its TXT record (uplancemail domain list)"
		}
	}
	r.created[d.Name] = true
	if !r.opts.DryRun {
		if _, err := r.st.CreateDomain(ctx, p); err != nil {
			return err
		}
	}
	r.rep.add("domain", d.Name, r.would("created"), detail)
	return nil
}

// ---------------------------------------------------------------- users

// adminByHand is the report's note for a Poste.io superadmin: the import
// never gives the admin role (neither to a new account nor to an existing
// one): only the owner does, in the admin panel (Users, role) or with
// "uplancemail user role", and it is audited there.
const adminByHand = "Poste.io superadmin: NOT made an administrator here; the owner grants the role by hand if wanted"

func (r *run) user(ctx context.Context, a Account) error {
	hash := stripScheme(a.PasswordHash)
	var notes []string
	if !auth.KnownHashFormat(hash) {
		notes = append(notes, "password hash "+HashScheme(a.PasswordHash)+" not supported: set a new password")
		hash = ""
	}
	u, err := r.st.UserByEmail(ctx, a.Address)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if u == nil || u.Email != a.Address {
		return r.createUser(ctx, a, hash, notes)
	}
	r.rep.UsersExisting++

	var tracked string
	err = r.st.Reader().QueryRowContext(ctx, `SELECT password_hash FROM importer_poste_users WHERE user_id = ?`, u.ID).Scan(&tracked)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var up store.UserUpdate
	var changes []string
	if a.SuperAdmin && !u.IsAdmin {
		// Never granted here: the admin role is the owner's to give (internal/admin,
		// roles.go), audited; the report names the account instead.
		notes = append(notes, adminByHand)
	}
	if u.DisplayName == "" && a.Name != "" {
		up.DisplayName = &a.Name
		changes = append(changes, "display name set")
	}
	newHash := tracked != "" && hash != "" && u.PasswordHash == tracked && hash != tracked
	if newHash {
		changes = append(changes, "password hash updated from Poste.io")
	}
	if !r.opts.DryRun {
		if up.DisplayName != nil {
			if err := r.st.UpdateUser(ctx, u.ID, up); err != nil {
				return err
			}
		}
		if newHash {
			still := false
			if err := r.st.Write(ctx, func(tx *store.Tx) error {
				// The user's own row is only rewritten while it still holds
				// the hash this importer stored (checked again under the lock).
				var cur string
				if err := tx.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE id = ?`, u.ID).Scan(&cur); err != nil {
					return err
				}
				if still = cur == tracked; !still {
					return nil
				}
				_, err := tx.ExecContext(ctx, `UPDATE importer_poste_users SET password_hash = ?, imported_at = ? WHERE user_id = ?`,
					hash, tx.Now(), u.ID)
				return err
			}); err != nil {
				return err
			}
			if still {
				// An account that moved to sign-in v2 keeps its credential.
				if err := r.st.SetUserPassword(ctx, u.ID, hash); err != nil && !errors.Is(err, store.ErrAuthV2) {
					return err
				}
			}
		}
	}
	if note, err := r.grantDomainAdmin(ctx, a, u.ID); err != nil {
		return err
	} else if note != "" {
		changes = append(changes, note)
	}
	if err := r.mailboxForwards(ctx, a, u.ID); err != nil {
		return err
	}
	action := "exists"
	if len(changes) > 0 {
		action = r.would("updated")
	}
	r.rep.add("user", a.Address, action, strings.Join(append(changes, notes...), "; "))
	return nil
}

func (r *run) createUser(ctx context.Context, a Account, hash string, notes []string) error {
	quota := r.opts.DefaultQuota
	if a.QuotaBytes > 0 {
		quota = a.QuotaBytes
	}
	detail := []string{"password " + HashScheme(a.PasswordHash)}
	if hash == "" {
		detail = []string{}
	}
	if hash == "" {
		detail = append(detail, "no password yet: send a setup link (admin panel, Users)")
	}
	if a.SuperAdmin {
		detail = append(detail, adminByHand)
	} else if a.DomainAdmin {
		detail = append(detail, "domain admin of "+a.Domain)
	}
	if a.Name != "" {
		detail = append(detail, "name "+a.Name)
	}
	if a.QuotaBytes > 0 {
		detail = append(detail, fmt.Sprintf("quota %d MB", a.QuotaBytes>>20))
	}
	if a.Disabled {
		detail = append(detail, "suspended (disabled in Poste.io)")
	}
	if len(a.RedirectTo) > 0 {
		detail = append(detail, "also forwards to "+strings.Join(a.RedirectTo, ", "))
	}
	detail = append(detail, notes...)
	r.rep.UsersCreated++
	r.rep.add("user", a.Address, r.would("created"), strings.Join(detail, "; "))
	if r.opts.DryRun {
		return nil
	}
	// A supported hash stays a sign-in v1 account: mail apps keep working
	// with the Poste.io password, and the first web sign-in moves it to v2
	// (docs/E2EE.md). Without one the account waits for its setup link,
	// never on a random v1 hash. Never an administrator: see adminByHand.
	p := store.CreateUserParams{Email: a.Address, DisplayName: a.Name, QuotaBytes: quota}
	if hash != "" {
		p.PasswordHash, p.AllowV1 = hash, true
	} else {
		p.PendingSetup, p.AuthKDF = true, r.opts.AuthKDF
		if p.AuthKDF == "" {
			p.AuthKDF = crypt.PasswordKDF.String() // the keyring's default
		}
	}
	var u *store.User
	err := r.st.Write(ctx, func(tx *store.Tx) error {
		var err error
		u, err = tx.CreateUser(ctx, p)
		if err != nil {
			return err
		}
		if hash != "" {
			_, err = tx.ExecContext(ctx, `INSERT INTO importer_poste_users (user_id, source_address, password_hash, imported_at)
				VALUES (?, ?, ?, ?)`, u.ID, a.Address, hash, tx.Now())
		}
		return err
	})
	if err != nil {
		return err
	}
	if a.Disabled {
		s := store.UserSuspended
		if err := r.st.UpdateUser(ctx, u.ID, store.UserUpdate{Status: &s}); err != nil {
			return err
		}
	}
	if _, err := r.grantDomainAdmin(ctx, a, u.ID); err != nil {
		return err
	}
	return r.mailboxForwards(ctx, a, u.ID)
}

// grantDomainAdmin makes a Poste.io domain administrator (domainAdmin = 1) an
// administrator of its own domain here (internal/domains, admins.go). Global
// admins need no grant. It returns a note for the report when something
// changes (or would, in a dry run).
func (r *run) grantDomainAdmin(ctx context.Context, a Account, userID int64) (string, error) {
	if !a.DomainAdmin || a.SuperAdmin {
		return "", nil
	}
	note := "domain admin of " + a.Domain
	dom, err := r.st.DomainByName(ctx, a.Domain)
	if errors.Is(err, store.ErrNotFound) && r.opts.DryRun {
		return note, nil // the domain would be created
	} else if err != nil {
		return "", err
	}
	if r.opts.DryRun {
		if ok, err := domains.IsDomainAdmin(ctx, r.st, dom.ID, userID); err != nil || ok {
			return "", err
		}
		return note, nil
	}
	added, err := domains.GrantAdmin(ctx, r.st, dom.ID, userID, 0)
	if err != nil || !added {
		return "", err
	}
	_ = r.st.Audit(ctx, store.AuditEntry{Actor: "cli", Action: "domain.admin.add", Target: a.Domain,
		Detail: map[string]any{"admin": a.Address, "adminId": userID, "domain": a.Domain, "source": "import.poste"}})
	return note, nil
}

// mailboxForwards adds a mailbox's Poste.io redirect targets (deliver and
// forward) to its address. Targets are only ever added, never removed.
func (r *run) mailboxForwards(ctx context.Context, a Account, userID int64) error {
	if len(a.RedirectTo) == 0 || r.opts.DryRun {
		return nil
	}
	addrs, err := r.st.ListAddresses(ctx, store.AddressFilter{UserID: userID})
	if err != nil {
		return err
	}
	for _, ad := range addrs {
		if ad.Kind != store.AddressMailbox || ad.Email() != a.Address {
			continue
		}
		merged, changed := union(ad.Forwards, a.RedirectTo, a.Address)
		if changed {
			if err := r.st.SetAddressForwards(ctx, ad.ID, merged); err != nil {
				return err
			}
			// Set by the operator: delivery follows them unconfirmed.
			return domains.ApproveForwards(ctx, r.st, ad.ID, a.RedirectTo)
		}
	}
	return nil
}

func union(have, add []string, self string) ([]string, bool) {
	out := slices.Clone(have)
	changed := false
	for _, t := range add {
		if t != self && !slices.Contains(out, t) {
			out = append(out, t)
			changed = true
		}
	}
	sort.Strings(out)
	return out, changed
}

// ---------------------------------------------------------------- aliases

// alias creates a forward-only address (or an alias of a local user when a
// target is one), or adds missing targets to an existing alias.
func (r *run) alias(ctx context.Context, address string, targets []string) error {
	local, domain, _ := splitAddr(address)
	d, err := r.st.DomainByName(ctx, domain)
	if errors.Is(err, store.ErrNotFound) {
		if r.opts.DryRun && r.created[domain] {
			r.rep.AddressesCreated++
			r.rep.add("address", address, r.would("created"), "forwards to "+strings.Join(targets, ", "))
			return nil
		}
		r.rep.add("warning", address, "", "domain "+domain+" does not exist; address skipped")
		return nil
	} else if err != nil {
		return err
	}
	addrs, err := r.st.ListAddresses(ctx, store.AddressFilter{DomainID: d.ID})
	if err != nil {
		return err
	}
	for _, ad := range addrs {
		if ad.LocalPart != local {
			continue
		}
		if ad.Kind == store.AddressMailbox {
			r.rep.add("warning", address, "", "is a mailbox here; Poste.io forward to "+strings.Join(targets, ", ")+" not imported")
			return nil
		}
		var owner string
		if ad.UserID != 0 {
			if u, err := r.st.UserByID(ctx, ad.UserID); err == nil {
				owner = u.Email
			}
		}
		merged, changed := union(ad.Forwards, slices.DeleteFunc(slices.Clone(targets), func(t string) bool { return t == owner }), address)
		if !changed {
			r.rep.add("address", address, "exists", "")
			return nil
		}
		if !r.opts.DryRun {
			if err := r.st.SetAddressForwards(ctx, ad.ID, merged); err != nil {
				return err
			}
			if err := domains.ApproveForwards(ctx, r.st, ad.ID, targets); err != nil {
				return err
			}
		}
		r.rep.add("address", address, r.would("updated"), "forwards "+strings.Join(merged, ", "))
		return nil
	}
	p := store.CreateAddressParams{DomainID: d.ID, LocalPart: local, Kind: store.AddressAlias}
	var desc []string
	for _, t := range targets {
		if t == address {
			continue
		}
		if u, err := r.st.UserByEmail(ctx, t); err == nil && u.Email == t && p.UserID == 0 {
			p.UserID = u.ID
			desc = append(desc, "delivers to mailbox "+t)
			continue
		} else if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		p.Forwards = append(p.Forwards, t)
	}
	if len(p.Forwards) > 0 {
		desc = append(desc, "forwards to "+strings.Join(p.Forwards, ", "))
	}
	if p.UserID == 0 && len(p.Forwards) == 0 {
		r.rep.add("warning", address, "", "no usable target; skipped")
		return nil
	}
	if !r.opts.DryRun {
		ad, err := r.st.CreateAddress(ctx, p)
		if err != nil {
			return err
		}
		if err := domains.ApproveForwards(ctx, r.st, ad.ID, p.Forwards); err != nil {
			return err
		}
	}
	r.rep.AddressesCreated++
	r.rep.add("address", address, r.would("created"), strings.Join(desc, "; "))
	return nil
}

// ---------------------------------------------------------------- mail

const batchSize = 50

func (r *run) progress(format string, args ...any) {
	if r.opts.Progress != nil {
		fmt.Fprintf(r.opts.Progress, format+"\n", args...)
	}
}

// mailState is the per-user state of a message import.
type mailState struct {
	user  *store.User // nil in a dry run for a user that does not exist yet
	boxes []*store.Mailbox
	used  int64 // predicted used bytes (dry run)
	quota int64
	skips int // skipped messages listed in the report so far
}

func (r *run) mail(ctx context.Context, a Account) error {
	root, err := r.src.MaildirRoot(a)
	if errors.Is(err, errNoMaildir) {
		r.rep.add("warning", a.Address, "", "no Maildir found in the source; no mail imported")
		return nil
	} else if err != nil {
		return err
	}
	folders, err := ListFolders(root)
	if err != nil {
		return err
	}
	ms := &mailState{}
	if u, err := r.st.UserByEmail(ctx, a.Address); err == nil && u.Email == a.Address {
		ms.user, ms.used, ms.quota = u, u.UsedBytes, u.QuotaBytes
		if ms.boxes, err = r.st.ListMailboxes(ctx, u.ID); err != nil {
			return err
		}
	} else if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	} else if !r.opts.DryRun {
		return fmt.Errorf("user does not exist")
	} else {
		ms.quota = a.QuotaBytes // dry run: the user would get the default mailboxes
		for _, dm := range store.DefaultMailboxes {
			ms.boxes = append(ms.boxes, &store.Mailbox{Name: dm.Name, SpecialUse: dm.SpecialUse})
		}
	}
	for _, f := range folders {
		if err := r.folder(ctx, a, ms, f); err != nil {
			return fmt.Errorf("folder %q: %w", f.Name, err)
		}
	}
	return nil
}

// target returns the name and special use of the mailbox a folder goes to.
func (ms *mailState) target(f Folder) (name, special string) {
	if f.Raw == "" {
		return "INBOX", store.SpecialInbox
	}
	role, rest := SpecialUse(f.Name)
	if role == "" {
		if n, err := store.CanonicalMailboxName(f.Name); err == nil {
			return n, ""
		}
		return f.Name, ""
	}
	base := ""
	for _, mb := range ms.boxes {
		if mb.SpecialUse == role {
			base = mb.Name
		}
	}
	if base == "" {
		for _, dm := range store.DefaultMailboxes {
			if dm.SpecialUse == role {
				base = dm.Name
			}
		}
	}
	if rest == "" {
		return base, role
	}
	return base + store.Delimiter + rest, ""
}

func (r *run) mailbox(ctx context.Context, ms *mailState, name, special string) (*store.Mailbox, bool, error) {
	for _, mb := range ms.boxes {
		if (special != "" && mb.SpecialUse == special) || mb.Name == name {
			return mb, false, nil
		}
	}
	if r.opts.DryRun {
		return nil, true, nil
	}
	mb, err := r.st.CreateMailbox(ctx, ms.user.ID, name, special)
	if err != nil {
		return nil, false, err
	}
	ms.boxes = append(ms.boxes, mb)
	return mb, true, nil
}

func (r *run) knownKeys(ctx context.Context, userID int64, folder string) (map[string]bool, error) {
	known := map[string]bool{}
	if userID == 0 {
		return known, nil
	}
	rows, err := r.st.Reader().QueryContext(ctx, `SELECT msg_key FROM importer_poste_messages WHERE user_id = ? AND folder = ?`, userID, folder)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		known[k] = true
	}
	return known, rows.Err()
}

func (r *run) skip(a Account, ms *mailState, f Folder, m MaildirMessage, why string) {
	const maxListed = 25
	ms.skips++
	if ms.skips <= maxListed {
		r.rep.add("skip", a.Address+" "+f.Name+" "+m.Key, why, fmt.Sprintf("%d KB, %s", m.Size>>10, m.Path))
	} else if ms.skips == maxListed+1 {
		r.rep.add("skip", a.Address, "more skipped messages not listed", "")
	}
}

func (r *run) folder(ctx context.Context, a Account, ms *mailState, f Folder) error {
	msgs, err := ListMessages(f)
	if err != nil {
		return err
	}
	name, special := ms.target(f)
	var userID int64
	if ms.user != nil {
		userID = ms.user.ID
	}
	folderKey := f.Raw
	if folderKey == "" {
		folderKey = "INBOX"
	}
	known, err := r.knownKeys(ctx, userID, folderKey)
	if err != nil {
		return err
	}
	var todo []MaildirMessage
	already := 0
	for _, m := range msgs {
		if known[m.Key] {
			already++
		} else {
			todo = append(todo, m)
		}
	}
	r.rep.Folders++
	r.rep.MsgAlreadyThere += already
	mb, createdBox, err := r.mailbox(ctx, ms, name, special)
	if err != nil {
		return err
	}
	if r.opts.DryRun {
		n := 0
		var size int64
		for _, m := range todo {
			switch {
			case r.opts.MaxMessageBytes > 0 && m.Size > r.opts.MaxMessageBytes:
				r.rep.MsgTooLarge++
				r.skip(a, ms, f, m, "too large")
			case ms.quota > 0 && ms.used+m.Size > ms.quota:
				r.rep.MsgOverQuota++
				r.skip(a, ms, f, m, "over quota")
			default:
				n++
				size += m.Size
				ms.used += m.Size
			}
		}
		r.rep.MsgImported += n
		r.rep.BytesImported += size
		r.rep.add("folder", a.Address+" "+f.Name+" -> "+name, fmt.Sprintf("would import %d", n),
			folderDetail(len(msgs), already, createdBox))
		return nil
	}

	imported := 0
	for start := 0; start < len(todo); start += batchSize {
		n, err := r.batch(ctx, a, ms, f, folderKey, mb, todo[start:min(start+batchSize, len(todo))])
		imported += n
		if err != nil {
			return err
		}
	}
	r.progress("%s %s -> %s: %d imported, %d already there", a.Address, f.Name, mb.Name, imported, already)
	r.rep.add("folder", a.Address+" "+f.Name+" -> "+mb.Name, fmt.Sprintf("imported %d", imported),
		folderDetail(len(msgs), already, createdBox))
	return nil
}

func folderDetail(total, already int, created bool) string {
	s := fmt.Sprintf("%d in source, %d already imported", total, already)
	if created {
		s += ", new mailbox"
	}
	return s
}

type prepared struct {
	m MaildirMessage
	p *store.Prepared
}

// batch imports up to batchSize messages in one transaction. Over-quota
// messages are skipped inside it; any other failure rolls the batch back
// (nothing of it is recorded, so the next run retries it).
func (r *run) batch(ctx context.Context, a Account, ms *mailState, f Folder, folderKey string, mb *store.Mailbox, msgs []MaildirMessage) (int, error) {
	var preps []prepared
	defer func() {
		for _, p := range preps {
			p.p.Close()
		}
	}()
	for _, m := range msgs {
		file, err := os.Open(m.Path)
		if err != nil {
			if os.IsNotExist(err) { // expunged or flag-renamed meanwhile
				continue
			}
			r.rep.MsgFailed++
			r.skip(a, ms, f, m, "unreadable: "+err.Error())
			continue
		}
		p, err := r.st.PrepareMessage(ctx, newCRLFReader(file))
		file.Close()
		switch {
		case errors.Is(err, store.ErrTooLarge):
			r.rep.MsgTooLarge++
			r.skip(a, ms, f, m, "too large")
			continue
		case err != nil:
			return 0, err
		}
		// Sealed for a keyed user before the write transaction; only the
		// sealed copy is kept.
		sp, err := r.st.SealFor(ctx, p, mb.UserID)
		if err != nil {
			p.Close()
			return 0, err
		}
		if sp != p {
			p.Close()
			p = sp
		}
		preps = append(preps, prepared{m, p})
	}
	type outcome struct {
		m         MaildirMessage
		size      int64
		overQuota bool
	}
	var outs []outcome
	err := r.st.Write(ctx, func(tx *store.Tx) error {
		outs = outs[:0]
		for _, p := range preps {
			msg, err := tx.AppendMessage(ctx, store.AppendParams{MailboxID: mb.ID, Message: p.p, Flags: p.m.Flags,
				Keywords: p.m.Keywords, InternalDate: p.m.Date})
			if errors.Is(err, store.ErrQuotaExceeded) {
				outs = append(outs, outcome{m: p.m, overQuota: true})
				continue
			} else if err != nil {
				return fmt.Errorf("%s: %w", p.m.Path, err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO importer_poste_messages (user_id, folder, msg_key, message_id, imported_at)
				VALUES (?, ?, ?, ?, ?)`, ms.user.ID, folderKey, p.m.Key, msg.ID, tx.Now()); err != nil {
				return err
			}
			outs = append(outs, outcome{m: p.m, size: p.p.Size})
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	n := 0
	for _, o := range outs {
		if o.overQuota {
			r.rep.MsgOverQuota++
			r.skip(a, ms, f, o.m, "over quota")
			continue
		}
		n++
		r.rep.MsgImported++
		r.rep.BytesImported += o.size
	}
	return n, nil
}

// accountKind tells how an account is imported.
func accountKind(a Account) string {
	switch {
	case len(a.RedirectTo) > 0 && (a.RedirectOnly || a.PasswordHash == ""):
		return "forward-only"
	case len(a.RedirectTo) > 0:
		return "mailbox+forward"
	}
	return "mailbox"
}
